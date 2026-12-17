//! Fixtures shared by the BMC integration tests.
#![allow(dead_code)]
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use bmc::{
    AppState, auth,
    config::Config,
    proxy::RedfishSession,
    sessions::{Session, Sessions},
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};
use tokio::sync::Semaphore;
use tower::ServiceExt;

/// An admin's subject.
pub const SUBJECT: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

/// A viewer's subject.
pub const VIEWER: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

pub const PORTAL: &str = "192.0.2.10:3260";

pub const TARGET: &str = "iqn.2026-11.dev.qrab:qrab.test.disk";

pub const IMAGE: &str = "registry.example.org/qrab/manager@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The accounts that [`accounts`] knows: an admin and a viewer.
pub const ADMIN_ACCOUNT: &str = "admin";

pub const VIEWER_ACCOUNT: &str = "viewer";

/// Both accounts' password.
pub const PASSWORD: &str = "test-only-password";

/// The BMC's own API. Every route authenticates the request first.
pub const API: &[&str] = &[
    "/api/session", // the caller's identity and role
    "/api/console", // the console, before its WebSocket upgrade
];

/// No Redfish listens here.
pub const UNREACHABLE: &str = "http://127.0.0.1:1";

/// A stand-in for Redfish, one per test binary: sign-in for
/// [`ADMIN_ACCOUNT`] and [`VIEWER_ACCOUNT`], sessions that can be checked
/// and ended, and any other resource for an open session's token.
pub struct Accounts {
    pub url: String,
    /// Each open session's token, by its resource.
    sessions: Arc<Mutex<HashMap<String, String>>>,
    /// Every request: method and path.
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl Accounts {
    /// A session opened as a sign-in would.
    pub fn open(&self) -> RedfishSession {
        open(&self.sessions)
    }

    pub fn is_open(&self, session: &RedfishSession) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .get(&session.location)
            .map(String::as_str)
            == session.token.to_str().ok()
    }

    /// End `session` as an administrator could in Redfish.
    pub fn close(&self, session: &RedfishSession) {
        self.sessions.lock().unwrap().remove(&session.location);
    }

    /// The method and path of every request so far.
    pub fn seen(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

fn open(sessions: &Mutex<HashMap<String, String>>) -> RedfishSession {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let session = RedfishSession {
        token: format!("redfish-token-{id}-{}", std::process::id())
            .parse()
            .unwrap(),
        location: format!("/redfish/v1/SessionService/Sessions/s{id}"),
    };
    sessions.lock().unwrap().insert(
        session.location.clone(),
        session.token.to_str().unwrap().to_owned(),
    );
    session
}

/// The test binary's [`Accounts`], serving on loopback from a thread of its own.
pub fn accounts() -> &'static Accounts {
    static ACCOUNTS: OnceLock<Accounts> = OnceLock::new();
    ACCOUNTS.get_or_init(|| {
        use axum::{
            extract::{Path, State},
            http::HeaderMap,
            response::IntoResponse,
            routing::{get, post},
        };
        type Sessions = Arc<Mutex<HashMap<String, String>>>;
        let sessions: Sessions = Arc::default();
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
        async fn sign_in(
            State(sessions): State<Sessions>,
            body: axum::body::Bytes,
        ) -> axum::response::Response {
            let credentials: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            let role = match (
                credentials["UserName"].as_str(),
                credentials["Password"].as_str(),
            ) {
                (Some(ADMIN_ACCOUNT), Some(PASSWORD)) => "Administrator",
                (Some(VIEWER_ACCOUNT), Some(PASSWORD)) => "ReadOnly",
                _ => return StatusCode::UNAUTHORIZED.into_response(),
            };
            let session = open(&sessions);
            (
                StatusCode::CREATED,
                [
                    ("x-auth-token", session.token.to_str().unwrap().to_owned()),
                    ("location", session.location.clone()),
                ],
                axum::Json(serde_json::json!({
                    "@odata.id": session.location, "UserName": credentials["UserName"],
                    "Roles": [role], "ExpirationTime": "2099-01-01T00:00:00+00:00",
                })),
            )
                .into_response()
        }
        async fn session(
            State(sessions): State<Sessions>,
            method: axum::http::Method,
            Path(id): Path<String>,
            headers: HeaderMap,
        ) -> StatusCode {
            let location = format!("/redfish/v1/SessionService/Sessions/{id}");
            let mut sessions = sessions.lock().unwrap();
            let token = headers.get("x-auth-token").and_then(|v| v.to_str().ok());
            if token.is_none() || sessions.get(&location).map(String::as_str) != token {
                return StatusCode::UNAUTHORIZED;
            }
            if method == axum::http::Method::DELETE {
                sessions.remove(&location);
                return StatusCode::NO_CONTENT;
            }
            StatusCode::OK
        }
        async fn resource(
            State(sessions): State<Sessions>,
            uri: axum::http::Uri,
            headers: HeaderMap,
        ) -> axum::response::Response {
            let token = headers.get("x-auth-token").and_then(|v| v.to_str().ok());
            if !token.is_some_and(|token| sessions.lock().unwrap().values().any(|t| t == token)) {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            axum::Json(serde_json::json!({"@odata.id": uri.path()})).into_response()
        }
        let recorder = seen.clone();
        let app = axum::Router::new()
            .route("/redfish/v1/SessionService/Sessions", post(sign_in))
            .route(
                "/redfish/v1/SessionService/Sessions/{id}",
                get(session).delete(session),
            )
            .fallback(resource)
            .with_state(sessions.clone())
            .layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    recorder.lock().unwrap().push((
                        request.method().to_string(),
                        request.uri().path().to_owned(),
                    ));
                    next.run(request)
                },
            ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    axum::serve(listener, app).await.unwrap();
                })
        });
        Accounts {
            url,
            sessions,
            seen,
        }
    })
}

pub async fn send(app: &AppState, request: Request<Body>) -> (StatusCode, String) {
    let (status, body) = send_bytes(app, request).await;
    (status, String::from_utf8(body).unwrap())
}

/// For responses that are not text: the console's wasm client is served as
/// bytes, and decoding it as UTF-8 panics.
pub async fn send_bytes(app: &AppState, request: Request<Body>) -> (StatusCode, Vec<u8>) {
    let response = bmc::router(app.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, body.to_vec())
}

/// The browser signs in with Redfish accounts at [`accounts`].
pub fn app() -> AppState {
    app_with_receiver().0
}

pub fn app_with_receiver() -> (AppState, manager::pod::ControlReceiver) {
    let config = Config {
        listen: "127.0.0.1:8080".parse().unwrap(),
        origin: "https://vm.example".into(),
        assets_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets"),
        redfish_url: accounts().url.clone(),
    };
    let vm: manager::pod::Config = serde_json::from_value(serde_json::json!({
        "kernel":"/unused", "console":true,
        "hotplug":{"max_cpus":4,"max_memory_mib":4096,"cpu_overhead_millis":500,"memory_overhead_mib":256},
        "iscsi_disks":[{
            "id":"root","portal":PORTAL,"target":TARGET,"initiator_name":"iqn.2026-11.dev.qrab:qrab.vm.x",
            "username":"chap-user","password_file":"/run/qrab-auth/root/password"
        }]
    }))
    .unwrap();
    let deployment = manager::pod::Deployment {
        node: Some("node-a".into()),
        image: Some(IMAGE.into()),
        ..Default::default()
    };
    let (control, receiver) = manager::pod::control_channel_for(&vm, deployment);
    let redfish = bmc::proxy::Upstream::new(&accounts().url).unwrap();
    let app = AppState {
        event_streams: Arc::new(Semaphore::new(2)),
        ..AppState::new(config, manager::pod::Backend::Local(control), redfish)
    };
    (app, receiver)
}

/// The role an account session of `subject` has: [`VIEWER`] views, anyone
/// else administers.
pub fn role_of(subject: &str) -> auth::Role {
    if subject == VIEWER {
        auth::Role::Viewer
    } else {
        auth::Role::Admin
    }
}

/// A user `subject`, the role [`role_of`] gives it, until `expires`.
pub fn user(subject: &str, expires: u64) -> auth::User {
    auth::User {
        subject: subject.into(),
        name: "user".into(),
        csrf: "correct".into(),
        expires,
        role: role_of(subject),
    }
}

/// The browser cookie of session `id`.
pub fn cookie_of(id: &str) -> String {
    format!("__Host-qrab-session={id}")
}

/// The session ID in a [`cookie`].
pub fn session_id(cookie: &str) -> &str {
    cookie.split_once('=').unwrap().1
}

/// A signed-in session of `subject` until `expires`, with an open Redfish
/// session at [`accounts`]: its cookie.
pub async fn cookie(store: Sessions, subject: &str, expires: u64) -> String {
    cookie_with(store, subject, expires, accounts().open()).await
}

/// A signed-in session of `subject` until `expires` that holds `redfish`.
pub async fn cookie_with(
    store: Sessions,
    subject: &str,
    expires: u64,
    redfish: RedfishSession,
) -> String {
    let login = redfish;
    let user = user(subject, expires);
    cookie_of(&store.create(Session { user, login }).unwrap())
}

// Match the browser's mapping of native Redfish-advertised links onto its
// private cookie bridge. The recording Redfish still sees native URIs.
pub fn browser_path(path: &str) -> String {
    if path == "/redfish" || path.starts_with("/redfish/") {
        format!("/bmc{path}")
    } else {
        path.to_owned()
    }
}

pub fn req(path: &str, cookie: Option<&str>) -> axum::http::request::Builder {
    let mut request = Request::builder().uri(browser_path(path));
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    request
}

pub async fn get(app: &AppState, path: &str, cookie: &str) -> (StatusCode, String) {
    let response = bmc::router(app.clone())
        .oneshot(req(path, Some(cookie)).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

pub fn post(path: &str, cookie: &str, csrf: &str, body: &str) -> Request<Body> {
    req(path, Some(cookie))
        .method("POST")
        .header("content-type", "application/json")
        .header("origin", "https://vm.example")
        .header("x-csrf-token", csrf)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// A password sign-in from the page's exact origin.
pub fn sign_in(username: &str, password: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header("content-type", "application/json")
        .header("origin", "https://vm.example")
        .body(Body::from(
            serde_json::json!({"username": username, "password": password}).to_string(),
        ))
        .unwrap()
}
