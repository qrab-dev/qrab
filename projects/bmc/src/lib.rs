pub mod auth;
pub mod config;
mod console;
pub mod proxy;
pub mod sessions;

use axum::response::Html;
use axum::routing::any;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{
        HeaderMap, StatusCode,
        header::{self, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use manager::pod;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct AppState {
    pub config: config::Config,
    /// The VM, behind its manager's control socket.
    pub control: pod::Backend,
    pub sessions: sessions::Sessions,
    pub consoles: Arc<Semaphore>,
    /// Live Redfish event streams proxied at once.
    pub event_streams: Arc<Semaphore>,
    /// The VM's Redfish service: sign-in, and the browser-only
    /// `/bmc/redfish/*` bridge.
    pub redfish: proxy::Upstream,
}

impl AppState {
    /// The BMC of the VM behind `control` and `redfish`.
    pub fn new(config: config::Config, control: pod::Backend, redfish: proxy::Upstream) -> Self {
        Self {
            config,
            control,
            sessions: Default::default(),
            consoles: Arc::new(Semaphore::new(4)),
            event_streams: Arc::new(Semaphore::new(16)),
            redfish,
        }
    }
}

pub struct Failure(StatusCode, &'static str);
impl Failure {
    pub fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "Sign in to access this VM.")
    }
    /// A sign-in that Redfish refused.
    pub fn sign_in_refused() -> Self {
        Self(
            StatusCode::UNAUTHORIZED,
            "The name or password is not valid, or sign-in is paused after too many attempts.",
        )
    }
    pub fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "This request is not authorized.")
    }
    pub fn not_found() -> Self {
        Self(StatusCode::NOT_FOUND, "Not found.")
    }
    pub fn internal() -> Self {
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The request could not be completed.",
        )
    }
    /// 503 naming what is unavailable.
    pub fn unavailable(message: &'static str) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, message)
    }
    pub fn redfish_unavailable() -> Self {
        Self::unavailable("The VM's Redfish service is unavailable.")
    }
    pub fn redfish_timeout() -> Self {
        Self(
            StatusCode::GATEWAY_TIMEOUT,
            "The VM's Redfish service did not answer in time.",
        )
    }
    pub fn unusable_sign_in() -> Self {
        Self(
            StatusCode::BAD_GATEWAY,
            "The VM's Redfish service gave an unusable sign-in answer.",
        )
    }
    pub fn bad_request(message: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }
    /// A failed VM request; shutdown is reported as such.
    pub fn vm(error: &manager::Error, message: &'static str) -> Self {
        match error {
            manager::Error::ShuttingDown => Self::unavailable("The VM is shutting down."),
            manager::Error::PoweredOff => Self(StatusCode::CONFLICT, "The VM is powered off."),
            _ => Self::unavailable(message),
        }
    }
}
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

/// The BMC serves sign-in, the page's files, `/api/session`, `/api/console`,
/// the browser-session `/bmc/redfish/*` bridge and probes. Native Redfish
/// clients reach the Redfish service directly. Never add duplicate `/api/*`
/// management routes.
pub fn router(app: AppState) -> Router {
    let page = console_ui::render();
    let login = post(auth::password_login);
    let router = Router::new()
        .route("/", get(move || async move { Html(page) }))
        .route("/assets/{*path}", get(asset))
        .route("/auth/login", login)
        .route("/auth/logout", post(logout));
    router
        .route("/api/session", get(identity))
        .route("/api/console", get(console::upgrade))
        .route("/bmc/redfish", any(proxy::forward))
        .route("/bmc/redfish/", any(proxy::forward))
        .route("/bmc/redfish/{*path}", any(proxy::forward))
        .route("/healthz", get(|| async { "ok" }))
        // A paused VM must stay reachable so an admin can resume it.
        .route("/readyz", get(health))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(headers))
        .with_state(app)
}

/// The page's own files, read from disk for each request; nothing else of
/// their directory is served.
async fn asset(
    State(app): State<AppState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> Result<Response, Failure> {
    let kind = match path.as_str() {
        // The console, built by contrib/build-console.sh: boot.js starts the
        // module, which wasm-bindgen's loader instantiates.
        "boot.js" | "qrab_console_wasm.js" => "text/javascript; charset=utf-8",
        "qrab_console_wasm_bg.wasm" => "application/wasm",
        "style.css" => "text/css; charset=utf-8",
        "favicon.svg" => "image/svg+xml",
        _ => return Err(Failure::not_found()),
    };
    let bytes = tokio::fs::read(app.config.assets_dir.join(&path))
        .await
        .map_err(|_| Failure::not_found())?;
    Ok(([(axum::http::header::CONTENT_TYPE, kind)], bytes).into_response())
}

async fn headers(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut response = next.run(request).await;
    for (key, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            // 'wasm-unsafe-eval' is what a browser requires to compile ANY
            // WebAssembly, and the console's VNC client is wasm. It permits
            // instantiating a module this policy already had to allow as
            // script-src 'self'; it does NOT restore eval() or inline script,
            // which 'unsafe-eval' and 'unsafe-inline' would. Both Chromium
            // and Firefox refuse the module without it, measured.
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        ("strict-transport-security", "max-age=31536000"),
    ] {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static(key),
            axum::http::HeaderValue::from_static(value),
        );
    }
    response
}

async fn identity(
    State(app): State<AppState>,
    principal: auth::Principal,
) -> Result<Json<serde_json::Value>, Failure> {
    let vm_name = app
        .control
        .config_view()
        .await
        .map_or_else(|_| "VM".into(), |view| view.name);
    let user = principal.session.user;
    Ok(Json(
        serde_json::json!({"user": user, "role": user.role, "vm_name": vm_name}),
    ))
}
async fn health(State(app): State<AppState>) -> StatusCode {
    if app.control.probe(false).await.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn same_origin(app: &AppState, headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin == app.config.origin.as_str())
}

/// A browser session's changes need the exact Origin and the session's CSRF
/// token.
fn mutation(
    app: &AppState,
    headers: &HeaderMap,
    principal: &auth::Principal,
) -> Result<(), Failure> {
    let csrf = principal.session.user.csrf.as_bytes();
    let presented = headers.get("x-csrf-token");
    let same = presented.is_some_and(|token| token.as_bytes().ct_eq(csrf).into());
    match same && same_origin(app, headers) {
        true => Ok(()),
        false => Err(Failure::forbidden()),
    }
}

/// Ends the session, and the account's Redfish session with it.
async fn logout(State(app): State<AppState>, headers: HeaderMap) -> Result<Response, Failure> {
    let principal = auth::user(&app, &headers)?;
    mutation(&app, &headers, &principal)?;
    app.sessions.remove(&principal.id);
    principal.session.login.end(&app.redfish).await;
    let clear = sessions::set_cookie(None, app.config.https());
    Ok(([(SET_COOKIE, clear)], StatusCode::NO_CONTENT).into_response())
}
