//! The `/bmc/redfish` browser-session adapter in front of the Redfish service.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use bmc::{AppState, auth, sessions::Sessions};
use std::sync::Arc;
use support::*;
use tower::ServiceExt;

mod support;

const SESSION_TOKEN: &str = "redfish-session-token-never-shown";

const RESET: &str = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset";

/// A browser session whose sign-in holds the Redfish session `token`.
async fn token_cookie(store: Sessions, subject: &str, token: &str) -> String {
    let redfish = bmc::proxy::RedfishSession {
        token: token.parse().unwrap(),
        location: "/redfish/v1/SessionService/Sessions/browser".into(),
    };
    cookie_with(store, subject, auth::now() + 60, redfish).await
}

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    uri: String,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

/// A fake Redfish service that records every connection and request.
struct Recording {
    url: String,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    /// Live SSE responses; each decrements when its stream is dropped.
    streams: Arc<std::sync::atomic::AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

struct Open(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Recording {
    async fn start() -> Self {
        use axum::{
            response::{IntoResponse, sse},
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        let connections = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let streams = Arc::new(AtomicUsize::new(0));
        let open = streams.clone();
        let sse = move || {
            let open = open.clone();
            async move {
                open.fetch_add(1, Ordering::SeqCst);
                let guard = Open(open);
                let first = futures_util::stream::once(async {
                    Ok::<_, std::convert::Infallible>(
                        sse::Event::default()
                            .id("7")
                            .data(r#"{"Events":[{"EventId":"7"}]}"#),
                    )
                });
                let rest = futures_util::stream::unfold(guard, |guard| async move {
                    std::future::pending::<()>().await;
                    Some((Ok(sse::Event::default()), guard))
                });
                sse::Sse::new(futures_util::StreamExt::chain(first, rest))
            }
        };
        let resource = || async {
            (
                [
                    ("odata-version", "4.0"),
                    ("set-cookie", "upstream=leak"),
                    ("x-upstream-secret", "leak"),
                    ("x-auth-token", "upstream-session-leak"),
                ],
                axum::Json(serde_json::json!({
                    "@odata.id": "/redfish/v1/Systems/1", "PowerState": "On"
                })),
            )
        };
        // Every way to create a session answers with a session token.
        let created = || async {
            let mut response = (
                StatusCode::CREATED,
                axum::Json(serde_json::json!({"Id":"session-resource-id"})),
            )
                .into_response();
            response
                .headers_mut()
                .insert("x-auth-token", "redfish-session-secret".parse().unwrap());
            response
        };
        let recorder = seen.clone();
        let app = axum::Router::new()
            .route(
                "/redfish/v1/Systems/1",
                get(resource).options(|| async { StatusCode::NO_CONTENT }),
            )
            .route("/redfish/v1/", get(resource))
            .route("/redfish/v1/SessionService/Sessions", post(created))
            .route("/redfish/v1/SessionService/Sessions/Members", post(created))
            // A sign-in's own session, which streams check and logout ends.
            .route(
                "/redfish/v1/SessionService/Sessions/{id}",
                get(|| async { StatusCode::OK }).delete(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/redfish/v1/Challenges",
                get(|| async {
                    let mut response =
                        (StatusCode::UNAUTHORIZED, "credentials refused").into_response();
                    response.headers_mut().append(
                        "www-authenticate",
                        "Basic realm=\"qrab-redfish\", charset=\"UTF-8\""
                            .parse()
                            .unwrap(),
                    );
                    response
                        .headers_mut()
                        .append("www-authenticate", "Basic realm=\"other\"".parse().unwrap());
                    response
                }),
            )
            .route(RESET, post(|| async { StatusCode::NO_CONTENT }))
            .route("/redfish/v1/EventService/SSE", get(sse))
            .route(
                "/redfish/v1/Refused",
                get(|| async { (StatusCode::UNAUTHORIZED, "token refused") }),
            )
            .layer(axum::middleware::from_fn(
                |request: axum::extract::Request, next: axum::middleware::Next| async move {
                    // The fixture records transport, not credential validity.
                    // Discovery and password session creation are anonymous;
                    // all other resources require an explicit credential.
                    let anonymous = request.uri().path() == "/redfish/v1/"
                        || request.uri().path() == "/redfish/v1/SessionService/Sessions";
                    if !anonymous
                        && !request.headers().contains_key("authorization")
                        && !request.headers().contains_key("x-auth-token")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            [("www-authenticate", "Basic realm=\"qrab-redfish\"")],
                        )
                            .into_response();
                    }
                    next.run(request).await
                },
            ))
            .layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let recorder = recorder.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                        // A sign-in's own session checks are not the
                        // browser's requests.
                        let own = parts
                            .uri
                            .path()
                            .starts_with("/redfish/v1/SessionService/Sessions/browser");
                        if !own {
                            recorder.lock().unwrap().push(Seen {
                                method: parts.method.to_string(),
                                uri: parts.uri.to_string(),
                                headers: parts.headers.clone(),
                                body: body.to_vec(),
                            });
                        }
                        next.run(axum::extract::Request::from_parts(parts, Body::from(body)))
                            .await
                    }
                },
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let counter = connections.clone();
        use axum::serve::ListenerExt;
        let listener = listener.tap_io(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            url,
            connections,
            seen,
            streams,
            server,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn proxied() -> (AppState, Recording) {
    let upstream = Recording::start().await;
    let mut app = app();
    app.redfish = bmc::proxy::Upstream::new(&upstream.url).unwrap();
    (app, upstream)
}

/// Only these headers may reach Redfish.
fn assert_forwarded_only_allowed_headers(seen: &Seen) {
    for (name, _) in &seen.headers {
        assert!(
            [
                "authorization",
                "x-auth-token",
                "odata-version",
                "odata-maxversion",
                "content-type",
                "accept",
                "last-event-id",
                "host",
                "content-length"
            ]
            .contains(&name.as_str()),
            "{name} was forwarded to Redfish: {seen:?}"
        );
    }
}

/// Every response header and body, to search for leaked secrets.
async fn everything(response: axum::response::Response) -> (StatusCode, String) {
    let status = response.status();
    let mut text = format!("{:?}", response.headers());
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    text.push_str(std::str::from_utf8(&body).unwrap());
    (status, text)
}

#[tokio::test]
async fn redfish_proxy_forwards_the_sign_ins_session_token_and_nothing_else() {
    let (app, upstream) = proxied().await;
    let admin = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    let viewer = token_cookie(app.sessions.clone(), VIEWER, "viewer-session-token").await;
    for (cookie, token) in [(&admin, SESSION_TOKEN), (&viewer, "viewer-session-token")] {
        let response = bmc::router(app.clone())
            .oneshot(
                req("/redfish/v1/Systems/1", Some(cookie))
                    .header("accept", "application/json")
                    .header("x-forwarded-for", "203.0.113.9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["odata-version"], "4.0");
        assert!(response.headers().get("x-upstream-secret").is_none());
        assert!(response.headers().get("x-auth-token").is_none());
        assert!(
            response
                .headers()
                .get_all("set-cookie")
                .iter()
                .all(|value| !value.to_str().unwrap().contains("upstream"))
        );
        let (status, text) = everything(response).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains("\"PowerState\":\"On\""), "{text}");
        assert!(
            !text.contains(token),
            "the session token left the BMC: {text}"
        );
        let seen = upstream.seen().pop().unwrap();
        assert_eq!(seen.uri, "/redfish/v1/Systems/1");
        assert_eq!(seen.headers["x-auth-token"], token);
        assert!(!seen.headers.contains_key("authorization"));
        assert_eq!(seen.headers["accept"], "application/json");
        assert_forwarded_only_allowed_headers(&seen);
    }
    // The session's own view never includes the token either.
    let response = bmc::router(app.clone())
        .oneshot(
            req("/api/session", Some(&admin))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, text) = everything(response).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!text.contains(SESSION_TOKEN), "{text}");

    // Without either credential Redfish itself answers 401; an expired
    // session's cookie is not forwarded.
    let expired = cookie(app.sessions.clone(), SUBJECT, auth::now()).await;
    for cookie in [None, Some(expired.as_str())] {
        let response = bmc::router(app.clone())
            .oneshot(
                req("/redfish/v1/Systems/1", cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response.headers()["www-authenticate"]
                .to_str()
                .unwrap()
                .starts_with("Basic")
        );
    }
    assert!(
        upstream
            .seen()
            .iter()
            .all(|seen| !seen.headers.contains_key("cookie"))
    );

    // Redfish refusing the sign-in's session token means that the Redfish
    // session ended: so does the browser's.
    let (status, _) = get(&app, "/redfish/v1/Refused", &admin).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&app, "/api/session", &admin).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn cookie_mutations_need_origin_and_csrf_before_any_byte_reaches_redfish() {
    let (app, upstream) = proxied().await;
    let admin = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    let body = r#"{"ResetType":"Pause"}"#;
    for (origin, csrf) in [
        (None, Some("correct")),
        (Some("https://evil.example"), Some("correct")),
        (Some("null"), Some("correct")),
        (Some("https://vm.example"), None),
        (Some("https://vm.example"), Some("wrong")),
    ] {
        for method in ["POST", "PATCH", "DELETE"] {
            let mut request = req(RESET, Some(&admin))
                .method(method)
                .header("content-type", "application/json");
            if let Some(origin) = origin {
                request = request.header("origin", origin);
            }
            if let Some(csrf) = csrf {
                request = request.header("x-csrf-token", csrf);
            }
            let (status, _) = send(&app, request.body(Body::from(body)).unwrap()).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "{method} {origin:?} {csrf:?}"
            );
        }
    }
    // A cross-origin read with the cookie is refused too.
    let request = req("/redfish/v1/Systems/1", Some(&admin))
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::FORBIDDEN);
    // Bodies over Redfish's bounds are refused here.
    let large = format!(r#"{{"ResetType":"{}"}}"#, "x".repeat(4096));
    let (status, _) = send(&app, post(RESET, &admin, "correct", &large)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // Path traversal never reaches another upstream route.
    let request = req("/redfish/v1/../../readyz", Some(&admin))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        upstream.connections(),
        0,
        "refused requests reached Redfish"
    );
    assert!(upstream.seen().is_empty());

    let (status, _) = send(&app, post(RESET, &admin, "correct", body)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let seen = upstream.seen().pop().unwrap();
    assert_eq!((seen.method.as_str(), seen.uri.as_str()), ("POST", RESET));
    assert_eq!(seen.body, body.as_bytes());
    assert_eq!(seen.headers["content-type"], "application/json");
    assert_eq!(seen.headers["x-auth-token"], SESSION_TOKEN);
    assert_forwarded_only_allowed_headers(&seen);
}

#[tokio::test]
async fn proxied_event_streams_close_within_two_seconds_of_logout() {
    use futures_util::StreamExt;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    let (app, upstream) = proxied().await;
    let viewer = token_cookie(app.sessions.clone(), VIEWER, SESSION_TOKEN).await;
    let response = bmc::router(app.clone())
        .oneshot(
            req("/redfish/v1/EventService/SSE?after=5", Some(&viewer))
                .header("accept", "text/event-stream")
                .header("last-event-id", "6")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut body = response.into_body().into_data_stream();
    let mut seen = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !seen.contains("EventId") {
            let chunk = body.next().await.expect("stream ended").unwrap();
            seen.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    })
    .await
    .unwrap_or_else(|_| panic!("event not streamed: {seen}"));
    assert!(seen.contains("id: 7"), "{seen}");
    let request = upstream.seen().pop().unwrap();
    // The page's history cursor reaches Redfish with the reconnect header.
    assert_eq!(request.uri, "/redfish/v1/EventService/SSE?after=5");
    assert_eq!(request.headers["last-event-id"], "6");
    assert_eq!(request.headers["x-auth-token"], SESSION_TOKEN);
    assert!(!request.headers.contains_key("cookie"));
    assert_forwarded_only_allowed_headers(&request);
    assert_eq!(upstream.streams.load(Ordering::SeqCst), 1);
    assert_eq!(app.event_streams.available_permits(), 1);
    let drain = tokio::spawn(async move { while body.next().await.is_some() {} });
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(!drain.is_finished(), "the stream ended while signed in");
    let request = req("/auth/logout", Some(&viewer))
        .method("POST")
        .header("origin", "https://vm.example")
        .header("x-csrf-token", "correct")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, request).await.0, StatusCode::NO_CONTENT);
    let logged_out = Instant::now();
    tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .expect("the proxied stream outlived the session")
        .unwrap();
    assert!(logged_out.elapsed() < Duration::from_secs(2));
    assert_eq!(app.event_streams.available_permits(), 2);
    // The upstream stream is dropped with it.
    tokio::time::timeout(Duration::from_secs(2), async {
        while upstream.streams.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the upstream Redfish stream stayed open");
}

#[tokio::test]
async fn unreachable_redfish_is_a_named_503() {
    let mut app = app();
    app.redfish = bmc::proxy::Upstream::new(UNREACHABLE).unwrap();
    let admin = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    let (status, body) = get(&app, "/redfish/v1/Systems/1", &admin).await;
    assert_eq!(
        (status, body.as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "The VM's Redfish service is unavailable."
        )
    );
}

#[tokio::test]
async fn redfish_explicit_credentials_and_protocol_headers_are_transparent_without_cookie_fallback()
{
    let (app, upstream) = proxied().await;
    let browser = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    for (name, value) in [
        ("authorization", "Basic dmFsaWRhdG9yOnBhc3N3b3Jk"),
        ("x-auth-token", "explicit-redfish-session"),
    ] {
        let response = bmc::router(app.clone())
            .oneshot(
                req("/redfish/v1/Systems/1", Some(&browser))
                    .header(name, value)
                    .header("odata-version", "4.0")
                    .header("odata-maxversion", "4.0")
                    .header("origin", "https://evil.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let seen = upstream.seen().pop().unwrap();
        assert_eq!(seen.headers[name], value);
        assert_eq!(seen.headers["odata-version"], "4.0");
        assert_eq!(seen.headers["odata-maxversion"], "4.0");
        assert!(!seen.headers.contains_key("cookie"));
        assert!(!seen.headers.values().any(|v| {
            v.as_bytes()
                .windows(SESSION_TOKEN.len())
                .any(|w| w == SESSION_TOKEN.as_bytes())
        }));
        if name == "x-auth-token" {
            assert!(!seen.headers.contains_key("authorization"));
        }
        assert_forwarded_only_allowed_headers(&seen);
    }
    // Even empty/malformed/ambiguous credentials are Redfish's decision. They
    // cannot silently select the ambient browser's powerful login.
    for (name, value) in [
        ("authorization", ""),
        ("authorization", "garbage"),
        ("authorization", "Basic !!!"),
        ("x-auth-token", ""),
        ("x-auth-token", "invalid-session"),
    ] {
        let response = bmc::router(app.clone())
            .oneshot(
                req("/redfish/v1/Refused", Some(&browser))
                    .header(name, value)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(upstream.seen().pop().unwrap().headers[name], value);
    }
    let response = bmc::router(app.clone())
        .oneshot(
            req("/redfish/v1/Refused", Some(&browser))
                .header("authorization", "Basic first")
                .header("authorization", "Basic second")
                .header("x-auth-token", "first-session")
                .header("x-auth-token", "second-session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let seen = upstream.seen().pop().unwrap();
    assert_eq!(
        seen.headers
            .get_all("authorization")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["Basic first", "Basic second"]
    );
    assert_eq!(
        seen.headers
            .get_all("x-auth-token")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        ["first-session", "second-session"]
    );
    assert!(!seen.headers.contains_key("cookie"));
}

#[tokio::test]
async fn redfish_challenges_and_public_discovery_survive_the_bmc_proxy() {
    let (app, upstream) = proxied().await;
    let response = bmc::router(app.clone())
        .oneshot(
            req("/redfish/v1/Challenges", None)
                .header("x-auth-token", "invalid-session")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get_all("www-authenticate")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "Basic realm=\"qrab-redfish\", charset=\"UTF-8\"",
            "Basic realm=\"other\""
        ]
    );
    // Public discovery reaches Redfish without a cookie or manufactured token.
    let response = bmc::router(app.clone())
        .oneshot(req("/redfish/v1/", None).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = upstream.seen().pop().unwrap();
    assert!(!seen.headers.contains_key("cookie"));
    assert!(!seen.headers.contains_key("authorization"));
}

/// A Redfish session made through the bridge would outlive the browser
/// login, and its token would reach the page: whatever the credential, the
/// bridge refuses to create one and never returns a session token.
#[tokio::test]
async fn the_bridge_refuses_redfish_session_creation_with_every_credential() {
    let (app, upstream) = proxied().await;
    let browser = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    let password = r#"{"UserName":"validator","Password":"test-only-password"}"#;
    for path in [
        "/redfish/v1/SessionService/Sessions",
        "/redfish/v1/SessionService/Sessions/Members",
        "/redfish/v1/sessionservice/sessions",
        // Spellings a normalizing upstream routes to the same collection.
        "/redfish/v1/%53essionService/Sessions",
        "/redfish/v1//SessionService/Sessions",
        "/redfish/v1/SessionService%2fSessions",
    ] {
        let requests = [
            // Anonymous, with password credentials in the body.
            req(path, None)
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(password))
                .unwrap(),
            // A signed-in browser with its Origin and CSRF token, whose
            // sign-in's session token the bridge would otherwise forward.
            post(path, &browser, "correct", "{}"),
            // Explicit Basic and session credentials.
            req(path, None)
                .method("POST")
                .header("authorization", "Basic dmFsaWRhdG9yOnBhc3N3b3Jk")
                .body(Body::from("{}"))
                .unwrap(),
            req(path, None)
                .method("POST")
                .header("x-auth-token", "explicit-redfish-session")
                .body(Body::from("{}"))
                .unwrap(),
        ];
        for request in requests {
            let response = bmc::router(app.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
            assert!(response.headers().get("x-auth-token").is_none());
        }
    }
    assert!(upstream.seen().is_empty());
}

#[tokio::test]
async fn unsupported_redfish_methods_are_decided_by_redfish_not_the_bmc() {
    let (app, upstream) = proxied().await;
    let response = bmc::router(app.clone())
        .oneshot(
            req("/redfish/v1/Systems/1", None)
                .method("PUT")
                .header("x-auth-token", "explicit-redfish-session")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        response.headers()["allow"]
            .to_str()
            .unwrap()
            .contains("GET")
    );
    let seen = upstream.seen().pop().unwrap();
    assert_eq!(seen.method, "PUT");
    assert_eq!(seen.body, b"{}");
}

#[tokio::test]
async fn public_redfish_is_not_a_bmc_route_and_browser_bridge_strips_its_prefix() {
    let (app, upstream) = proxied().await;
    let browser = token_cookie(app.sessions.clone(), SUBJECT, SESSION_TOKEN).await;
    for path in [
        "/redfish",
        "/redfish/",
        "/redfish/v1/",
        "/redfish/v1/Systems/1",
    ] {
        // Deliberately bypass the browser_path helper: these are public URLs.
        let response = bmc::router(app.clone())
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("cookie", &browser)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert!(upstream.seen().is_empty());
    let response = bmc::router(app.clone())
        .oneshot(
            Request::builder()
                .uri("/bmc/redfish/v1/Systems/1?test=preserved")
                .header("cookie", &browser)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let seen = upstream.seen().pop().unwrap();
    assert_eq!(seen.uri, "/redfish/v1/Systems/1?test=preserved");
    assert_eq!(seen.headers["x-auth-token"], SESSION_TOKEN);
    assert!(!seen.headers.contains_key("cookie"));
}
