//! Sign-in with Redfish accounts, cookie sessions, CSRF and Origin checks
//! and roles.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use bmc::auth;
use support::*;
use tower::ServiceExt;

mod support;

/// The values of a response's `Set-Cookie` headers.
fn set_cookies(response: &axum::response::Response) -> Vec<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

/// The page's own protection: without these every reflected Redfish body is
/// script on the BMC's origin, so a regression here is a security regression.
#[tokio::test]
async fn every_response_carries_the_pages_security_headers() {
    let app = app();
    for path in [
        "/",
        "/assets/boot.js",
        "/assets/style.css",
        "/healthz",
        "/api/session",
    ] {
        let request = req(path, None).body(Body::empty()).unwrap();
        let response = bmc::router(app.clone()).oneshot(request).await.unwrap();
        let headers = response.headers();
        assert_eq!(headers["cache-control"], "no-store", "{path}");
        assert_eq!(headers["x-content-type-options"], "nosniff", "{path}");
        assert_eq!(headers["referrer-policy"], "no-referrer", "{path}");
        assert_eq!(
            headers["content-security-policy"],
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            "{path}"
        );
    }
}

/// The page's files are served; the rest of the assets directory is not.
/// Three of them are contrib/build-console.sh's outputs, so the test serves a
/// directory of its own and passes in a checkout that has not built them.
#[tokio::test]
async fn the_page_serves_its_own_files_and_nothing_else_of_its_directory() {
    let assets = tempfile::tempdir().unwrap();
    for file in [
        "boot.js",
        "style.css",
        "favicon.svg",
        "qrab_console_wasm.js",
        "qrab_console_wasm_bg.wasm",
        "index.html",
    ] {
        std::fs::write(assets.path().join(file), file).unwrap();
    }
    let mut app = app();
    app.config.assets_dir = assets.path().to_path_buf();
    for (path, expected) in [
        ("/assets/boot.js", StatusCode::OK),
        ("/assets/style.css", StatusCode::OK),
        ("/assets/favicon.svg", StatusCode::OK),
        ("/assets/qrab_console_wasm.js", StatusCode::OK),
        ("/assets/qrab_console_wasm_bg.wasm", StatusCode::OK),
        ("/assets/index.html", StatusCode::NOT_FOUND),
        ("/assets/../Cargo.toml", StatusCode::NOT_FOUND),
    ] {
        let request = req(path, None).body(Body::empty()).unwrap();
        assert_eq!(send_bytes(&app, request).await.0, expected, "{path}");
    }
}

#[tokio::test]
async fn vm_apis_reject_missing_and_expired_sessions() {
    let app = app();
    for &path in API {
        for cookie in [
            None,
            Some(cookie(app.sessions.clone(), SUBJECT, auth::now()).await),
        ] {
            let response = bmc::router(app.clone())
                .oneshot(req(path, cookie.as_deref()).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }
}

#[tokio::test]
async fn mutations_need_both_csrf_and_exact_origin_before_reaching_vm() {
    let app = app();
    let cookie = cookie(app.sessions.clone(), SUBJECT, auth::now() + 60).await;
    for (origin, csrf) in [
        ("https://evil.example", "correct"),
        ("null", "correct"),
        ("https://vm.example", "wrong"),
    ] {
        for (path, body) in [("/auth/logout", "")] {
            let response = bmc::router(app.clone())
                .oneshot(
                    req(path, Some(&cookie))
                        .method("POST")
                        .header("content-type", "application/json")
                        .header("origin", origin)
                        .header("x-csrf-token", csrf)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }
    // The session survived every refused logout.
    assert_eq!(get(&app, "/api/session", &cookie).await.0, StatusCode::OK);
}

#[tokio::test]
async fn logout_revokes_the_server_session_and_its_redfish_session() {
    let app = app();
    let redfish = accounts().open();
    let cookie = cookie_with(
        app.sessions.clone(),
        SUBJECT,
        auth::now() + 60,
        redfish.clone(),
    )
    .await;
    let response = bmc::router(app.clone())
        .oneshot(
            req("/auth/logout", Some(&cookie))
                .method("POST")
                .header("origin", "https://vm.example")
                .header("x-csrf-token", "correct")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!accounts().is_open(&redfish));
    let response = bmc::router(app)
        .oneshot(
            req("/api/session", Some(&cookie))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// The configuration's viewer redaction is Redfish's (`Systems/1`
/// `Oem.Qrab.Configuration`); the BMC reports only the session's role.
#[tokio::test]
async fn cookie_sessions_report_the_listed_role() {
    let app = app();
    for (subject, role) in [(VIEWER, "viewer"), (SUBJECT, "admin")] {
        let session = cookie(app.sessions.clone(), subject, auth::now() + 60).await;
        let (status, body) = get(&app, "/api/session", &session).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["role"],
            role
        );
    }
}

#[test]
fn public_url_never_silently_enables_http() {
    for url in [
        "http://vm.example",
        "https://user@vm.example",
        "https://vm.example/path",
        "https://vm.example?x=y",
        "https://vm.example#x",
    ] {
        assert!(bmc::config::public_origin(url, false).is_err());
    }
    assert_eq!(
        bmc::config::public_origin("http://localhost:8080", true).unwrap(),
        "http://localhost:8080"
    );
    assert_eq!(
        bmc::config::public_origin("https://vm.example/", false).unwrap(),
        "https://vm.example"
    );
}

/// Management lives in Redfish: the BMC serves only `/api/session` and
/// `/api/console` besides the login, probes, assets and the `/redfish` proxy.
#[tokio::test]
async fn duplicate_management_routes_are_gone() {
    let app = app();
    let admin = cookie(app.sessions.clone(), SUBJECT, auth::now() + 60).await;
    for (method, path) in [
        ("GET", "/api/status"),
        ("GET", "/api/config"),
        ("GET", "/api/events"),
        ("GET", "/api/agent"),
        ("POST", "/api/action"),
        ("GET", "/api/resources"),
        ("GET", "/api/events/stream"),
        ("POST", "/api/agent/freeze"),
        ("POST", "/api/agent/thaw"),
        ("POST", "/api/agent/update"),
    ] {
        let request = req(path, Some(&admin))
            .method(method)
            .header("content-type", "application/json")
            .header("origin", "https://vm.example")
            .header("x-csrf-token", "correct")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(send(&app, request).await.0, StatusCode::NOT_FOUND, "{path}");
    }
}

/// The session cookie that a response sets: `name=value`.
fn session_cookie(response: &axum::response::Response) -> String {
    let cookies = set_cookies(response);
    let cookie = cookies
        .iter()
        .find(|cookie| cookie.starts_with("__Host-qrab-session="))
        .unwrap_or_else(|| panic!("no session cookie in {cookies:?}"));
    for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(flag), "{cookie}");
    }
    cookie.split_once(';').unwrap().0.to_owned()
}

#[tokio::test]
async fn a_redfish_account_signs_in_and_its_session_token_never_reaches_the_browser() {
    let app = app();
    for (account, role) in [(ADMIN_ACCOUNT, "admin"), (VIEWER_ACCOUNT, "viewer")] {
        let response = bmc::router(app.clone())
            .oneshot(sign_in(account, PASSWORD))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let cookie = session_cookie(&response);
        assert!(!format!("{:?}", response.headers()).contains("redfish-token"));
        let (status, body) = get(&app, "/api/session", &cookie).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["role"], role);
        assert_eq!(body["user"]["name"], account);
        assert_eq!(body["user"]["subject"], format!("local:{account}"));
        assert!(!body.to_string().contains("redfish-token"), "{body}");
        assert!(!body.to_string().contains(PASSWORD), "{body}");
    }
    assert!(
        accounts()
            .seen()
            .contains(&("POST".into(), "/redfish/v1/SessionService/Sessions".into()))
    );
}

#[tokio::test]
async fn wrong_passwords_and_other_origins_sign_nobody_in() {
    let app = app();
    for (account, password) in [
        (ADMIN_ACCOUNT, "wrong"),
        ("nobody", PASSWORD),
        (ADMIN_ACCOUNT, ""),
    ] {
        let response = bmc::router(app.clone())
            .oneshot(sign_in(account, password))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{account}");
        assert!(set_cookies(&response).is_empty(), "{account}");
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("name or password"),
            "{body:?}"
        );
    }
    // Only the page's own origin signs in, and only with the JSON it sends.
    let body = serde_json::json!({"username": ADMIN_ACCOUNT, "password": PASSWORD}).to_string();
    for (origin, content_type, body, expected) in [
        (
            None,
            "application/json",
            body.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("https://evil.example"),
            "application/json",
            body.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("null"),
            "application/json",
            body.clone(),
            StatusCode::FORBIDDEN,
        ),
        (
            Some("https://vm.example"),
            "text/plain",
            body.clone(),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some("https://vm.example"),
            "application/json",
            serde_json::json!({"username": ADMIN_ACCOUNT, "password": PASSWORD, "role": "admin"})
                .to_string(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/auth/login")
            .header("content-type", content_type);
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        let response = bmc::router(app.clone())
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{origin:?} {content_type}");
        assert!(set_cookies(&response).is_empty());
    }
}

#[tokio::test]
async fn signing_in_again_gets_a_new_session_and_ends_the_old_redfish_session() {
    let app = app();
    let old = accounts().open();
    let cookie = cookie_with(app.sessions.clone(), SUBJECT, auth::now() + 60, old.clone()).await;
    let mut request = sign_in(VIEWER_ACCOUNT, PASSWORD);
    request
        .headers_mut()
        .insert("cookie", cookie.parse().unwrap());
    let response = bmc::router(app.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let again = session_cookie(&response);
    assert_ne!(again, cookie);
    assert!(!accounts().is_open(&old));
    assert_eq!(
        get(&app, "/api/session", &cookie).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, body) = get(&app, "/api/session", &again).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"role\":\"viewer\""), "{body}");
}

#[tokio::test]
async fn a_redfish_session_ended_elsewhere_signs_the_browser_out() {
    let app = app();
    let redfish = accounts().open();
    let cookie = cookie_with(
        app.sessions.clone(),
        SUBJECT,
        auth::now() + 60,
        redfish.clone(),
    )
    .await;
    let (status, _) = get(&app, "/redfish/v1/Systems/1", &cookie).await;
    assert_eq!(status, StatusCode::OK);
    accounts().close(&redfish);
    let (status, _) = get(&app, "/redfish/v1/Systems/1", &cookie).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&app, "/api/session", &cookie).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_authorization_header_never_replaces_the_cookie_session() {
    let app = app();
    for &path in API {
        let request = req(path, None)
            .header("authorization", "Basic YWRtaW46cGFzc3dvcmQ=")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            send(&app, request).await.0,
            StatusCode::UNAUTHORIZED,
            "{path}"
        );
    }
    let viewer = cookie(app.sessions.clone(), VIEWER, auth::now() + 60).await;
    let request = req("/api/session", Some(&viewer))
        .header("authorization", "Basic YWRtaW46cGFzc3dvcmQ=")
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"role\":\"viewer\""), "{body}");
}
