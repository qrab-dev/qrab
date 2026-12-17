//! Console WebSocket admission and VNC stream lifetime.
use axum::http::StatusCode;
use bmc::auth;
use support::*;

mod support;

#[tokio::test]
async fn websocket_admission_checks_auth_and_origin_over_real_http() {
    let app = app();
    let cookie = cookie(app.sessions.clone(), SUBJECT, auth::now() + 60).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(axum::serve(listener, bmc::router(app)).into_future());
    use std::future::IntoFuture;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    for (cookie, origin, expected) in [
        (None, "https://vm.example", StatusCode::UNAUTHORIZED),
        (
            Some(cookie.as_str()),
            "https://evil.example",
            StatusCode::FORBIDDEN,
        ),
        (
            Some(cookie.as_str()),
            "https://vm.example",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let mut request = format!("ws://{address}/api/console")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("origin", origin.parse().unwrap());
        if let Some(cookie) = cookie {
            request
                .headers_mut()
                .insert("cookie", cookie.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(request).await.unwrap_err() {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), expected);
                if expected == StatusCode::SERVICE_UNAVAILABLE {
                    assert_eq!(
                        response.body().as_deref(),
                        Some(&b"The VM console is unavailable."[..])
                    );
                }
            }
            error => panic!("unexpected error {error}"),
        }
    }
    server.abort();
}

#[tokio::test]
async fn viewers_are_refused_at_console_websocket_admission() {
    let app = app();
    let viewer = cookie(app.sessions.clone(), VIEWER, auth::now() + 60).await;
    assert_viewers_refused(app, vec![viewer]).await;
}

/// Every one of `viewers` (session cookies) is refused the console.
async fn assert_viewers_refused(app: bmc::AppState, viewers: Vec<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    use std::future::IntoFuture;
    let server = tokio::spawn(axum::serve(listener, bmc::router(app)).into_future());
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    for viewer in viewers {
        let mut request = format!("ws://{address}/api/console")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("origin", "https://vm.example".parse().unwrap());
        request
            .headers_mut()
            .insert("cookie", viewer.parse().unwrap());
        match tokio_tungstenite::connect_async(request).await.unwrap_err() {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                assert_eq!(response.status(), StatusCode::FORBIDDEN)
            }
            error => panic!("unexpected error {error}"),
        }
    }
    server.abort();
}

#[tokio::test]
#[ignore = "requires QRAB_TEST_QEMU, QRAB_TEST_QEMU_DATA and QRAB_TEST_GUEST with console support"]
async fn real_vnc_streams_expire_and_are_revoked_without_browser_cooperation() {
    use futures_util::StreamExt;
    use std::future::IntoFuture;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let mut app = app();
    let runtime = tempfile::tempdir().unwrap();
    let guest = std::path::PathBuf::from(std::env::var_os("QRAB_TEST_GUEST").expect("guest path"));
    // As with --socket, console and actions cross the manager's control socket.
    let vm: manager::pod::Config = serde_json::from_value(serde_json::json!({
        "name":"bmc-test", "console":true, "qemu_binary":std::env::var("QRAB_TEST_QEMU").unwrap(),
        "kernel":guest.join("vmlinuz"), "initrd":guest.join("initramfs.gz"),
        "firmware_dir":std::env::var("QRAB_TEST_QEMU_DATA").unwrap(),
        "kernel_args":"console=tty0 console=ttyS0 rdinit=/init quiet", "runtime_dir":runtime.path(), "shutdown_grace_secs":0,
        "control_socket":true
    })).unwrap();
    let (_control, receiver) = manager::pod::control_channel();
    let remote = manager::pod::Remote::new(manager::pod::socket::socket_path(&vm));
    app.control = manager::pod::Backend::Socket(remote);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let probe = vm.clone();
    let runner = tokio::spawn(async move {
        manager::pod::run_controlled(
            vm,
            async {
                let _ = stopped.await;
            },
            receiver,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while manager::pod::probe(&probe, false).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(axum::serve(listener, bmc::router(app.clone())).into_future());
    for revoke in [false, true] {
        let cookie = cookie(
            app.sessions.clone(),
            SUBJECT,
            auth::now() + if revoke { 60 } else { 2 },
        )
        .await;
        let mut request = format!("ws://{address}/api/console")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("origin", "https://vm.example".parse().unwrap());
        request
            .headers_mut()
            .insert("cookie", cookie.parse().unwrap());
        let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        let banner = socket.next().await.unwrap().unwrap();
        assert!(matches!(banner, Message::Binary(ref bytes) if bytes.starts_with(b"RFB ")));
        if revoke {
            app.sessions.remove(session_id(&cookie)).unwrap();
        }
        // No browser polling, logout handler or client disconnect helps this test.
        tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(message) = socket.next().await {
                match message {
                    Err(_) | Ok(Message::Close(_)) => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("server retained an expired/revoked VNC connection");
    }
    assert_eq!(app.consoles.available_permits(), 4);
    // A graceful shutdown leaves the manager serving a powered-off VM; only
    // stopping the manager ends it.
    app.control
        .action(manager::pod::Action::Powerdown)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while app.control.status().await.unwrap().phase != manager::pod::Phase::Off {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let _ = stop.send(());
    let outcome = tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(outcome.reason, "shutdown-requested");
    server.abort();
}

#[tokio::test]
async fn an_account_session_lasts_while_its_redfish_session_does() {
    use std::time::{Duration, Instant};
    let app = app();
    let redfish = accounts().open();
    let cookie = cookie_with(
        app.sessions.clone(),
        SUBJECT,
        auth::now() + 60,
        redfish.clone(),
    )
    .await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(axum::http::header::COOKIE, cookie.parse().unwrap());
    let Ok(principal) = auth::user(&app, &headers) else {
        panic!("the admin session was refused");
    };
    assert!(principal.still_current(&app).await);
    // The console bridge and the event stream both end on this future.
    let started = Instant::now();
    let ended = tokio::spawn({
        let app = app.clone();
        async move { principal.ended(&app).await }
    });
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        !ended.is_finished(),
        "an open Redfish session ended the stream"
    );
    accounts().close(&redfish);
    tokio::time::timeout(Duration::from_secs(3), ended)
        .await
        .expect("the stream outlived its Redfish session")
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(1200));
}

/// The manager's control socket with a fake VNC server behind its console:
/// it sends an RFB banner and, when the console ends, reports every byte the
/// browser sent.
fn fake_vnc_manager(path: &std::path::Path) -> tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let _ = fake_vnc(stream, &mut received).await;
                let _ = sender.send(received);
            });
        }
    });
    receiver
}

async fn fake_vnc(
    mut stream: tokio::net::UnixStream,
    received: &mut Vec<u8>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(b"{\"protocol\":\"qrab-control\",\"version\":1,\"vm\":\"fake\",\"operations\":[\"console\"]}\n")
        .await?;
    let mut line = Vec::new();
    loop {
        match stream.read_u8().await? {
            b'\n' => break,
            byte => line.push(byte),
        }
    }
    let request: serde_json::Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(request["op"], "console");
    let reply = format!("{{\"v\":1,\"id\":{},\"result\":null}}\n", request["id"]);
    stream.write_all(reply.as_bytes()).await?;
    stream.write_all(b"RFB 003.008\n").await?;
    stream.read_to_end(received).await?;
    Ok(())
}

async fn closes_within(
    ws: &mut (
             impl futures_util::Stream<
        Item = tokio_tungstenite::tungstenite::Result<tokio_tungstenite::tungstenite::Message>,
    > + Unpin
         ),
    what: &str,
) {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        while let Some(Ok(message)) = ws.next().await {
            if matches!(message, Message::Close(_)) {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} left the console open"));
}

#[tokio::test]
async fn the_console_carries_bytes_unchanged_until_the_session_ends() {
    use futures_util::SinkExt;
    use std::future::IntoFuture;
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let runtime = tempfile::tempdir().unwrap();
    let socket = runtime.path().join("control.sock");
    let mut reports = fake_vnc_manager(&socket);
    let mut app = app();
    app.control = manager::pod::Backend::Socket(manager::pod::Remote::new(socket));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(axum::serve(listener, bmc::router(app.clone())).into_future());
    let console = |cookie: &str| {
        let mut request = format!("ws://{address}/api/console")
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("origin", "https://vm.example".parse().unwrap());
        headers.insert("cookie", cookie.parse().unwrap());
        request
    };
    async fn banner(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        let mut bytes = Vec::new();
        while bytes.len() < 12 {
            match ws.next().await {
                Some(Ok(Message::Binary(chunk))) => bytes.extend_from_slice(&chunk),
                other => panic!("console ended early: {other:?}"),
            }
        }
        assert_eq!(bytes, b"RFB 003.008\n");
    }
    let admin = cookie(app.sessions.clone(), SUBJECT, auth::now() + 600).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(console(&admin))
        .await
        .unwrap();
    banner(&mut ws).await;
    // Any bytes, split anywhere across frames: the BMC does not parse RFB.
    let sent: Vec<u8> = (0..=255).collect();
    for chunk in sent.chunks(7) {
        ws.send(Message::Binary(chunk.to_vec().into()))
            .await
            .unwrap();
    }
    ws.close(None).await.unwrap();
    let received = tokio::time::timeout(Duration::from_secs(5), reports.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, sent);
    // Ending the session closes the console without client cooperation.
    let short = cookie(app.sessions.clone(), SUBJECT, auth::now() + 60).await;
    let (mut ws, _) = tokio_tungstenite::connect_async(console(&short))
        .await
        .unwrap();
    banner(&mut ws).await;
    app.sessions.remove(session_id(&short)).unwrap();
    closes_within(&mut ws, "ending the session").await;
    server.abort();
}
