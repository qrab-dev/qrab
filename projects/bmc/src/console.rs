use crate::{AppState, Failure, auth};
use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::HeaderMap,
    response::Response,
};
use futures_util::{SinkExt, StreamExt};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

/// How often the bridge writes to an otherwise quiet browser, so that a
/// console whose browser vanished is released in about a minute instead of
/// holding its permit until the session idles out.
const KEEPALIVE: Duration = Duration::from_secs(30);

/// Admission authenticates before the upgrade. Cookie sessions need the exact
/// Origin.
pub async fn upgrade(
    State(app): State<AppState>,
    principal: auth::Principal,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, Failure> {
    let allowed = crate::same_origin(&app, &headers);
    let user = &principal.session.user;
    if !allowed || user.role != auth::Role::Admin {
        return Err(Failure::forbidden());
    }
    let permit = app
        .consoles
        .clone()
        .try_acquire_owned()
        .map_err(|_| Failure::unavailable("Too many consoles are open for this VM."))?;
    let stream = app
        .control
        .console()
        .await
        .map_err(|error| Failure::vm(&error, "The VM console is unavailable."))?;
    eprintln!("VM console connected: subject={:?}", user.subject);
    Ok(ws
        .protocols(["binary"])
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            bridge(socket, stream, app, principal).await;
        }))
}

/// Carries RFB both ways unchanged; QEMU's VNC server parses it.
/// Ends at logout or expiry, and when the account's Redfish session ends.
async fn bridge(ws: WebSocket, stream: UnixStream, app: AppState, principal: auth::Principal) {
    let (mut tx, mut rx) = ws.split();
    let (mut read, mut write) = stream.into_split();
    // Neither direction is detached. Dropping either copy future also drops
    // its stream half, including during backpressure or shutdown cancellation.
    let to_vnc = async {
        while let Some(Ok(message)) = rx.next().await {
            match message {
                Message::Binary(bytes) => {
                    match tokio::time::timeout(Duration::from_secs(5), write.write_all(&bytes))
                        .await
                    {
                        Ok(Ok(())) => {}
                        _ => break,
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
    };
    let to_ws = async {
        let mut bytes = vec![0; 16 * 1024];
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.tick().await;
        loop {
            // A browser that disappeared without closing its socket holds a
            // console until a write to it fails, so one is attempted even
            // while the VM's display is quiet.
            let filled = tokio::select! {
                read = read.read(&mut bytes) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => Some(n),
                },
                _ = keepalive.tick() => None,
            };
            let message = match filled {
                Some(n) => Message::Binary(bytes[..n].to_vec().into()),
                None => Message::Ping(Vec::new().into()),
            };
            match tokio::time::timeout(Duration::from_secs(5), tx.send(message)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
    };
    tokio::select! {
        _=to_vnc => {}, _=to_ws => {},
        _=principal.ended(&app) => {},
    }
    eprintln!(
        "VM console disconnected: subject={:?}",
        principal.session.user.subject
    );
}
