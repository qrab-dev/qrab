//! The `/bmc/redfish/*` bridge to the VM's Redfish service, its single
//! management plane. A signed-in browser's request is authorized here (the
//! exact Origin and CSRF token for changes) and forwarded with the sign-in's
//! own Redfish credential. A request that brings Redfish credentials keeps
//! them, and Redfish judges them: they never fall back to a browser's
//! session. No cookie or identity header is sent on, and the bridge creates
//! no Redfish session: the one an account signs in with stays on the server
//! and ends with the sign-in.
use crate::{
    AppState, Failure,
    auth::{self, Principal, Role},
    config::Origin,
};
use anyhow::Context;
use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    response::Response,
};
use futures_util::{StreamExt, future::OptionFuture};
use serde::Deserialize;
use std::time::Duration;

/// Redfish's own request-body bound.
const REQUEST_LIMIT: usize = 4096;
/// The most of a Redfish answer that is held at once; event streams are not.
const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
/// Bound on a Redfish exchange, or on the start of an event stream.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on signing in, signing out, checking a session and the probes.
const SHORT_TIMEOUT: Duration = Duration::from_secs(10);
/// Redfish's event stream.
const SSE: &str = "/redfish/v1/eventservice/sse";
/// Redfish's session collection, where accounts sign in.
const SESSIONS: &str = "/redfish/v1/SessionService/Sessions";

const AUTH_TOKEN: HeaderName = HeaderName::from_static("x-auth-token");
/// The headers that carry a Redfish credential.
const CREDENTIALS: [HeaderName; 2] = [header::AUTHORIZATION, AUTH_TOKEN];
const REQUEST_HEADERS: [HeaderName; 5] = [
    header::CONTENT_TYPE,
    header::ACCEPT,
    HeaderName::from_static("last-event-id"),
    HeaderName::from_static("odata-version"),
    HeaderName::from_static("odata-maxversion"),
];
const RESPONSE_HEADERS: [HeaderName; 8] = [
    header::CONTENT_TYPE,
    HeaderName::from_static("odata-version"),
    header::LOCATION,
    header::ETAG,
    header::ALLOW,
    header::RETRY_AFTER,
    header::LINK,
    header::WWW_AUTHENTICATE,
];

/// The Redfish service. Every exchange has a connection of its own, with no
/// pooling, redirects or proxy.
#[derive(Clone)]
pub struct Upstream {
    origin: Origin,
}

impl Upstream {
    /// A Redfish on this host's loopback.
    ///
    /// ```
    /// use bmc::proxy::Upstream;
    /// assert!(Upstream::new("http://127.0.0.1:8081").is_ok());
    /// for refused in ["http://10.244.0.1:8081", "http://localhost:8081", "https://127.0.0.1:8081", "http://127.0.0.1:8081/redfish"] {
    ///     assert!(Upstream::new(refused).is_err(), "{refused}");
    /// }
    /// ```
    pub fn new(url: &str) -> anyhow::Result<Self> {
        let local = |origin: &Origin| origin.is_loopback() && origin.host != "localhost";
        Ok(Self {
            origin: Origin::parse(url)
                .filter(|origin| !origin.https && local(origin))
                .context("Redfish must be a plain HTTP origin on a loopback address")?,
        })
    }

    /// Sends `request`, whose URI is a path and query. The answer's body has
    /// the connection to itself until it ends or is dropped.
    async fn connect(&self, mut request: Request) -> anyhow::Result<Response> {
        let Origin { host, port, .. } = &self.origin;
        let authority = HeaderValue::try_from(format!("{host}:{port}"))?;
        request.headers_mut().insert(header::HOST, authority);
        let stream = tokio::net::TcpStream::connect((host.trim_matches(['[', ']']), *port)).await?;
        let stream = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(stream).await?;
        tokio::spawn(connection);
        Ok(sender.send_request(request).await?.map(Body::new))
    }

    /// The answer to `request`, which must begin within [`REQUEST_TIMEOUT`].
    async fn stream(&self, request: Request) -> Result<Response, Failure> {
        tokio::time::timeout(REQUEST_TIMEOUT, self.connect(request))
            .await
            .map_err(|_| Failure::redfish_timeout())?
            .map_err(|_| Failure::redfish_unavailable())
    }

    /// The whole answer to `request`, which must end within `timeout`.
    async fn fetch(
        &self,
        request: Request,
        timeout: Duration,
    ) -> Result<axum::http::Response<Bytes>, Failure> {
        let answer = async {
            let (parts, body) = self.connect(request).await?.into_parts();
            let body = axum::body::to_bytes(body, RESPONSE_LIMIT).await?;
            anyhow::Ok(axum::http::Response::from_parts(parts, body))
        };
        tokio::time::timeout(timeout, answer)
            .await
            .map_err(|_| Failure::redfish_timeout())?
            .map_err(|_| Failure::redfish_unavailable())
    }

    /// The status of a bodiless request.
    pub async fn status(
        &self,
        method: Method,
        path: &str,
        session: Option<&RedfishSession>,
    ) -> Result<StatusCode, Failure> {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(session) = session {
            request = request.header(AUTH_TOKEN, session.token.clone());
        }
        let request = request
            .body(Body::empty())
            .map_err(|_| Failure::internal())?;
        Ok(self.fetch(request, SHORT_TIMEOUT).await?.status())
    }

    /// Create a Redfish session for the account `username`: Redfish checks
    /// the password. A wrong name or password is 401, and so is a Redfish
    /// that refuses sign-ins for the moment; an unusable answer is 502.
    pub async fn sign_in(&self, username: &str, password: &str) -> Result<Account, Failure> {
        let body = serde_json::json!({"UserName": username, "Password": password}).to_string();
        let request = Request::post(SESSIONS)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(|_| Failure::internal())?;
        let reply = self.fetch(request, SHORT_TIMEOUT).await?;
        match reply.status() {
            StatusCode::CREATED => {}
            StatusCode::UNAUTHORIZED | StatusCode::BAD_REQUEST => {
                return Err(Failure::sign_in_refused());
            }
            status if status.is_server_error() => return Err(Failure::redfish_unavailable()),
            _ => return Err(Failure::unusable_sign_in()),
        }
        let session = RedfishSession::created(&reply).ok_or_else(Failure::unusable_sign_in)?;
        match Account::created(reply.body(), username) {
            Some((role, expires)) => Ok(Account {
                role,
                expires,
                session,
            }),
            None => {
                session.end(self).await;
                Err(Failure::unusable_sign_in())
            }
        }
    }
}

/// The Redfish session an account signed in with. It is kept only in the
/// server-side session record.
#[derive(Clone)]
pub struct RedfishSession {
    pub token: HeaderValue,
    /// The session's resource, under `/redfish/v1/SessionService/Sessions/`.
    pub location: String,
}

impl RedfishSession {
    /// The session that Redfish answered a sign-in with.
    fn created<B>(reply: &axum::http::Response<B>) -> Option<Self> {
        let token = reply.headers().get(AUTH_TOKEN)?.clone();
        let location = reply.headers().get(header::LOCATION)?.to_str().ok()?;
        let id = location.strip_prefix(SESSIONS)?.strip_prefix('/')?;
        let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        (!token.is_empty() && !id.is_empty() && id.bytes().all(plain)).then(|| Self {
            token,
            location: location.to_owned(),
        })
    }

    /// The header that carries it to Redfish.
    fn header(&self) -> (HeaderName, HeaderValue) {
        (AUTH_TOKEN, self.token.clone())
    }

    /// Whether it is still open in Redfish. Checking it counts as using it,
    /// so an open console keeps its Redfish session alive.
    pub async fn is_open(&self, redfish: &Upstream) -> bool {
        let status = redfish.status(Method::GET, &self.location, Some(self));
        matches!(status.await, Ok(StatusCode::OK))
    }

    /// End it in Redfish; a failure is logged, and Redfish ends an idle
    /// session by itself.
    pub async fn end(&self, redfish: &Upstream) {
        let status = redfish.status(Method::DELETE, &self.location, Some(self));
        match status.await {
            Ok(status) if status.is_success() || status == StatusCode::UNAUTHORIZED => {}
            Ok(status) => eprintln!("Redfish session not ended: {status}"),
            Err(failure) => eprintln!("Redfish session not ended: {}", failure.1),
        }
    }
}

/// What Redfish answered a sign-in with.
pub struct Account {
    pub role: Role,
    /// When Redfish ends the session, in Unix seconds.
    pub expires: u64,
    pub session: RedfishSession,
}

/// The parts of Redfish's new session that a sign-in uses.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Created {
    user_name: String,
    roles: Vec<String>,
    expiration_time: jiff::Timestamp,
}

impl Account {
    /// The role and expiry in Redfish's answer, which must be for the account
    /// asked for, with a role it knows and an expiry still ahead.
    fn created(body: &[u8], username: &str) -> Option<(Role, u64)> {
        let created: Created = serde_json::from_slice(body).ok()?;
        let has = |name: &str| created.roles.iter().any(|role| role == name);
        let role = if has("Administrator") {
            Role::Admin
        } else if has("ReadOnly") {
            Role::Viewer
        } else {
            return None;
        };
        let expires = u64::try_from(created.expiration_time.as_second()).ok()?;
        (created.user_name == username && expires > auth::now()).then_some((role, expires))
    }
}

/// `path` as the guards read it: percent-decoded, in lower case and without
/// repeated slashes, so that no spelling of a path gets past them. `None` if
/// it has a dot segment, even an encoded one. The request itself is forwarded
/// exactly as it arrived.
fn guarded(path: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let mut guarded = String::new();
    for segment in decoded.split('/').filter(|segment| !segment.is_empty()) {
        let segment = segment.to_ascii_lowercase();
        if segment == "." || segment == ".." || segment.contains("%2e") {
            return None;
        }
        guarded.push('/');
        guarded.push_str(&segment);
    }
    Some(guarded)
}

/// Whether a browser sent `headers` with Basic credentials, which it may have
/// attached by itself.
fn browser_basic(headers: &HeaderMap) -> bool {
    let basic = |value: &HeaderValue| {
        let scheme = value.as_bytes().split(|b| *b == b' ').next();
        scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic"))
    };
    (headers.contains_key(header::ORIGIN) || headers.contains_key("sec-fetch-site"))
        && headers.get_all(header::AUTHORIZATION).iter().any(basic)
}

/// The signed-in browser a request comes from, if it may make the request.
/// `None` goes on with the Redfish credentials it brings, however malformed,
/// or with none, for Redfish to answer.
fn signed_in(app: &AppState, parts: &Parts, read: bool) -> Result<Option<Principal>, Failure> {
    let headers = &parts.headers;
    if CREDENTIALS.iter().any(|name| headers.contains_key(name)) {
        return Ok(None);
    }
    let Ok(principal) = auth::user(app, headers) else {
        return Ok(None);
    };
    if !read {
        crate::mutation(app, headers, &principal)?;
    } else if headers.contains_key(header::ORIGIN) && !crate::same_origin(app, headers) {
        return Err(Failure::forbidden());
    }
    Ok(Some(principal))
}

fn copy(names: &[HeaderName], from: &HeaderMap, to: &mut HeaderMap) {
    for name in names {
        for value in from.get_all(name) {
            to.append(name, value.clone());
        }
    }
}

pub async fn forward(State(app): State<AppState>, request: Request) -> Result<Response, Failure> {
    let (parts, body) = request.into_parts();
    let target = parts.uri.path_and_query().map_or("", |uri| uri.as_str());
    let target = target.strip_prefix("/bmc").unwrap_or(target);
    let path = guarded(parts.uri.path())
        .and_then(|path| path.strip_prefix("/bmc").map(str::to_owned))
        .ok_or_else(|| Failure::bad_request("Invalid Redfish path."))?;
    // Redfish decides which methods a resource has.
    let method = &parts.method;
    let read = matches!(*method, Method::GET | Method::HEAD);
    if !read && browser_basic(&parts.headers) {
        return Err(Failure::forbidden());
    }
    if *method == Method::POST && path.starts_with("/redfish/v1/sessionservice") {
        return Err(Failure(
            StatusCode::FORBIDDEN,
            "Redfish sessions are not created through the BMC.",
        ));
    }
    let principal = signed_in(&app, &parts, read)?;
    let body = axum::body::to_bytes(body, REQUEST_LIMIT)
        .await
        .map_err(|_| {
            Failure(
                StatusCode::PAYLOAD_TOO_LARGE,
                "The request body is too large.",
            )
        })?;
    let mut upstream = Request::builder()
        .method(method)
        .uri(target)
        .body(Body::from(body))
        .map_err(|_| Failure::bad_request("Invalid Redfish path."))?;
    let headers = upstream.headers_mut();
    copy(&REQUEST_HEADERS, &parts.headers, headers);
    copy(&CREDENTIALS, &parts.headers, headers);
    if let Some(principal) = &principal {
        let (name, value) = principal.session.login.header();
        headers.insert(name, value);
    }

    let reply = if path == SSE {
        let permit = app.event_streams.clone().try_acquire_owned();
        let permit =
            permit.map_err(|_| Failure::unavailable("Too many live event streams are open."))?;
        let reply = app.redfish.stream(upstream).await?;
        // Logout, expiry or role loss ends a browser's stream; Redfish ends
        // the others.
        let ended = OptionFuture::from(principal.clone().map(|principal| {
            let app = app.clone();
            async move { principal.ended(&app).await }
        }));
        let ended = async move {
            if ended.await.is_none() {
                std::future::pending().await
            }
        };
        reply.map(|body| {
            let events = body.into_data_stream().take_until(Box::pin(ended));
            Body::from_stream(events.inspect(move |_| {
                let _held = &permit;
            }))
        })
    } else {
        let reply = app.redfish.fetch(upstream, REQUEST_TIMEOUT).await?;
        reply.map(Body::from)
    };

    let (reply, body) = reply.into_parts();
    if !read {
        let subject = principal.as_ref().map(|p| p.session.user.subject.as_str());
        eprintln!(
            "Redfish request proxied: subject={subject:?} method={method} path={path:?} status={}",
            reply.status.as_u16()
        );
    }
    if let Some(principal) = principal
        && reply.status == StatusCode::UNAUTHORIZED
    {
        // The account's Redfish session has ended, and the sign-in with it.
        app.sessions.remove(&principal.id);
        return Err(Failure::unauthorized());
    }
    let mut response = Response::new(body);
    *response.status_mut() = reply.status;
    copy(&RESPONSE_HEADERS, &reply.headers, response.headers_mut());
    Ok(response)
}
