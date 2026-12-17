//! Browser sign-in and cookie sessions. A user signs in with the name and
//! password of one of Redfish's local accounts: the BMC creates a Redfish
//! session with them and keeps its token only in the server-side session
//! record, so Redfish remains the only place that checks a password and
//! decides the role.
use crate::{
    AppState, Failure,
    sessions::{self, Session},
};
use axum::{
    Json,
    extract::{FromRequestParts, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header::SET_COOKIE, request::Parts},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a signed-in user may do: a viewer reads, an admin also changes the
/// VM and opens its console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Admin,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct User {
    /// `local:` and the name of the Redfish account.
    pub subject: String,
    pub name: String,
    /// The token that a cookie session's changes must carry.
    pub csrf: String,
    pub expires: u64,
    /// The role Redfish reported for the account at sign-in.
    pub role: Role,
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Starts `session` under a new ID, ending the session the browser had, and
/// returns its cookie and the session it replaced. A sign-in never keeps a
/// session ID that existed before it.
fn begin(
    app: &AppState,
    headers: &HeaderMap,
    session: Session,
) -> Result<(axum::http::HeaderValue, Option<Session>), Failure> {
    let https = app.config.https();
    let id = app
        .sessions
        .create(session)
        .ok_or_else(|| Failure::unavailable("Too many browsers are signed in to this BMC."))?;
    let previous = sessions::from_headers(headers, https).and_then(|id| app.sessions.remove(id));
    Ok((sessions::set_cookie(Some(&id), https), previous))
}

/// The name and password a Redfish account signs in with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    username: String,
    password: String,
}

/// Signs in with a Redfish account: Redfish checks the name and password
/// and creates a session, whose token stays in the server-side session
/// record. Only the exact browser origin may sign in, so another site
/// cannot sign a browser in to an account of its choosing.
pub async fn password_login(
    State(app): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<Credentials>, JsonRejection>,
) -> Result<Response, Failure> {
    if !crate::same_origin(&app, &headers) {
        return Err(Failure::forbidden());
    }
    let Json(Credentials { username, password }) =
        body.map_err(|_| Failure::bad_request("Send the name and password as JSON."))?;
    let account = app.redfish.sign_in(&username, &password).await?;
    let role = account.role;
    let subject = format!("local:{username}");
    let user = User {
        subject: subject.clone(),
        name: username,
        csrf: sessions::token(),
        expires: account.expires,
        role,
    };
    let login = account.session;
    let started = begin(
        &app,
        &headers,
        Session {
            user,
            login: login.clone(),
        },
    );
    // A sign-in that could not start ends its Redfish session, and signing in
    // again ends the one it replaced.
    let ended = match &started {
        Ok((_, previous)) => previous.as_ref().map(|previous| &previous.login),
        Err(_) => Some(&login),
    };
    if let Some(ended) = ended {
        ended.end(&app.redfish).await;
    }
    let (cookie, _) = started?;
    eprintln!("BMC operator signed in: subject={subject:?} role={role:?}");
    Ok(([(SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response())
}

/// An authenticated, authorized caller, as an extractor from the request's
/// cookie session.
#[derive(Clone)]
pub struct Principal {
    /// The session's ID.
    pub id: String,
    pub session: Session,
}

impl Principal {
    /// Whether a long-lived stream may continue: its session is unexpired and
    /// still in the store, and the account's Redfish session still open.
    pub async fn still_current(&self, app: &AppState) -> bool {
        if self.session.user.expires <= now() {
            return false;
        }
        app.sessions.get(&self.id).is_some() && self.session.login.is_open(&app.redfish).await
    }

    /// Resolves when a stream admitted for this principal must end, which is
    /// checked once a second.
    pub async fn ended(&self, app: &AppState) {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.tick().await;
        while self.still_current(app).await {
            interval.tick().await;
        }
    }
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, Failure> {
        user(app, &parts.headers)
    }
}

/// The signed-in browser's session; a missing or expired one is 401. Using
/// the session restarts its idle time.
pub fn user(app: &AppState, headers: &HeaderMap) -> Result<Principal, Failure> {
    let id =
        sessions::from_headers(headers, app.config.https()).ok_or_else(Failure::unauthorized)?;
    let session = app
        .sessions
        .touch(id)
        .filter(|session| session.user.expires > now())
        .ok_or_else(Failure::unauthorized)?;
    Ok(Principal {
        id: id.to_owned(),
        session,
    })
}
