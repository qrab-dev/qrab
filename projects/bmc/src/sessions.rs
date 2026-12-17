//! The signed-in browser sessions. The browser holds only a random ID in an
//! HttpOnly cookie; the rest stays in this process's memory, at most 2048
//! sessions at once. A session ends after 15 minutes without a request, at
//! logout, or when its sign-in ends. Only a completed sign-in creates one.
use crate::auth::User;
use crate::proxy::RedfishSession;
use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// How long a session lasts without a request.
pub const IDLE: Duration = Duration::from_secs(15 * 60);
/// The most sessions at once.
pub const LIMIT: usize = 2048;

/// What a signed-in session holds.
#[derive(Clone)]
pub struct Session {
    pub user: User,
    /// The Redfish session the account signed in with, which the
    /// `/bmc/redfish/*` bridge forwards. It never reaches the browser.
    pub login: RedfishSession,
}

struct Entry {
    session: Session,
    idle_until: Instant,
}

#[derive(Clone)]
pub struct Sessions {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
    idle: Duration,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::with_idle(IDLE)
    }
}

impl Sessions {
    /// A store whose sessions last `idle` without a request.
    pub fn with_idle(idle: Duration) -> Self {
        Self {
            entries: Arc::default(),
            idle,
        }
    }

    /// Starts `session` under a new ID; `None` while the store is full.
    pub fn create(&self, session: Session) -> Option<String> {
        let mut entries = self.entries();
        let now = Instant::now();
        if entries.len() >= LIMIT {
            entries.retain(|_, entry| entry.idle_until > now);
        }
        if entries.len() >= LIMIT {
            return None;
        }
        let id = token();
        let idle_until = now + self.idle;
        entries.insert(
            id.clone(),
            Entry {
                session,
                idle_until,
            },
        );
        Some(id)
    }

    /// Session `id` for a request, which restarts its idle time.
    pub fn touch(&self, id: &str) -> Option<Session> {
        let mut entries = self.entries();
        let now = Instant::now();
        let entry = entries.get_mut(id).filter(|entry| entry.idle_until > now)?;
        entry.idle_until = now + self.idle;
        Some(entry.session.clone())
    }

    /// Session `id` without using it, as a stream's recheck reads it.
    pub fn get(&self, id: &str) -> Option<Session> {
        self.entries()
            .get(id)
            .filter(|entry| entry.idle_until > Instant::now())
            .map(|entry| entry.session.clone())
    }

    /// Ends session `id`, returning what it held.
    pub fn remove(&self, id: &str) -> Option<Session> {
        self.entries()
            .remove(id)
            .filter(|entry| entry.idle_until > Instant::now())
            .map(|entry| entry.session)
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// 128 random bits as 32 lower-case hex digits, for session IDs and CSRF
/// tokens.
pub fn token() -> String {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).expect("the operating system's random number generator failed");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The session cookie: `__Host-qrab-session` on an HTTPS origin, where it is
/// `Secure`, and `qrab-dev-session` on the plain-HTTP loopback origin.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-qrab-session"
    } else {
        "qrab-dev-session"
    }
}

/// The session ID that a request's cookies carry.
///
/// ```
/// use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
/// use bmc::sessions::from_headers;
/// let mut headers = HeaderMap::new();
/// let id = "0123456789abcdef0123456789abcdef";
/// let cookie = format!("theme=dark; __Host-qrab-session={id}");
/// headers.insert(COOKIE, HeaderValue::from_str(&cookie).unwrap());
/// assert_eq!(from_headers(&headers, true), Some(id));
/// assert_eq!(from_headers(&headers, false), None);
/// ```
pub fn from_headers(headers: &HeaderMap, secure: bool) -> Option<&str> {
    let name = cookie_name(secure);
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, id)| id)
}

/// The `Set-Cookie` value that gives the browser session `id`, or with
/// `None` removes the browser's session cookie.
pub fn set_cookie(id: Option<&str>, secure: bool) -> HeaderValue {
    let name = cookie_name(secure);
    let attributes = if secure {
        "Path=/; HttpOnly; SameSite=Lax; Secure"
    } else {
        "Path=/; HttpOnly; SameSite=Lax"
    };
    let value = match id {
        Some(id) => format!("{name}={id}; {attributes}"),
        None => format!("{name}=; Max-Age=0; {attributes}"),
    };
    HeaderValue::from_str(&value).expect("a cookie of name and hex digits")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Role;

    fn session() -> Session {
        let login = crate::proxy::RedfishSession {
            token: axum::http::HeaderValue::from_static("token"),
            location: String::new(),
        };
        Session {
            user: User {
                subject: "local:alice".into(),
                name: "alice".into(),
                csrf: token(),
                expires: u64::MAX,
                role: Role::Admin,
            },
            login,
        }
    }

    #[test]
    fn a_removed_session_stays_ended() {
        let store = Sessions::default();
        let id = store.create(session()).unwrap();
        assert!(store.touch(&id).is_some());
        assert!(store.remove(&id).is_some());
        assert!(store.touch(&id).is_none() && store.get(&id).is_none());
        assert!(store.remove(&id).is_none());
    }

    #[test]
    fn capacity_refuses_new_sessions_until_idle_ones_expire() {
        let store = Sessions::with_idle(Duration::from_millis(300));
        let ids: Vec<_> = (0..LIMIT)
            .map(|_| store.create(session()).unwrap())
            .collect();
        assert!(store.create(session()).is_none());
        std::thread::sleep(Duration::from_millis(350));
        assert!(store.get(&ids[0]).is_none());
        assert!(store.create(session()).is_some());
    }

    #[test]
    fn requests_extend_a_session_and_rechecks_do_not() {
        let store = Sessions::with_idle(Duration::from_millis(300));
        let id = store.create(session()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(store.touch(&id).is_some());
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            store.get(&id).is_some(),
            "the request restarted its idle time"
        );
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            store.get(&id).is_none(),
            "the recheck restarted its idle time"
        );
    }

    #[test]
    fn cookies_are_http_only_and_secure_on_https() {
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            set_cookie(Some(id), true),
            "__Host-qrab-session=0123456789abcdef0123456789abcdef; Path=/; HttpOnly; SameSite=Lax; Secure"
        );
        assert_eq!(
            set_cookie(None, false),
            "qrab-dev-session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax"
        );
    }
}
