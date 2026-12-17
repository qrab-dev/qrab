#![deny(unsafe_code)]

pub mod pod;

/// Crate-level error type for manager.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration or validation error.
    #[error("{0}")]
    Config(String),
    /// Process spawn or lifecycle error.
    #[error("{0}")]
    Spawn(String),
    /// The supervisor is stopping the VM and accepts no further requests.
    #[error("VM is shutting down")]
    ShuttingDown,
    /// QEMU is not running: the VM is powered off and its manager waits for
    /// a power-on request.
    #[error("VM is powered off")]
    PoweredOff,
    /// The VM's manager answered a control request with an error that has no
    /// variant of its own, such as `unavailable` or `busy`. The request
    /// failed; the connection that carried it is healthy.
    #[error("control request failed ({code:?}): {message}")]
    Refused {
        code: pod::socket::ErrorCode,
        message: String,
    },
    /// The guest agent answered, but its answer or the guest's state does
    /// not allow the request, or the answer breaks the manager's bounds on
    /// untrusted guest data.
    #[error("guest agent: {0}")]
    GuestAgent(String),
    /// A guest agent request outlasted the manager's deadline after it was
    /// sent, so it may have run. The manager drops the session and
    /// resynchronizes before the next request.
    #[error("guest agent timed out after the request was sent; it may have run")]
    AgentTimeout,
    /// A value for a QMP request could not be encoded for QEMU's release.
    #[error("cannot encode a QMP request: {0}")]
    Encode(#[from] qapi::EncodeError),
    /// QMP/QGA protocol error. A reply that does not decode is quoted in its
    /// message, so the text here is cut short: the guest writes that reply.
    #[error("{}", brief(.0))]
    Protocol(#[from] qapi_protocol::Error),
    /// I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Crate-level Result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// The message of `error` on one line of at most 1024 characters.
fn brief(error: &qapi_protocol::Error) -> String {
    let text = error.to_string();
    let mut chars = text.chars().map(|c| if c.is_control() { ' ' } else { c });
    let mut brief: String = chars.by_ref().take(1024).collect();
    if chars.next().is_some() {
        brief.push('…');
    }
    brief
}
