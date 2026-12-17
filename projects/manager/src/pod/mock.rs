//! The peers that the tests put in front of the manager's clients: a QEMU
//! monitor and a guest agent. A reply is the command's own return type, which
//! the mock writes as the release it reports would.
use qapi::qga::{GuestAgentCommandInfo, GuestAgentInfo, commands::GuestInfo};
use qapi_protocol::server::{QgaSession, QmpSession};
use serde::Serialize;
use tokio::net::UnixListener;

/// The release that both peers report unless a test needs another.
pub const RELEASE: (u32, u32, u32) = (11, 1, 3);

/// The monitor of a QEMU of `release`, ready for its first command.
pub async fn qemu(listener: &UnixListener, release: (u32, u32, u32)) -> QmpSession {
    let mut session = QmpSession::accept(listener).await.unwrap();
    let (major, minor, micro) = release;
    session.send_greeting(major, minor, micro).await.unwrap();
    session.negotiate().await.unwrap();
    session
}

/// The guest agent's side of a handshake, as an agent of `version`.
pub async fn greet(session: &mut QgaSession, version: &str) {
    session.handle_sync().await.unwrap();
    let (major, minor, micro) = qapi::parse_qga_version(version).unwrap();
    session.set_version(major, minor, micro);
    agent_answers(session, &GuestInfo::default(), &info(version, vec![])).await;
}

/// What an agent of `version` that lists `commands` says of itself.
pub fn info(version: &str, commands: Vec<GuestAgentCommandInfo>) -> GuestAgentInfo {
    let mut info = GuestAgentInfo::new(version.into());
    info.supported_commands = Some(commands);
    info
}

/// Expect `command` next, arguments included, and answer it.
pub async fn qemu_answers<C: qapi::QapiCommand>(
    session: &mut QmpSession,
    command: &C,
    returns: &C::Returns,
) where
    C::Returns: Serialize,
{
    let (name, arguments) = session.recv_command().await.unwrap();
    assert_eq!(name, C::NAME);
    assert_eq!(arguments, qapi::to_value(RELEASE, command).unwrap());
    session.send_reply::<C>(returns).await.unwrap();
}

/// [`qemu_answers`], for the guest agent.
pub async fn agent_answers<C: qapi::QapiCommand>(
    session: &mut QgaSession,
    command: &C,
    returns: &C::Returns,
) where
    C::Returns: Serialize,
{
    let (name, arguments) = session.recv_command().await.unwrap();
    assert_eq!(name, C::NAME);
    assert_eq!(arguments, qapi::to_value(RELEASE, command).unwrap());
    session.send_reply::<C>(returns).await.unwrap();
}
