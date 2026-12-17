//! Host side of the guest-agent channel: one task owns the QGA connection to
//! QEMU's private chardev socket and reconnects whenever the agent is absent,
//! restarting or desynchronized.
use crate::{Error, Result};
use qapi::qga::{
    GuestFsfreezeStatus,
    commands::{
        GuestFsfreezeFreeze, GuestFsfreezeFreezeList, GuestFsfreezeStatusCommand,
        GuestFsfreezeThaw, GuestInfo, GuestPing, GuestShutdown,
    },
};
use qapi_protocol::{ClientOptions, qga::Qga};
use qrab_guest_agent::proto::{QrabUpdateStatus, QrabUpdateTrigger, validate_update_args};
pub use qrab_guest_agent::proto::{UpdateState, UpdateStatus};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::{mpsc, oneshot, watch};

/// Connection state of the in-guest agent, as last observed by the manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentStatus {
    pub enabled: bool,
    pub connected: bool,
    pub version: Option<String>,
    pub connected_since_unix_ms: Option<u64>,
    pub last_seen_unix_ms: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FreezeState {
    Frozen,
    Thawed,
}

type Reply<T> = oneshot::Sender<Result<T>>;

pub(super) enum AgentOp {
    Ping(Reply<()>),
    Reboot(Reply<()>),
    Network(Reply<super::GuestNetworkSnapshot>),
    Firmware(Reply<super::FirmwareSnapshot>),
    SecureBootDatabases(Reply<super::SecureBootDatabaseSnapshot>),
    SecureBootUpdate(
        super::SecureBootUpdateRequest,
        Reply<super::SecureBootDatabaseSnapshot>,
    ),
    Boot(Reply<super::BootSnapshot>),
    BootNext(Option<String>, Reply<super::BootSnapshot>),
    FreezeStatus(Reply<FreezeState>),
    Freeze(Option<Vec<String>>, Reply<i64>),
    Thaw(Reply<i64>),
    UpdateTrigger(Vec<String>, Reply<UpdateStatus>),
    UpdateStatus(Reply<UpdateStatus>),
}

impl AgentOp {
    pub(super) fn fail(self, message: &str) {
        self.reject(|| Error::Spawn(message.to_owned()));
    }

    pub(super) fn reject(self, error: impl Fn() -> Error) {
        match self {
            Self::Ping(r) | Self::Reboot(r) => drop(r.send(Err(error()))),
            Self::Network(r) => drop(r.send(Err(error()))),
            Self::Firmware(r) => drop(r.send(Err(error()))),
            Self::SecureBootDatabases(r) | Self::SecureBootUpdate(_, r) => {
                drop(r.send(Err(error())))
            }
            Self::Boot(r) | Self::BootNext(_, r) => drop(r.send(Err(error()))),
            Self::FreezeStatus(r) => drop(r.send(Err(error()))),
            Self::Freeze(_, r) | Self::Thaw(r) => drop(r.send(Err(error()))),
            Self::UpdateTrigger(_, r) | Self::UpdateStatus(r) => drop(r.send(Err(error()))),
        }
    }

    fn abandoned(&self) -> bool {
        match self {
            Self::Ping(r) | Self::Reboot(r) => r.is_closed(),
            Self::Network(r) => r.is_closed(),
            Self::Firmware(r) => r.is_closed(),
            Self::SecureBootDatabases(r) | Self::SecureBootUpdate(_, r) => r.is_closed(),
            Self::Boot(r) | Self::BootNext(_, r) => r.is_closed(),
            Self::FreezeStatus(r) => r.is_closed(),
            Self::Freeze(_, r) | Self::Thaw(r) => r.is_closed(),
            Self::UpdateTrigger(_, r) | Self::UpdateStatus(r) => r.is_closed(),
        }
    }

    /// Arguments are validated before reaching the guest; the agent also
    /// enforces the same bound.
    fn validate(&self) -> Result<()> {
        if let Self::UpdateTrigger(args, _) = self {
            validate_update_args(args).map_err(Error::Config)?;
        }
        Ok(())
    }
}

/// Timeouts for the agent connection. A freeze can legitimately take
/// several seconds while dirty data is flushed; `read` bounds the
/// single-command status reads (ping, boot state, freeze status, update status)
/// and the periodic ping, which a healthy agent answers at once.
#[derive(Debug, Clone)]
pub(super) struct AgentTimings {
    pub handshake: Duration,
    pub command: Duration,
    pub read: Duration,
    pub retry: Duration,
    pub ping: Duration,
}

impl Default for AgentTimings {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(3),
            command: Duration::from_secs(20),
            read: Duration::from_secs(5),
            retry: Duration::from_secs(2),
            ping: Duration::from_secs(10),
        }
    }
}

/// Owned by the supervisor for one QEMU lifetime; dropping it stops the task.
pub(super) struct GuestAgent {
    ops: mpsc::Sender<AgentOp>,
    publisher: Arc<watch::Sender<AgentStatus>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for GuestAgent {
    fn drop(&mut self) {
        self.task.abort();
        self.publisher.send_modify(|s| {
            s.connected = false;
            s.connected_since_unix_ms = None;
        });
    }
}

impl GuestAgent {
    #[cfg(test)]
    pub(super) fn spawn(socket: PathBuf, timings: AgentTimings) -> Self {
        Self::spawn_publishing(
            socket,
            timings,
            Arc::new(watch::channel(Default::default()).0),
        )
    }

    /// Publish connection state into `status`, which readers (the control
    /// channel) observe without a supervisor round trip.
    pub(super) fn spawn_publishing(
        socket: PathBuf,
        timings: AgentTimings,
        publisher: Arc<watch::Sender<AgentStatus>>,
    ) -> Self {
        let (ops, receiver) = mpsc::channel(4);
        publisher.send_replace(AgentStatus {
            enabled: true,
            ..AgentStatus::default()
        });
        let task = tokio::spawn(worker(socket, timings, receiver, publisher.clone()));
        Self {
            ops,
            publisher,
            task,
        }
    }

    #[cfg(test)]
    pub(super) fn status(&self) -> AgentStatus {
        self.publisher.borrow().clone()
    }

    /// Never waits: a busy agent queue is reported instead of stalling the
    /// supervisor loop.
    pub(super) fn submit(&self, op: AgentOp) {
        if let Err(Error::Config(message)) = op.validate() {
            return op.reject(|| Error::Config(message.clone()));
        }
        match self.ops.try_send(op) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(op)) => op.fail("guest agent is busy"),
            Err(mpsc::error::TrySendError::Closed(op)) => op.fail("guest agent task stopped"),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn worker(
    socket: PathBuf,
    timings: AgentTimings,
    mut ops: mpsc::Receiver<AgentOp>,
    status: Arc<watch::Sender<AgentStatus>>,
) {
    let options = ClientOptions::default()
        .with_connect_timeout(Duration::from_secs(1))
        .with_handshake_timeout(timings.handshake)
        .with_command_timeout(timings.command)
        .with_max_message_bytes(1024 * 1024);
    loop {
        // Requests queue during one bounded handshake attempt. QEMU accepts
        // the socket even when no agent runs, so absence shows as a timeout.
        match Qga::connect_with_options(&socket, options.clone()).await {
            Ok(qga) => {
                let version = qga.version();
                status.send_modify(|s| {
                    s.connected = true;
                    s.version = Some(format!("{}.{}.{}", version.0, version.1, version.2));
                    s.connected_since_unix_ms = Some(now_ms());
                    s.last_seen_unix_ms = s.connected_since_unix_ms;
                    s.last_error = None;
                });
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"guest_agent_connected","version":version})
                );
                if !serve(qga, &timings, &mut ops, &status).await {
                    return;
                }
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"guest_agent_disconnected","error":status.borrow().last_error})
                );
            }
            Err(error) => status.send_modify(|s| {
                s.connected = false;
                s.last_error = Some(Error::from(error).to_string());
            }),
        }
        let retry = tokio::time::sleep(timings.retry);
        tokio::pin!(retry);
        loop {
            tokio::select! {
                _ = &mut retry => break,
                op = ops.recv() => match op {
                    Some(op) => op.fail("guest agent is not connected"),
                    None => return,
                },
            }
        }
    }
}

/// Returns false when the op channel closed and the worker should end.
async fn serve(
    mut qga: Qga,
    timings: &AgentTimings,
    ops: &mut mpsc::Receiver<AgentOp>,
    status: &watch::Sender<AgentStatus>,
) -> bool {
    let mut ping = tokio::time::interval(timings.ping);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    loop {
        let healthy = tokio::select! {
            op = ops.recv() => match op {
                Some(op) if op.abandoned() => continue,
                Some(op) => execute(&mut qga, op, timings.read).await,
                None => return false,
            },
            _ = ping.tick() => {
                let ping = tokio::time::timeout(timings.read, qga.execute(&GuestPing::default())).await;
                expire(&mut qga, ping).map_err(|e| e.to_string())
            }
        };
        match healthy {
            Ok(()) => status.send_modify(|s| s.last_seen_unix_ms = Some(now_ms())),
            Err(error) => status.send_modify(|s| s.last_error = Some(error)),
        }
        if qga.is_closed() {
            status.send_modify(|s| {
                s.connected = false;
                s.connected_since_unix_ms = None;
            });
            return true;
        }
    }
}

/// A read that outlasted its deadline may still be answered by the guest:
/// cancellation never cancels remote work. Its session is dropped so the
/// worker reconnects and resynchronizes with a fresh `guest-sync-delimited`
/// nonce, which discards the late reply, before the channel is reused.
fn expire<T, E: Into<Error>>(
    qga: &mut Qga,
    read: std::result::Result<std::result::Result<T, E>, tokio::time::error::Elapsed>,
) -> Result<T> {
    match read {
        Ok(result) => result.map_err(Into::into),
        Err(_) => {
            qga.shutdown();
            Err(Error::AgentTimeout)
        }
    }
}

/// Executes one request and reports whether the agent answered at all; a
/// valid agent error still proves the session is alive. Status reads are
/// bounded by `limit`; every other request by the QGA command timeout.
async fn execute(qga: &mut Qga, op: AgentOp, limit: Duration) -> std::result::Result<(), String> {
    fn finish<T, E: Into<Error>>(
        reply: Reply<T>,
        result: std::result::Result<T, E>,
    ) -> std::result::Result<(), String> {
        let result = result.map_err(Into::into);
        let alive = match &result {
            Ok(_) | Err(Error::Protocol(qapi_protocol::Error::Remote(_))) => Ok(()),
            Err(error) => Err(error.to_string()),
        };
        let _ = reply.send(result);
        alive
    }
    use tokio::time::timeout;
    match op {
        AgentOp::Ping(reply) => {
            let read = timeout(limit, qga.execute(&GuestPing::default())).await;
            finish(reply, expire(qga, read))
        }
        AgentOp::Reboot(reply) => finish(reply, reboot(qga).await),
        AgentOp::Network(reply) => finish(reply, super::GuestNetworkSnapshot::query(qga).await),
        AgentOp::Firmware(reply) => finish(reply, super::FirmwareSnapshot::query(qga).await),
        AgentOp::SecureBootDatabases(reply) => {
            finish(reply, super::SecureBootDatabaseSnapshot::query(qga).await)
        }
        AgentOp::SecureBootUpdate(request, reply) => finish(
            reply,
            super::SecureBootDatabaseSnapshot::update(qga, request).await,
        ),
        AgentOp::Boot(reply) => {
            let read = timeout(limit, super::BootSnapshot::query(qga)).await;
            finish(reply, expire(qga, read))
        }
        AgentOp::BootNext(reference, reply) => {
            finish(reply, super::BootSnapshot::set_next(qga, reference).await)
        }
        AgentOp::FreezeStatus(reply) => {
            let read = timeout(limit, qga.execute(&GuestFsfreezeStatusCommand::default())).await;
            let result = expire(qga, read);
            finish(reply, result.and_then(freeze_state))
        }
        AgentOp::Freeze(Some(mountpoints), reply) => {
            let mut command = GuestFsfreezeFreezeList::default();
            command.mountpoints = Some(mountpoints);
            finish(reply, qga.execute(&command).await)
        }
        AgentOp::Freeze(None, reply) => {
            finish(reply, qga.execute(&GuestFsfreezeFreeze::default()).await)
        }
        AgentOp::Thaw(reply) => finish(reply, qga.execute(&GuestFsfreezeThaw::default()).await),
        AgentOp::UpdateTrigger(args, reply) => {
            finish(reply, qga.execute(&QrabUpdateTrigger { args }).await)
        }
        AgentOp::UpdateStatus(reply) => {
            let read = timeout(limit, qga.execute(&QrabUpdateStatus {})).await;
            finish(reply, expire(qga, read))
        }
    }
}

fn freeze_state(state: GuestFsfreezeStatus) -> Result<FreezeState> {
    match state {
        GuestFsfreezeStatus::Frozen => Ok(FreezeState::Frozen),
        GuestFsfreezeStatus::Thawed => Ok(FreezeState::Thawed),
        // `error`, which QEMU 1.1 removed, or a state newer than this code.
        state => Err(Error::GuestAgent(format!(
            "guest reported the filesystem freeze state {state:?}"
        ))),
    }
}

/// Deliver a native graceful reboot request. The protocol has no success
/// response; completion is established only by later guest/QMP observations.
async fn reboot(qga: &mut Qga) -> Result<()> {
    let info = qga.execute(&GuestInfo::default()).await?;
    if !info
        .supported_commands
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .any(|command| command.name == "guest-shutdown" && command.enabled)
    {
        return Err(Error::GuestAgent("guest-shutdown is unavailable".into()));
    }
    if freeze_state(qga.execute(&GuestFsfreezeStatusCommand::default()).await?)?
        == FreezeState::Frozen
    {
        return Err(Error::GuestAgent("guest filesystems are frozen".into()));
    }
    let mut shutdown = GuestShutdown::default();
    shutdown.mode = Some("reboot".into());
    Ok(qga.send_no_response(&shutdown).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::mock::{agent_answers, greet, info};
    use qapi::{QapiCommand, qga::GuestAgentCommandInfo};
    use qapi_protocol::server::QgaSession;
    use tokio::net::UnixListener;

    fn fast() -> AgentTimings {
        AgentTimings {
            handshake: Duration::from_millis(300),
            command: Duration::from_millis(500),
            read: Duration::from_millis(300),
            retry: Duration::from_millis(50),
            ping: Duration::from_secs(3600),
        }
    }

    async fn call<T>(agent: &GuestAgent, make: impl FnOnce(Reply<T>) -> AgentOp) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        agent.submit(make(tx));
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("reply")
            .expect("sender kept")
    }

    async fn accept(listener: &UnixListener) -> QgaSession {
        let mut session = QgaSession::accept(listener).await.unwrap();
        greet(&mut session, "11.1.3-qrab").await;
        session
    }

    /// `guest-shutdown` as an agent lists it, which never answers it.
    fn shutdown(enabled: bool) -> GuestAgentCommandInfo {
        let mut command = GuestAgentCommandInfo::new(enabled, GuestShutdown::NAME.into());
        command.success_response = Some(false);
        command
    }

    async fn wait_connected(agent: &GuestAgent, connected: bool) {
        for _ in 0..200 {
            if agent.status().connected == connected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("agent connected state did not become {connected}");
    }

    #[tokio::test]
    async fn absent_agent_fails_fast_then_connects_and_serves_requests() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qga.sock");
        let agent = GuestAgent::spawn(path.clone(), fast());
        let error = call(&agent, AgentOp::Ping).await.unwrap_err();
        assert!(error.to_string().contains("not connected"), "{error}");
        assert!(!agent.status().connected);
        assert!(agent.status().last_error.is_some());

        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let mut session = accept(&listener).await;
            let mut freeze = GuestFsfreezeFreezeList::default();
            freeze.mountpoints = Some(vec!["/data".into()]);
            let update = QrabUpdateTrigger {
                args: vec!["v2".into()],
            };
            let started = UpdateStatus {
                state: UpdateState::Running,
                run_id: 4,
                args: update.args.clone(),
                started_unix_ms: Some(1),
                hook_installed: true,
                agent_version: "0.1.0".into(),
                ..Default::default()
            };
            agent_answers(&mut session, &GuestPing::default(), &()).await;
            agent_answers(&mut session, &freeze, &1).await;
            agent_answers(
                &mut session,
                &GuestFsfreezeStatusCommand::default(),
                &GuestFsfreezeStatus::Frozen,
            )
            .await;
            agent_answers(&mut session, &GuestFsfreezeThaw::default(), &1).await;
            agent_answers(&mut session, &update, &started).await;
            let (name, _) = session.recv_command().await.unwrap();
            assert_eq!(name, QrabUpdateStatus::NAME);
            session
                .send_error(
                    "CommandNotFound",
                    "Command qrab-update-status has been disabled",
                )
                .await
                .unwrap();
            // Keep the session open until the client is done.
            let _ = session.recv_command().await;
        });
        wait_connected(&agent, true).await;
        assert_eq!(agent.status().version.as_deref(), Some("11.1.3"));
        call(&agent, AgentOp::Ping).await.unwrap();
        assert_eq!(
            call(&agent, |r| AgentOp::Freeze(Some(vec!["/data".into()]), r))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            call(&agent, AgentOp::FreezeStatus).await.unwrap(),
            FreezeState::Frozen
        );
        assert_eq!(call(&agent, AgentOp::Thaw).await.unwrap(), 1);
        let started = call(&agent, |r| AgentOp::UpdateTrigger(vec!["v2".into()], r))
            .await
            .unwrap();
        assert_eq!((started.state, started.run_id), (UpdateState::Running, 4));
        match call(&agent, AgentOp::UpdateStatus).await {
            Err(Error::Protocol(qapi_protocol::Error::Remote(e))) => {
                assert_eq!(e.class, "CommandNotFound")
            }
            other => panic!("{other:?}"),
        }
        // A valid agent error leaves the session connected.
        assert!(agent.status().connected);
        drop(agent);
        server.abort();
    }

    #[tokio::test]
    async fn invalid_update_arguments_never_reach_the_guest() {
        let dir = tempfile::tempdir().unwrap();
        let agent = GuestAgent::spawn(dir.path().join("qga.sock"), fast());
        let error = call(&agent, |r| AgentOp::UpdateTrigger(vec!["--evil".into()], r))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Config(_)), "{error}");
    }

    #[tokio::test]
    async fn restarted_agent_is_resynchronized_after_a_lost_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qga.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let agent = GuestAgent::spawn(path, fast());
        let server = tokio::spawn(async move {
            // The first agent instance dies before answering the ping.
            let mut first = accept(&listener).await;
            let _ = first.recv_command().await.unwrap();
            drop(first);
            let mut second = accept(&listener).await;
            agent_answers(&mut second, &GuestFsfreezeThaw::default(), &0).await;
            let _ = second.recv_command().await;
        });
        wait_connected(&agent, true).await;
        assert!(call(&agent, AgentOp::Ping).await.is_err());
        wait_connected(&agent, false).await;
        wait_connected(&agent, true).await;
        assert_eq!(call(&agent, AgentOp::Thaw).await.unwrap(), 0);
        drop(agent);
        server.abort();
    }
    #[tokio::test]
    async fn an_abandoned_read_still_consumes_its_own_late_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qga.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let agent = GuestAgent::spawn(path, fast());
        let server = tokio::spawn(async move {
            let mut session = accept(&listener).await;
            let (name, _) = session.recv_command().await.unwrap();
            assert_eq!(name, GuestFsfreezeStatusCommand::NAME);
            // Answered after its caller gave up, but within the read bound.
            tokio::time::sleep(Duration::from_millis(150)).await;
            let frozen = GuestFsfreezeStatus::Frozen;
            session
                .send_reply::<GuestFsfreezeStatusCommand>(&frozen)
                .await
                .unwrap();
            agent_answers(
                &mut session,
                &GuestFsfreezeStatusCommand::default(),
                &GuestFsfreezeStatus::Thawed,
            )
            .await;
            let _ = session.recv_command().await;
        });
        wait_connected(&agent, true).await;
        let since = agent.status().connected_since_unix_ms;
        let (reply, abandoned) = oneshot::channel();
        agent.submit(AgentOp::FreezeStatus(reply));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), abandoned)
                .await
                .is_err()
        );
        assert_eq!(
            call(&agent, AgentOp::FreezeStatus).await.unwrap(),
            FreezeState::Thawed
        );
        // The same session served both: no reconnect was needed.
        assert_eq!(agent.status().connected_since_unix_ms, since);
        drop(agent);
        server.abort();
    }

    #[tokio::test]
    async fn a_reply_of_the_wrong_type_does_not_fill_the_status() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qga.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let agent = GuestAgent::spawn(path, fast());
        let server = tokio::spawn(async move {
            let mut session = accept(&listener).await;
            let (name, _) = session.recv_command().await.unwrap();
            assert_eq!(name, "qrab-update-status");
            let state = format!("\u{1b}[2J\n{}", "x".repeat(10_000));
            let reply = serde_json::json!({"state": state});
            session.send_return(reply).await.unwrap();
            let _ = session.recv_command().await;
        });
        wait_connected(&agent, true).await;
        let error = call(&agent, AgentOp::UpdateStatus).await.unwrap_err();
        let shown = agent.status().last_error.unwrap();
        for text in [error.to_string(), shown] {
            assert!(text.contains("unknown variant"), "{text}");
            assert!(text.chars().count() <= 1025, "{} bytes", text.len());
            assert!(!text.contains(char::is_control), "{text:?}");
        }
        drop(agent);
        server.abort();
    }

    #[tokio::test]
    async fn an_expired_read_resynchronizes_past_its_late_reply() {
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("qga.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let timings = fast();
        let agent = GuestAgent::spawn(path, timings.clone());
        let server = tokio::spawn(async move {
            let mut first = accept(&listener).await;
            let (name, _) = first.recv_command().await.unwrap();
            assert_eq!(name, "guest-fsfreeze-status");
            // The guest is still working on it when the host gives up.
            assert!(first.recv_command().await.is_err());
            // The guest's virtio-serial stream outlives the host connection, so
            // its late reply and a reply to an older sync reach the next one.
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"{\"return\": \"frozen\"}\n\xff{\"return\": 7}\n")
                .await
                .unwrap();
            let mut second = QgaSession::from_stream(stream);
            greet(&mut second, "11.1.3").await;
            agent_answers(
                &mut second,
                &GuestFsfreezeStatusCommand::default(),
                &GuestFsfreezeStatus::Thawed,
            )
            .await;
            let _ = second.recv_command().await;
        });
        wait_connected(&agent, true).await;
        let started = std::time::Instant::now();
        let error = call(&agent, AgentOp::FreezeStatus).await.unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
        // The status-read bound, not the longer command bound, applied.
        assert!(
            started.elapsed() < timings.command,
            "{:?}",
            started.elapsed()
        );
        wait_connected(&agent, false).await;
        wait_connected(&agent, true).await;
        assert_eq!(
            call(&agent, AgentOp::FreezeStatus).await.unwrap(),
            FreezeState::Thawed
        );
        drop(agent);
        server.abort();
    }

    #[tokio::test]
    async fn graceful_reboot_delivers_native_shutdown_without_waiting_for_a_response() {
        let (host, guest) = tokio::net::UnixStream::pair().unwrap();
        let server = tokio::spawn(async move {
            let mut session = QgaSession::from_stream(guest);
            greet(&mut session, "11.1.3").await;
            let commands = info("11.1.3", vec![shutdown(true)]);
            agent_answers(&mut session, &GuestInfo::default(), &commands).await;
            agent_answers(
                &mut session,
                &GuestFsfreezeStatusCommand::default(),
                &GuestFsfreezeStatus::Thawed,
            )
            .await;
            let (name, args) = session.recv_command().await.unwrap();
            assert_eq!(name, GuestShutdown::NAME);
            assert_eq!(args, serde_json::json!({"mode":"reboot"}));
            // No success reply exists for guest-shutdown. The client closes
            // this session and must later reconnect; delivery cannot be replayed.
            assert!(
                tokio::time::timeout(Duration::from_secs(1), session.recv_command())
                    .await
                    .unwrap()
                    .is_err()
            );
        });
        let mut qga = Qga::from_stream(host).await.unwrap();
        let (reply, response) = oneshot::channel();
        execute(&mut qga, AgentOp::Reboot(reply), Duration::from_secs(5))
            .await
            .unwrap();
        response.await.unwrap().unwrap();
        assert!(qga.is_closed());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn graceful_reboot_is_not_sent_when_disabled_frozen_or_freeze_status_errors() {
        for (enabled, state) in [(false, "thawed"), (true, "frozen"), (true, "error")] {
            let (host, guest) = tokio::net::UnixStream::pair().unwrap();
            let server = tokio::spawn(async move {
                let mut session = QgaSession::from_stream(guest);
                greet(&mut session, "11.1.3").await;
                let commands = info("11.1.3", vec![shutdown(enabled)]);
                agent_answers(&mut session, &GuestInfo::default(), &commands).await;
                if enabled {
                    let (name, _) = session.recv_command().await.unwrap();
                    assert_eq!(name, GuestFsfreezeStatusCommand::NAME);
                    // By hand: no release since 1.1 has the "error" state.
                    session.send_return(state.into()).await.unwrap();
                }
                // A successful subsequent ping proves no response-less reboot
                // was dispatched and the preflight failure kept framing intact.
                agent_answers(&mut session, &GuestPing::default(), &()).await;
            });
            let mut qga = Qga::from_stream(host).await.unwrap();
            assert!(reboot(&mut qga).await.is_err());
            assert!(!qga.is_closed());
            qga.execute(&GuestPing::default()).await.unwrap();
            server.await.unwrap();
        }
    }
}
