//! Asynchronous runs of the single fixed update hook.
use crate::proto::{MAX_UPDATE_OUTPUT_BYTES, UpdateState, UpdateStatus, validate_update_args};
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::process::{Pid, Signal, kill_process_group};
use std::{
    io::{ErrorKind, Read},
    os::unix::process::{CommandExt, ExitStatusExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct HookPolicy {
    pub path: PathBuf,
    /// Production agents require root ownership; tests run unprivileged.
    pub require_root: bool,
    pub timeout: Duration,
}

/// How often a run's thread looks at the hook and its output.
const POLL: Duration = Duration::from_millis(20);

/// The end of a hook's output, at most [`MAX_UPDATE_OUTPUT_BYTES`] of it.
#[derive(Default)]
struct Tail {
    bytes: Vec<u8>,
    truncated: bool,
    /// Every write end of the pipe is closed, or the pipe failed.
    ended: bool,
}

impl Tail {
    /// The most that one call to [`Tail::drain`] reads, so a hook that
    /// writes without pause cannot keep its run's thread from the deadline.
    const DRAIN_CHUNKS: usize = 256;

    /// Take what a non-blocking `reader` holds now. Returns whether the
    /// output has ended.
    fn drain(&mut self, reader: &mut impl Read) -> bool {
        let mut chunk = [0u8; 4096];
        for _ in 0..Self::DRAIN_CHUNKS {
            if self.ended {
                break;
            }
            match reader.read(&mut chunk) {
                Ok(0) => self.ended = true,
                Ok(n) => {
                    self.bytes.extend_from_slice(&chunk[..n]);
                    if self.bytes.len() > MAX_UPDATE_OUTPUT_BYTES {
                        let excess = self.bytes.len() - MAX_UPDATE_OUTPUT_BYTES;
                        self.bytes.drain(..excess);
                        self.truncated = true;
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => self.ended = true,
            }
        }
        self.ended
    }
}

pub struct Updater {
    policy: HookPolicy,
    status: Arc<Mutex<UpdateStatus>>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Updater {
    pub fn new(policy: HookPolicy) -> Self {
        Self {
            policy,
            status: Arc::new(Mutex::new(UpdateStatus {
                agent_version: env!("CARGO_PKG_VERSION").into(),
                ..UpdateStatus::default()
            })),
        }
    }

    pub fn hook_ready(&self) -> Result<(), String> {
        crate::sys::check_hook(&self.policy.path, self.policy.require_root)
    }

    pub fn running(&self) -> bool {
        self.status.lock().unwrap().state == UpdateState::Running
    }

    pub fn status(&self) -> UpdateStatus {
        let mut status = self.status.lock().unwrap().clone();
        status.hook_installed = self.hook_ready().is_ok();
        status
    }

    pub fn trigger(&self, args: Vec<String>) -> Result<UpdateStatus, String> {
        validate_update_args(&args)?;
        self.hook_ready()?;
        let mut status = self.status.lock().unwrap();
        if status.state == UpdateState::Running {
            return Err(format!("update run {} is still running", status.run_id));
        }
        let (mut reader, writer) = std::io::pipe().map_err(|e| format!("pipe: {e}"))?;
        // The read end has an open file description of its own, so this
        // does not change how the hook writes.
        fcntl_setfl(&reader, OFlags::NONBLOCK).map_err(|e| format!("pipe: {e}"))?;
        let run_id = status.run_id + 1;
        let mut command = Command::new(&self.policy.path);
        command
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("QRAB_UPDATE_RUN_ID", run_id.to_string())
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(|e| format!("pipe: {e}"))?)
            .stderr(writer)
            .process_group(0);
        let mut child = command
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.policy.path.display()))?;
        // Drop the parent's copies of the write end so EOF follows hook exit.
        drop(command);
        *status = UpdateStatus {
            state: UpdateState::Running,
            run_id,
            args,
            started_unix_ms: Some(now_ms()),
            hook_installed: true,
            agent_version: status.agent_version.clone(),
            ..UpdateStatus::default()
        };
        let snapshot = status.clone();
        drop(status);
        let shared = self.status.clone();
        let timeout = self.policy.timeout;
        // One thread per run collects the output and waits for the hook, and
        // ends with the run. It never blocks on the pipe, which a daemonized
        // descendant may hold open long after the hook has exited.
        std::thread::spawn(move || {
            let mut output = Tail::default();
            let deadline = Instant::now() + timeout;
            let (exit, error) = loop {
                output.drain(&mut reader);
                match child.try_wait() {
                    Ok(Some(exit)) => break (Some(exit), None),
                    Ok(None) if Instant::now() >= deadline => {
                        // The hook leads its own process group, so its
                        // descendants stop too.
                        let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
                        break (child.wait().ok(), Some("update hook timed out".to_owned()));
                    }
                    Ok(None) => std::thread::sleep(POLL),
                    Err(e) => break (None, Some(format!("wait failed: {e}"))),
                }
            };
            // Output written just before the exit may still be in flight.
            let collected = Instant::now() + Duration::from_secs(1);
            while !output.drain(&mut reader) && Instant::now() < collected {
                std::thread::sleep(POLL);
            }
            // Closing the read end tells a descendant that still writes to
            // it that nobody is listening.
            drop(reader);
            let Tail {
                bytes, truncated, ..
            } = output;
            let mut status = shared.lock().unwrap();
            status.finished_unix_ms = Some(now_ms());
            status.exit_code = exit.and_then(|e| e.code());
            status.signal = exit.and_then(|e| e.signal());
            status.output = String::from_utf8_lossy(&bytes).into_owned();
            status.output_truncated = truncated;
            status.state = if error.is_none() && exit.is_some_and(|e| e.success()) {
                UpdateState::Succeeded
            } else {
                UpdateState::Failed
            };
            status.error = error.or_else(|| {
                exit.filter(|e| !e.success())
                    .map(|e| format!("update hook exited with {e}"))
            });
            eprintln!(
                "qrab-guest-agent: update run {} finished: {:?}",
                status.run_id, status.state
            );
        });
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn wait_for<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(value) = check() {
                return value;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_finished_run_lets_go_of_a_pipe_that_a_descendant_holds_open() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("update-hook");
        let verdict = dir.path().join("verdict");
        // The descendant outlives the hook with the pipe as its stdout, then
        // writes to it: the write fails once the agent has closed its end.
        std::fs::write(
            &hook,
            format!(
                "#!/bin/sh\n\
                 (trap '' PIPE; sleep 3\n\
                 if echo late 2>/dev/null; then v=open; else v=closed; fi\n\
                 echo $v >'{verdict}.tmp'\n\
                 mv '{verdict}.tmp' '{verdict}') &\n\
                 echo done\n",
                verdict = verdict.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let updater = Updater::new(HookPolicy {
            path: hook,
            require_root: false,
            timeout: Duration::from_secs(30),
        });
        updater.trigger(Vec::new()).unwrap();
        let status = wait_for("the run to finish", || {
            Some(updater.status()).filter(|status| status.state != UpdateState::Running)
        });
        assert_eq!(status.state, UpdateState::Succeeded, "{status:?}");
        assert_eq!(status.output, "done\n");
        let verdict = wait_for("the descendant's write", || {
            std::fs::read_to_string(&verdict).ok()
        });
        assert_eq!(verdict, "closed\n", "the agent still holds the pipe");
    }

    #[test]
    fn a_tail_keeps_the_end_of_the_output_and_reports_its_end() {
        let mut tail = Tail::default();
        let mut input = std::io::Cursor::new(vec![b'x'; MAX_UPDATE_OUTPUT_BYTES + 10]);
        while !tail.drain(&mut input) {}
        assert_eq!(tail.bytes.len(), MAX_UPDATE_OUTPUT_BYTES);
        assert!(tail.truncated);
    }
}
