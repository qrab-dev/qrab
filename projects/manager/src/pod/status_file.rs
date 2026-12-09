//! The runtime status file: the supervisor publishes its [`Status`] there,
//! and the `status`, `ready` and `live` commands read it.
use super::{
    Config,
    state::{Phase, Status, now_ms, start_ticks},
};
use crate::{Error, Result};
use std::io::Write;

pub(super) fn publish(config: &Config, status: &mut Status) -> Result<()> {
    status.observed_unix_ms = now_ms();
    let mut file = tempfile::NamedTempFile::new_in(&config.runtime_dir)?;
    serde_json::to_writer(&mut file, status)?;
    file.write_all(b"\n")?;
    file.as_file().sync_data()?;
    file.persist(config.runtime_dir.join("status.json"))
        .map_err(|e| Error::Io(e.error))?;
    config.status_sink.send(status);
    Ok(())
}

pub fn status(config: &Config) -> Result<Status> {
    Ok(serde_json::from_slice(&std::fs::read(
        config.runtime_dir.join("status.json"),
    )?)?)
}

/// Readiness means QMP reports running, not that guest applications are ready.
/// Liveness permits paused VMs, but both probes require a fresh QMP heartbeat
/// and exact manager/child process identities. No second QMP client is opened.
/// A powered-off VM, and one being powered on, off or cycled in place, is
/// live while its manager heartbeat is fresh, so a liveness check leaves the
/// manager running to serve the control requests that can power it on; it is
/// never ready.
pub fn probe(config: &Config, readiness: bool) -> Result<()> {
    let status = status(config)?;
    let age = now_ms()
        .checked_sub(status.observed_unix_ms)
        .ok_or_else(|| Error::Spawn("status timestamp is in the future".into()))?;
    let alive = |pid: Option<u32>, ticks: Option<u64>| {
        pid.zip(ticks)
            .is_some_and(|(pid, ticks)| start_ticks(pid).ok() == Some(ticks))
    };
    let healthy = match status.phase {
        Phase::Running => {
            alive(status.qemu_pid, status.qemu_start_ticks)
                && (config.tpm.is_none() || alive(status.swtpm_pid, status.swtpm_start_ticks))
                && (!readiness || status.ready)
        }
        Phase::Off => !readiness,
        Phase::Starting | Phase::Stopping => !readiness && status.relaunch,
        Phase::Exited | Phase::Failed => false,
    };
    if age > 5_000
        || start_ticks(status.manager_pid).ok() != Some(status.manager_start_ticks)
        || !healthy
    {
        return Err(Error::Spawn(
            "VM is not healthy or its status is stale".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Config, Status) {
        let dir = tempfile::tempdir().unwrap();
        let config = serde_json::from_value(serde_json::json!({
            "kernel": "/unused", "runtime_dir": dir.path()
        }))
        .unwrap();
        let pid = std::process::id();
        let ticks = start_ticks(pid).unwrap();
        let status = Status {
            phase: Phase::Running,
            ready: true,
            manager_pid: pid,
            manager_start_ticks: ticks,
            qemu_pid: Some(pid),
            qemu_start_ticks: Some(ticks),
            qemu_version: Some((11, 1, 3)),
            swtpm_pid: None,
            swtpm_start_ticks: None,
            run_state: Some("running".into()),
            observed_unix_ms: now_ms(),
            exit_code: None,
            detail: None,
            resize: None,
            disk_capacity_bytes: Default::default(),
            relaunch: false,
        };
        (dir, config, status)
    }

    fn write(config: &Config, status: &Status) {
        std::fs::write(
            config.runtime_dir.join("status.json"),
            serde_json::to_vec(status).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn readiness_requires_running_while_liveness_allows_a_paused_guest() {
        let (_dir, config, mut status) = fixture();
        write(&config, &status);
        probe(&config, true).unwrap();
        status.ready = false;
        status.run_state = Some("paused".into());
        write(&config, &status);
        probe(&config, false).unwrap();
        assert!(probe(&config, true).is_err());
    }

    #[test]
    fn stale_or_future_heartbeats_cannot_pass_probes() {
        let (_dir, config, mut status) = fixture();
        status.observed_unix_ms = now_ms().saturating_sub(60_000);
        write(&config, &status);
        assert!(probe(&config, false).is_err());
        status.observed_unix_ms = now_ms() + 60_000;
        write(&config, &status);
        assert!(probe(&config, false).is_err());
    }

    #[test]
    fn pid_reuse_and_terminal_phases_cannot_look_ready() {
        let (_dir, config, mut status) = fixture();
        status.qemu_start_ticks = status.qemu_start_ticks.map(|ticks| ticks + 1);
        write(&config, &status);
        assert!(probe(&config, true).is_err());
        status.qemu_start_ticks = Some(status.manager_start_ticks);
        status.phase = Phase::Exited;
        write(&config, &status);
        assert!(probe(&config, false).is_err());
    }

    #[test]
    fn a_powered_off_vm_is_live_but_never_ready_while_its_manager_serves() {
        let (_dir, config, mut status) = fixture();
        status.phase = Phase::Off;
        status.ready = false;
        status.qemu_pid = None;
        status.qemu_start_ticks = None;
        status.run_state = None;
        write(&config, &status);
        probe(&config, false).unwrap();
        assert!(probe(&config, true).is_err());
        // Off still needs the exact manager identity and a fresh heartbeat.
        status.manager_start_ticks += 1;
        write(&config, &status);
        assert!(probe(&config, false).is_err());
        status.manager_start_ticks -= 1;
        status.observed_unix_ms = now_ms().saturating_sub(60_000);
        write(&config, &status);
        assert!(probe(&config, false).is_err());
    }

    #[test]
    fn only_an_in_place_power_transition_keeps_starting_or_stopping_live() {
        let (_dir, config, mut status) = fixture();
        for phase in [Phase::Starting, Phase::Stopping] {
            status.phase = phase;
            status.qemu_pid = None;
            status.relaunch = false;
            write(&config, &status);
            assert!(
                probe(&config, false).is_err(),
                "{phase:?} at manager start/stop"
            );
            status.relaunch = true;
            write(&config, &status);
            probe(&config, false).unwrap();
            assert!(probe(&config, true).is_err());
        }
        // The phase serializes as `off`, and a false `relaunch` is left out.
        let value = serde_json::to_value(Phase::Off).unwrap();
        assert_eq!(value, "off");
        status.relaunch = false;
        assert!(
            serde_json::to_value(&status)
                .unwrap()
                .get("relaunch")
                .is_none()
        );
    }
}
