//! Online growth of native iSCSI and raw block disks. Whoever grows a LUN or
//! volume names its new capacity in the file `<limits_dir>/disk_capacity`,
//! as `{"<disk id>": bytes}`, once the storage has it.
//! The manager calls `block_resize` on the disk's raw node only to grow it:
//! libiscsi re-reads the LUN capacity, a host device is re-measured, and both
//! refuse sizes the storage does not have; virtio-blk signals the guest.
//! Nothing is ever shrunk.
use super::{Config, hotplug::retry_delay_ms};
use crate::Result;
use qapi::commands::{BlockResize, QueryBlock};
use qapi_protocol::Qmp;
use std::collections::BTreeMap;

pub const CAPACITY_FILE: &str = "disk_capacity";

/// The QEMU raw node a native iSCSI disk is attached through.
pub fn node(id: &str) -> String {
    format!("iscsi-{id}")
}

/// The raw node of a configured disk, by kind.
fn node_of(config: &Config, id: &str) -> String {
    if config.block_disks.iter().any(|d| d.id == id) {
        super::block::node(id)
    } else {
        node(id)
    }
}

#[derive(Debug, Default)]
pub struct DiskGrowth {
    /// The capacity file's content last applied successfully.
    applied: Option<String>,
    failures: u32,
    retry_after_ms: Option<u64>,
}

/// Requested capacities for writable configured disks only.
pub fn requested(config: &Config, text: &str) -> BTreeMap<String, u64> {
    let Ok(map) = serde_json::from_str::<BTreeMap<String, u64>>(text) else {
        return BTreeMap::new();
    };
    map.into_iter()
        .filter(|(id, size)| {
            *size > 0
                && size.is_multiple_of(512)
                && i64::try_from(*size).is_ok()
                && (config
                    .iscsi_disks
                    .iter()
                    .any(|d| &d.id == id && !d.read_only)
                    || config
                        .block_disks
                        .iter()
                        .any(|d| &d.id == id && !d.read_only))
        })
        .collect()
}

/// One growth step per heartbeat. A failure retries with the hot-plug backoff;
/// a changed capacity file retries at once.
pub(super) async fn reconcile_at(config: &Config, qmp: &Qmp, growth: &mut DiskGrowth, now: u64) {
    let Some(hotplug) = &config.hotplug else {
        return;
    };
    let Ok(text) = std::fs::read_to_string(hotplug.limits_dir.join(CAPACITY_FILE)) else {
        return;
    };
    let text = text.trim().to_owned();
    let unchanged = growth.applied.as_deref() == Some(text.as_str());
    if unchanged || (growth.failures > 0 && growth.retry_after_ms.is_some_and(|t| now < t)) {
        return;
    }
    let wanted = requested(config, &text);
    let result = grow(config, qmp, &wanted).await;
    match result {
        Ok(grown) => {
            for (id, size) in grown {
                eprintln!(
                    "{}",
                    serde_json::json!({"event":"disk_grown","disk":id,"capacity_bytes":size})
                );
            }
            growth.applied = Some(text);
            growth.failures = 0;
            growth.retry_after_ms = None;
        }
        Err(error) => {
            growth.failures = growth.failures.saturating_add(1);
            let delay = retry_delay_ms(growth.failures);
            growth.retry_after_ms = Some(now.saturating_add(delay));
            eprintln!(
                "{}",
                serde_json::json!({"event":"disk_grow_failed","failures":growth.failures,"retry_in_ms":delay,"error":error.to_string()})
            );
        }
    }
}

pub(super) async fn reconcile(config: &Config, qmp: &Qmp, growth: &mut DiskGrowth) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    reconcile_at(config, qmp, growth, now).await
}

/// Capacities currently exposed by active QEMU drives, keyed by disk ID.
/// A missing drive is omitted until QMP reports it.
pub(super) async fn exposed(config: &Config, qmp: &Qmp) -> Result<BTreeMap<String, u64>> {
    let drives = qmp.execute(&QueryBlock::default()).await?;
    let mut sizes = BTreeMap::new();
    let names = config
        .block_disks
        .iter()
        .map(|disk| (disk.id.as_str(), super::block::node(&disk.id)))
        .chain(
            config
                .iscsi_disks
                .iter()
                .map(|disk| (disk.id.as_str(), node(&disk.id))),
        );
    for (id, name) in names {
        if let Some(size) = drives
            .iter()
            .filter_map(|drive| drive.inserted.as_ref())
            .find(|drive| super::inventory::node_name(drive) == Some(name.as_str()))
            .and_then(|drive| drive.image.as_ref())
            .map(|image| image.virtual_size)
            .filter(|size| *size >= 0)
        {
            sizes.insert(id.to_owned(), size as u64);
        }
    }
    Ok(sizes)
}

async fn grow(
    config: &Config,
    qmp: &Qmp,
    wanted: &BTreeMap<String, u64>,
) -> Result<Vec<(String, u64)>> {
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    // query-block reports the size exposed to the guest. A backing node can
    // already report the expanded device while virtio-blk still exposes the
    // old size until block_resize updates the active drive.
    let reported = exposed(config, qmp).await?;
    let mut grown = Vec::new();
    for (id, size) in wanted {
        let name = node_of(config, id);
        let current = reported.get(id).copied().ok_or_else(|| {
            crate::Error::Config(format!("active QEMU drive {name} has no reported capacity"))
        })?;
        let size = i64::try_from(*size).unwrap_or(i64::MAX);
        if size as u64 > current {
            let mut resize = BlockResize::new(size);
            resize.node_name = Some(name.clone());
            qmp.execute(&resize).await?;
            let confirmed = exposed(config, qmp).await?.get(id).copied();
            if confirmed != Some(size as u64) {
                return Err(crate::Error::Config(format!(
                    "active QEMU drive did not confirm {name} at {size} bytes"
                )));
            }
            grown.push((id.clone(), size as u64));
        }
    }
    Ok(grown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn config(dir: &Path) -> Config {
        std::fs::create_dir_all(dir.join("limits")).unwrap();
        let disk = |id: &str, read_only: bool| {
            serde_json::json!({"id":id,"portal":"192.0.2.1:3260","target":format!("iqn.2026-11.dev.qrab:qrab.disk.x.{id}"),
                "initiator_name":"iqn.2026-11.dev.qrab:qrab.vm.x","username":"u","password_file":"/run/qrab-auth/x/password","read_only":read_only})
        };
        serde_json::from_value(serde_json::json!({
            "kernel": "/unused", "runtime_dir": dir, "cpus": 1, "memory_mib": 512,
            "iscsi_disks": [disk("root", false), disk("media", true)],
            "hotplug": {"max_cpus": 1, "max_memory_mib": 512, "limits_dir": dir.join("limits"),
                "cgroup_dir": dir.join("cgroup"), "cpu_overhead_millis": 1000, "memory_overhead_mib": 512}
        }))
        .unwrap()
    }

    #[test]
    fn only_configured_writable_disks_with_sane_sizes_are_requested() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let wanted = requested(
            &config,
            r#"{"root":134217728,"media":134217728,"other":134217728}"#,
        );
        assert_eq!(wanted, BTreeMap::from([("root".into(), 134217728)]));
        assert!(requested(&config, r#"{"root":1}"#).is_empty());
        assert!(requested(&config, r#"{"root":-1}"#).is_empty());
        assert!(requested(&config, "").is_empty());
        assert!(requested(&config, "not json").is_empty());
    }

    #[test]
    fn writable_block_disks_grow_through_their_own_raw_node() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path());
        config.block_disks = serde_json::from_value(serde_json::json!([
            {"id":"data","path":"/dev/qrab/disk-data"},
            {"id":"image","path":"/dev/qrab/disk-image","read_only":true}
        ]))
        .unwrap();
        let wanted = requested(
            &config,
            r#"{"root":134217728,"data":268435456,"image":268435456}"#,
        );
        assert_eq!(
            wanted,
            BTreeMap::from([("data".into(), 268435456), ("root".into(), 134217728)])
        );
        assert_eq!(node_of(&config, "data"), "block-data");
        assert_eq!(node_of(&config, "root"), "iscsi-root");
    }

    #[tokio::test]
    async fn growth_resizes_only_upward_and_retries_failures_with_backoff() {
        use qapi_protocol::server::QmpSession;
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let socket = dir.path().join("qmp.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let resizes = Arc::new(Mutex::new(Vec::new()));
        let seen = resizes.clone();
        let fail = Arc::new(Mutex::new(true));
        let failing = fail.clone();
        let server = tokio::spawn(async move {
            let mut session = QmpSession::accept(&listener).await.unwrap();
            // QEMU 10.0 decodes `node-name` into node_name_legacy.
            session.send_greeting(10, 0, 13).await.unwrap();
            session.negotiate().await.unwrap();
            let mut size: i64 = 67108864;
            while let Ok((name, arguments)) = session.recv_command().await {
                match name.as_str() {
                    "query-block" => {
                        session.send_return(serde_json::json!([{
                            "device":"disk-root","type":"unknown","removable":false,"locked":false,
                            "inserted":{
                                "node-name":"iscsi-root","drv":"raw","encrypted":false,
                                "file":"iscsi","ro":false,
                                "image":{"filename":"iscsi","format":"raw","virtual-size":size},
                                "active":true,"backing_file_depth":0,
                                "detect_zeroes":"off","bps":0,"bps_rd":0,"bps_wr":0,
                                "iops":0,"iops_rd":0,"iops_wr":0,"write_threshold":0,
                                "cache":{"direct":false,"no-flush":false,"writeback":true}
                            }
                        }])).await.unwrap();
                    }
                    "block_resize" => {
                        seen.lock().unwrap().push(arguments.clone());
                        if *failing.lock().unwrap() {
                            session
                                .send_error("GenericError", "Cannot grow iSCSI devices")
                                .await
                                .unwrap();
                        } else {
                            size = arguments["size"].as_i64().unwrap();
                            session.send_return(serde_json::json!({})).await.unwrap();
                        }
                    }
                    _ => session.send_return(serde_json::json!({})).await.unwrap(),
                }
            }
        });
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let file = dir.path().join("limits").join(CAPACITY_FILE);
        let mut growth = DiskGrowth::default();
        // Equal size: nothing to do, and the file counts as applied.
        std::fs::write(&file, r#"{"root":67108864}"#).unwrap();
        reconcile_at(&config, &qmp, &mut growth, 0).await;
        assert!(resizes.lock().unwrap().is_empty());
        // A smaller size never shrinks the disk.
        std::fs::write(&file, r#"{"root":33554432}"#).unwrap();
        reconcile_at(&config, &qmp, &mut growth, 1000).await;
        assert!(resizes.lock().unwrap().is_empty());
        // Growth before the LUN grew fails and backs off.
        std::fs::write(&file, r#"{"root":134217728}"#).unwrap();
        reconcile_at(&config, &qmp, &mut growth, 2000).await;
        assert_eq!(growth.failures, 1);
        reconcile_at(&config, &qmp, &mut growth, 2500).await;
        assert_eq!(resizes.lock().unwrap().len(), 1, "waits out the backoff");
        *fail.lock().unwrap() = false;
        reconcile_at(&config, &qmp, &mut growth, 3000).await;
        assert_eq!(growth.failures, 0);
        let calls = resizes.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1]["node-name"], "iscsi-root");
        assert_eq!(calls[1]["size"], 134217728);
        // Applied: the same file content causes no further QMP traffic.
        reconcile_at(&config, &qmp, &mut growth, 4000).await;
        assert_eq!(resizes.lock().unwrap().len(), 2);
        qmp.shutdown().await;
        server.await.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires QRAB_TEST_QEMU for a real QMP block resize"]
    async fn real_qemu_confirms_guest_facing_raw_disk_growth() {
        use std::{fs::OpenOptions, process::Stdio};

        let qemu = std::env::var("QRAB_TEST_QEMU").expect("QRAB_TEST_QEMU");
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("disk.raw");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&disk)
            .unwrap()
            .set_len(32 << 20)
            .unwrap();
        let socket = dir.path().join("qmp.sock");
        let mut child = tokio::process::Command::new(qemu)
            .args(["-machine", "q35,accel=tcg", "-nodefaults", "-display", "none", "-S", "-m", "128"])
            .arg("-qmp")
            .arg(format!("unix:{},server=on,wait=off", socket.display()))
            .arg("-blockdev")
            .arg(serde_json::json!({"driver":"file","filename":disk,"node-name":"iscsi-root-dev","read-only":false}).to_string())
            .arg("-blockdev")
            .arg(r#"{"driver":"raw","file":"iscsi-root-dev","node-name":"iscsi-root","read-only":false}"#)
            .args(["-device", "virtio-blk-pci,drive=iscsi-root,id=disk-root,serial=root"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(socket.exists(), "QEMU did not open its QMP socket");
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let current = qmp.execute(&QueryBlock::default()).await.unwrap();
        assert_eq!(
            current[0]
                .inserted
                .as_ref()
                .unwrap()
                .image
                .as_ref()
                .unwrap()
                .virtual_size,
            32 << 20
        );

        OpenOptions::new()
            .write(true)
            .open(&disk)
            .unwrap()
            .set_len(64 << 20)
            .unwrap();
        let wanted = BTreeMap::from([("root".into(), 64 << 20)]);
        let grown = grow(&config(dir.path()), &qmp, &wanted).await.unwrap();
        assert_eq!(grown, vec![("root".into(), 64 << 20)]);
        let reported = qmp.execute(&QueryBlock::default()).await.unwrap();
        assert_eq!(
            reported[0]
                .inserted
                .as_ref()
                .unwrap()
                .image
                .as_ref()
                .unwrap()
                .virtual_size,
            64 << 20
        );
        qmp.shutdown().await;
        child.kill().await.unwrap();
        child.wait().await.unwrap();
    }
}
