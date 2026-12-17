//! Guest NICs while QEMU runs. The manager re-reads its config file (the VM
//! ConfigMap, which the kubelet refreshes in place) and attaches, detaches
//! and re-attaches tap NICs over QMP on their `nicport<slot>` root ports:
//! qrab-node-agent's descriptors go to QEMU with `getfd`, then `netdev_add` and
//! `device_add`; removal is `device_del`, the guest's unplug, then
//! `netdev_del`. A NIC whose anchor Pod was replaced (qrab-node-agent's `probe`
//! names another Pod or network namespace) is re-plugged with fresh queues.
use super::{Config, config::Nic, hotplug::retry_delay_ms};
use crate::{Error, Result};
use qapi::{
    NetClientDriver, NetdevBranch, NetdevTapOptions,
    commands::{Closefd, DeviceAdd, DeviceDel, NetdevAdd, NetdevDel, QomList},
};
use qapi_protocol::Qmp;
use serde_json::{Map, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use tokio::time::Instant;

/// How often attached NICs' anchors are probed.
pub const PROBE_EVERY: Duration = Duration::from_secs(5);
/// How long a guest may take to release an unplugged NIC before the
/// manager asks again.
pub const UNPLUG_PATIENCE: Duration = Duration::from_secs(30);
/// How long one step waits for qrab-node-agent. A slower answer is
/// abandoned (a late grant's descriptors are closed) and the step retried,
/// so the status heartbeat stays fresh for the liveness probe.
const AGENT_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Attached {
    mac: String,
    slot: u8,
    /// Opaque Pod/namespace token for the queues QEMU holds.
    anchor: Option<String>,
}

/// The NICs of one QEMU run.
#[derive(Debug, Default)]
pub(super) struct Nics {
    attached: BTreeMap<String, Attached>,
    /// The slots detached NICs held, which they take again while free.
    released: BTreeMap<String, u8>,
    /// `device_del` sent, waiting for the guest to release the device.
    removing: BTreeMap<String, Instant>,
    /// Detached because their anchor changed; attach again at once.
    reattach: BTreeSet<String>,
    failures: u32,
    retry_at: Option<Instant>,
    probed_at: Option<Instant>,
    /// The last failure, which the tests read; each failure is also logged
    /// (`nic_change_failed`).
    pub detail: Option<String>,
}

impl Nics {
    /// The NICs QEMU booted with, and the anchors their queues came from.
    pub fn booted(config: &Config, anchors: &BTreeMap<String, Option<String>>) -> Self {
        let attached = config
            .slotted_nics()
            .into_iter()
            .filter_map(|nic| {
                let slot = nic.slot?;
                Some((
                    nic.id.clone(),
                    Attached {
                        mac: nic.mac,
                        slot,
                        anchor: anchors.get(&nic.id).cloned().flatten(),
                    },
                ))
            })
            .collect();
        Self {
            attached,
            ..Self::default()
        }
    }

    /// The root port for `nic`: its explicit slot, else the one it held
    /// before it was detached, while free; else the lowest free slot no
    /// detached NIC held, else the lowest free one. A re-plugged NIC so
    /// keeps its PCI address.
    fn slot_for(&self, nic: &Nic, slots: u8) -> Option<u8> {
        let used: BTreeSet<u8> = self.attached.values().map(|a| a.slot).collect();
        let free = |s: &u8| *s < slots && !used.contains(s);
        let held = |s: &u8| self.released.iter().any(|(id, h)| *id != nic.id && h == s);
        nic.slot
            .filter(free)
            .or_else(|| self.released.get(&nic.id).copied().filter(free))
            .or_else(|| (0..slots).find(|s| free(s) && !held(s)))
            .or_else(|| (0..slots).find(free))
    }

    fn failed(&mut self, now: Instant, error: String) {
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Some(now + Duration::from_millis(retry_delay_ms(self.failures)));
        eprintln!(
            "{}",
            json!({"event":"nic_change_failed","error":error,"failures":self.failures})
        );
        self.detail = Some(error);
    }

    fn settled(&mut self) {
        self.failures = 0;
        self.retry_at = None;
        self.detail = None;
    }
}

/// The NIC list the config file names now, or why it cannot be read.
fn desired(config: &Config) -> Result<Vec<Nic>> {
    let Some(path) = &config.source else {
        return Ok(config.nics.clone());
    };
    let fresh = Config::read(path)?;
    let mut probe = config.clone();
    probe.nics = fresh.nics;
    probe.validate()?;
    Ok(probe.nics)
}

/// One step towards the config file's NIC list. Each call makes at most one
/// change and waits at most [`AGENT_DEADLINE`] for qrab-node-agent, so the
/// heartbeat stays fresh; failures back off.
pub(super) async fn reconcile(config: &Config, qmp: &Qmp, nics: &mut Nics) {
    if config.nic_slots == 0 {
        return;
    }
    let now = Instant::now();
    if nics.retry_at.is_some_and(|at| now < at) {
        return;
    }
    if let Err(error) = step(config, qmp, nics, now).await {
        nics.failed(now, error.to_string());
    }
}

async fn step(config: &Config, qmp: &Qmp, nics: &mut Nics, now: Instant) -> Result<()> {
    // Unplugs in flight: finish those the guest has released.
    if let Some((id, since)) = nics.removing.iter().next().map(|(i, s)| (i.clone(), *s)) {
        let qemu_id = format!("nic-{id}");
        if device_present(qmp, &qemu_id).await? {
            if now.duration_since(since) > UNPLUG_PATIENCE {
                // The guest may have missed the attention button; ask again.
                device_del(qmp, &qemu_id).await?;
                nics.removing.insert(id, now);
            }
            return Ok(());
        }
        netdev_del(qmp, &qemu_id).await?;
        nics.removing.remove(&id);
        if let Some(detached) = nics.attached.remove(&id) {
            nics.released.insert(id.clone(), detached.slot);
        }
        eprintln!("{}", json!({"event":"nic_detached","nic":id}));
        nics.settled();
        return Ok(());
    }
    let wanted = desired(config)?;
    let wanted_ids: BTreeSet<&str> = wanted.iter().map(|n| n.id.as_str()).collect();
    // Remove what the config dropped or changed, and what lost its anchor.
    let stale = nics.attached.iter().find_map(|(id, a)| {
        let gone = !wanted_ids.contains(id.as_str());
        let changed = wanted.iter().any(|n| &n.id == id && n.mac != a.mac);
        (gone || changed || nics.reattach.contains(id)).then(|| id.clone())
    });
    if let Some(id) = stale {
        device_del(qmp, &format!("nic-{id}")).await?;
        eprintln!("{}", json!({"event":"nic_detaching","nic":id}));
        nics.reattach.remove(&id);
        nics.removing.insert(id, now);
        return Ok(());
    }
    // Add the first NIC the config names that QEMU lacks.
    if let Some(nic) = wanted.iter().find(|n| !nics.attached.contains_key(&n.id)) {
        let slot = nics
            .slot_for(nic, config.nic_slots)
            .ok_or_else(|| Error::Config(format!("no free NIC root port for {}", nic.id)))?;
        let anchor = attach(config, qmp, nic, slot).await?;
        eprintln!(
            "{}",
            json!({"event":"nic_attached","nic":nic.id,"slot":slot,"anchor":anchor})
        );
        nics.released.remove(&nic.id);
        nics.attached.insert(
            nic.id.clone(),
            Attached {
                mac: nic.mac.clone(),
                slot,
                anchor,
            },
        );
        nics.settled();
        return Ok(());
    }
    // Everything matches: check now and then that each anchor is the one
    // QEMU's queues came from.
    if nics
        .probed_at
        .is_some_and(|at| now.duration_since(at) < PROBE_EVERY)
    {
        return Ok(());
    }
    nics.probed_at = Some(now);
    // All anchors at once, within one deadline.
    let deadline = Instant::now() + AGENT_DEADLINE;
    let probes: Vec<_> = nics
        .attached
        .keys()
        .map(|id| {
            let socket = config.node_agent_socket.clone();
            let nic = id.clone();
            tokio::task::spawn_blocking(move || qrab_node_agent::wire::probe(&socket, &nic))
        })
        .collect();
    for ((id, attached), probe) in nics.attached.iter_mut().zip(probes) {
        let Ok(Ok(Ok(serving))) = tokio::time::timeout_at(deadline, probe).await else {
            // Not plumbed yet (a replacement anchor), or the probe failed or
            // took too long.
            continue;
        };
        match &attached.anchor {
            None => attached.anchor = Some(serving),
            Some(held) if *held != serving => {
                eprintln!(
                    "{}",
                    json!({"event":"nic_anchor_replaced","nic":id,"held":held,"serving":serving})
                );
                nics.reattach.insert(id.clone());
            }
            Some(_) => {}
        }
    }
    nics.settled();
    Ok(())
}

/// Hand `nic`'s queues to QEMU and plug it into `nicport<slot>`. Returns the
/// opaque anchor/namespace token the queues came from.
async fn attach(config: &Config, qmp: &Qmp, nic: &Nic, slot: u8) -> Result<Option<String>> {
    let socket = config.node_agent_socket.clone();
    let id = nic.id.clone();
    let queues = config.tap_queues();
    let request =
        tokio::task::spawn_blocking(move || qrab_node_agent::wire::request(&socket, &id, queues));
    let grant = tokio::time::timeout(AGENT_DEADLINE, request)
        .await
        .map_err(|_| {
            Error::Spawn(format!(
                "tap NIC {}: qrab-node-agent did not answer within {AGENT_DEADLINE:?}",
                nic.id
            ))
        })?
        .map_err(|e| Error::Spawn(e.to_string()))?
        .map_err(|e| Error::Spawn(format!("tap NIC {}: {e}", nic.id)))?;
    let qemu_id = nic.qemu_id();
    let anchor = grant.anchor.clone();
    let mut names = Vec::new();
    let mut taken = false;
    let result = async {
        let mut taps = Vec::new();
        let mut vhosts = Vec::new();
        for (kind, list, fds) in [
            ("t", &mut taps, grant.taps),
            ("v", &mut vhosts, grant.vhosts),
        ] {
            for (q, fd) in fds.into_iter().enumerate() {
                let name = format!("{qemu_id}-{kind}{q}");
                qmp.getfd(&name, fd).await.map_err(Error::Protocol)?;
                names.push(name.clone());
                list.push(name);
            }
        }
        let mut tap = NetdevTapOptions::default();
        tap.fds = Some(taps.join(":"));
        tap.vhost = Some(true);
        tap.vhostfds = Some(vhosts.join(":"));
        let mut netdev = NetdevAdd::new(qemu_id.clone());
        netdev.r#type = Some(NetClientDriver::Tap);
        netdev.u = Some(NetdevBranch::Tap(tap));
        qmp.execute(&netdev).await.map_err(Error::Protocol)?;
        taken = true;
        let mut device = DeviceAdd::new("virtio-net-pci".into());
        device.id = Some(qemu_id.clone());
        device.bus = Some(Nic::port(slot));
        // The schema leaves a device's own properties open.
        let mut properties = Map::from_iter([
            ("netdev".into(), qemu_id.clone().into()),
            ("mac".into(), nic.mac.clone().into()),
            ("romfile".into(), "".into()),
        ]);
        if taps.len() > 1 {
            properties.insert("mq".into(), true.into());
            properties.insert("vectors".into(), (2 * taps.len() + 2).into());
        }
        device.arguments = Some(properties);
        if let Err(error) = qmp.execute(&device).await {
            let _ = netdev_del(qmp, &qemu_id).await;
            return Err(Error::Protocol(error));
        }
        Ok(())
    }
    .await;
    // A successful netdev_add takes the named descriptors over; drop the
    // names a failed one left behind.
    if !taken {
        for name in names {
            let _ = qmp.execute(&Closefd::new(name)).await;
        }
    }
    result.map(|()| anchor)
}

async fn device_present(qmp: &Qmp, id: &str) -> Result<bool> {
    let devices = qmp
        .execute(&QomList::new("/machine/peripheral".into()))
        .await
        .map_err(Error::Protocol)?;
    Ok(devices.iter().any(|device| device.name == id))
}

async fn device_del(qmp: &Qmp, id: &str) -> Result<()> {
    match qmp.execute(&DeviceDel::new(id.into())).await {
        Ok(()) => Ok(()),
        // A second request while the unplug is pending, or already gone.
        Err(qapi_protocol::Error::Remote(error))
            if error.class == "DeviceNotFound" || error.desc.contains("process of unplug") =>
        {
            Ok(())
        }
        Err(error) => Err(Error::Protocol(error)),
    }
}

async fn netdev_del(qmp: &Qmp, id: &str) -> Result<()> {
    match qmp.execute(&NetdevDel::new(id.into())).await {
        Ok(()) => Ok(()),
        Err(qapi_protocol::Error::Remote(error))
            if error.class == "DeviceNotFound" || error.desc.contains("not found") =>
        {
            Ok(())
        }
        Err(error) => Err(Error::Protocol(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::mock;
    use qapi::{ObjectPropertyInfo, QapiCommand, commands::Getfd};
    use serde_json::Value;
    use std::{
        os::unix::net::UnixListener,
        path::Path,
        sync::{Arc, Mutex},
    };

    fn write_config(path: &Path, dir: &Path, nics: Value) {
        std::fs::write(
            path,
            serde_json::to_vec(&json!({
                "name":"nic-test","qemu_binary":"/bin/sh","kernel":dir.join("kernel"),
                "runtime_dir":dir.join("run"),"cpus":1,"nic_slots":4,"nics":nics,
                "node_agent_socket":dir.join("node-agent.sock")}))
            .unwrap(),
        )
        .unwrap();
    }

    /// qrab-node-agent's side: grants and probes name the anchor `serving` holds.
    fn fake_node_agent(socket: &Path, serving: Arc<Mutex<String>>) {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let request = qrab_node_agent::wire::read_request(&stream).unwrap();
                let anchor = serving.lock().unwrap().clone();
                match request.op {
                    qrab_node_agent::wire::Op::Probe => {
                        qrab_node_agent::wire::send_probe(&stream, &anchor).unwrap()
                    }
                    _ => {
                        let file =
                            || -> std::os::fd::OwnedFd { tempfile::tempfile().unwrap().into() };
                        let taps: Vec<_> = (0..request.queues).map(|_| file()).collect();
                        let vhosts: Vec<_> = (0..request.queues).map(|_| file()).collect();
                        qrab_node_agent::wire::send_grant(
                            &stream,
                            "qt000000000000",
                            &anchor,
                            &taps,
                            &vhosts,
                        )
                        .unwrap();
                    }
                }
            }
        });
    }

    /// QEMU's side: records every command, keeps `/machine/peripheral`, and
    /// lets the guest release an unplugged device at its next `qom-list`.
    fn fake_qmp(socket: &Path, log: Arc<Mutex<Vec<(String, Value)>>>) {
        fake_qmp_refusing(socket, log, Arc::default());
    }

    /// Commands and the error class and text that each is refused with.
    type Refusals = Arc<Mutex<BTreeMap<&'static str, (&'static str, &'static str)>>>;

    /// [`fake_qmp`], except that a refused command gets its error and no
    /// effect.
    fn fake_qmp_refusing(socket: &Path, log: Arc<Mutex<Vec<(String, Value)>>>, refusals: Refusals) {
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let mut session = mock::qemu(&listener, mock::RELEASE).await;
            let mut devices: BTreeSet<String> = ["nic-lan".to_owned()].into();
            let mut unplugging = BTreeSet::new();
            while let Ok((name, args)) = session.recv_command().await {
                log.lock().unwrap().push((name.clone(), args.clone()));
                let refusal = refusals.lock().unwrap().get(name.as_str()).copied();
                if let Some((class, desc)) = refusal {
                    session.send_error(class, desc).await.unwrap();
                    continue;
                }
                match name.as_str() {
                    DeviceAdd::NAME => {
                        devices.insert(args["id"].as_str().unwrap().to_owned());
                        session.send_reply::<DeviceAdd>(&()).await
                    }
                    DeviceDel::NAME => {
                        unplugging.insert(args["id"].as_str().unwrap().to_owned());
                        session.send_reply::<DeviceDel>(&()).await
                    }
                    QomList::NAME => {
                        for id in std::mem::take(&mut unplugging) {
                            devices.remove(&id);
                        }
                        let kind = "child<virtio-net-pci>";
                        let listed = devices
                            .iter()
                            .map(|id| ObjectPropertyInfo::new(id.clone(), kind.into()))
                            .collect();
                        session.send_reply::<QomList>(&listed).await
                    }
                    Getfd::NAME => session.send_reply::<Getfd>(&()).await,
                    Closefd::NAME => session.send_reply::<Closefd>(&()).await,
                    NetdevAdd::NAME => session.send_reply::<NetdevAdd>(&()).await,
                    NetdevDel::NAME => session.send_reply::<NetdevDel>(&()).await,
                    other => panic!("unexpected command {other}"),
                }
                .unwrap();
            }
        });
    }

    /// Whether an unplug or a re-plug is still under way.
    fn changing(nics: &Nics) -> bool {
        !nics.removing.is_empty() || !nics.reattach.is_empty()
    }

    fn names(log: &Arc<Mutex<Vec<(String, Value)>>>) -> Vec<String> {
        std::mem::take(&mut *log.lock().unwrap())
            .into_iter()
            .map(|(name, args)| match name.as_str() {
                "getfd" | "closefd" => format!("{name} {}", args["fdname"].as_str().unwrap()),
                "netdev_add" => format!(
                    "netdev_add {} fds={} vhostfds={}",
                    args["id"].as_str().unwrap(),
                    args["fds"].as_str().unwrap(),
                    args["vhostfds"].as_str().unwrap()
                ),
                "device_add" => format!(
                    "device_add {} bus={} mac={}",
                    args["id"].as_str().unwrap(),
                    args["bus"].as_str().unwrap(),
                    args["mac"].as_str().unwrap()
                ),
                "device_del" | "netdev_del" => format!("{name} {}", args["id"].as_str().unwrap()),
                _ => name,
            })
            .collect()
    }

    #[test]
    fn nics_sit_on_their_slots_root_ports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kernel"), []).unwrap();
        let path = dir.path().join("vm.json");
        write_config(
            &path,
            dir.path(),
            json!([{"id":"lan","mac":"02:00:00:00:00:01"},{"id":"wan","mac":"02:00:00:00:00:03","slot":0}]),
        );
        let config = Config::read(&path).unwrap();
        config.validate().unwrap();
        // An explicit slot is kept; the rest take the lowest free ones.
        let slots: Vec<_> = config
            .slotted_nics()
            .iter()
            .map(|n| (n.id.clone(), n.slot))
            .collect();
        assert_eq!(
            slots,
            [("lan".to_owned(), Some(1)), ("wan".to_owned(), Some(0))]
        );
        let args = config.arguments(Path::new("/run/qrab/qmp.sock"));
        for slot in 0..4 {
            assert!(args.contains(&format!(
                "pcie-root-port,id=nicport{slot},bus=pcie.0,chassis={}",
                16 + slot
            )));
        }
        assert!(
            args.iter().any(
                |a| a.starts_with("virtio-net-pci,id=nic-lan,") && a.ends_with(",bus=nicport1")
            )
        );
        assert!(
            args.iter().any(
                |a| a.starts_with("virtio-net-pci,id=nic-wan,") && a.ends_with(",bus=nicport0")
            )
        );
        // A duplicate slot, a slot past the ports, or slots without ports are refused.
        for (slots, nics) in [
            (
                4,
                json!([{"id":"lan","mac":"02:00:00:00:00:01","slot":2},{"id":"wan","mac":"02:00:00:00:00:03","slot":2}]),
            ),
            (4, json!([{"id":"lan","mac":"02:00:00:00:00:01","slot":4}])),
            (0, json!([{"id":"lan","mac":"02:00:00:00:00:01","slot":0}])),
            (9, json!([])),
        ] {
            let mut bad = config.clone();
            bad.nic_slots = slots;
            bad.nics = serde_json::from_value(nics).unwrap();
            let error = bad.validate().unwrap_err().to_string();
            assert!(error.contains("slot"), "{:?}: {error}", bad.nics);
        }
        // Without ports the NICs sit on the root bus.
        let mut fixed = config.clone();
        fixed.nic_slots = 0;
        fixed.nics.iter_mut().for_each(|n| n.slot = None);
        let args = fixed.arguments(Path::new("/run/qrab/qmp.sock"));
        assert!(
            !args
                .iter()
                .any(|a| a.contains("pcie-root-port") || a.contains("bus=nicport"))
        );
    }

    #[tokio::test]
    async fn nics_follow_the_config_file_and_their_anchors() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kernel"), []).unwrap();
        let path = dir.path().join("vm.json");
        let lan = json!({"id":"lan","mac":"02:00:00:00:00:01"});
        let wan = json!({"id":"wan","mac":"02:00:00:00:00:03"});
        write_config(&path, dir.path(), json!([lan]));
        let config = Config::read(&path).unwrap();
        let serving = Arc::new(Mutex::new("anchor-1".to_owned()));
        fake_node_agent(&config.node_agent_socket, serving.clone());
        let log = Arc::new(Mutex::new(Vec::new()));
        let socket = dir.path().join("qmp.sock");
        fake_qmp(&socket, log.clone());
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let mut nics = Nics::booted(
            &config,
            &[("lan".to_owned(), Some("anchor-1".to_owned()))].into(),
        );

        // Unchanged config: only the anchor probe.
        reconcile(&config, &qmp, &mut nics).await;
        assert!(
            names(&log).is_empty(),
            "probes go to qrab-node-agent, not QEMU"
        );

        // A second NIC appears in the ConfigMap: plugged into the next free port.
        write_config(&path, dir.path(), json!([lan, wan]));
        reconcile(&config, &qmp, &mut nics).await;
        assert_eq!(nics.detail, None);
        // What QEMU gets, in full.
        let sent: Vec<_> = log.lock().unwrap()[2..]
            .iter()
            .map(|(_, args)| args.clone())
            .collect();
        assert_eq!(
            sent,
            [
                json!({"type":"tap","id":"nic-wan","fds":"nic-wan-t0","vhost":true,"vhostfds":"nic-wan-v0"}),
                json!({"driver":"virtio-net-pci","id":"nic-wan","netdev":"nic-wan",
                    "mac":"02:00:00:00:00:03","romfile":"","bus":"nicport1"}),
            ]
        );
        assert_eq!(
            names(&log),
            [
                "getfd nic-wan-t0",
                "getfd nic-wan-v0",
                "netdev_add nic-wan fds=nic-wan-t0 vhostfds=nic-wan-v0",
                "device_add nic-wan bus=nicport1 mac=02:00:00:00:00:03",
            ]
        );

        // Removed again: unplug, wait for the guest, then drop the backend.
        write_config(&path, dir.path(), json!([lan]));
        reconcile(&config, &qmp, &mut nics).await;
        assert!(changing(&nics));
        reconcile(&config, &qmp, &mut nics).await;
        assert!(!changing(&nics));
        assert_eq!(
            names(&log),
            ["device_del nic-wan", "qom-list", "netdev_del nic-wan"]
        );

        // lan's anchor is replaced: re-plugged with fresh queues from the new one.
        *serving.lock().unwrap() = "anchor-2@1:7".to_owned();
        nics.probed_at = None;
        reconcile(&config, &qmp, &mut nics).await;
        assert!(changing(&nics));
        for _ in 0..3 {
            reconcile(&config, &qmp, &mut nics).await;
        }
        assert_eq!(
            names(&log),
            [
                "device_del nic-lan",
                "qom-list",
                "netdev_del nic-lan",
                "getfd nic-lan-t0",
                "getfd nic-lan-v0",
                "netdev_add nic-lan fds=nic-lan-t0 vhostfds=nic-lan-v0",
                "device_add nic-lan bus=nicport0 mac=02:00:00:00:00:01",
            ]
        );
        assert_eq!(nics.attached["lan"].anchor.as_deref(), Some("anchor-2@1:7"));
        assert!(!changing(&nics));

        // The anchor Pod keeps its UID but gets a new sandbox, so only the
        // namespace part of the token changes: the old backend is released
        // before a new grant, with the same MAC and root port throughout.
        *serving.lock().unwrap() = "anchor-2@1:9".to_owned();
        nics.probed_at = None;
        reconcile(&config, &qmp, &mut nics).await;
        assert!(changing(&nics));
        assert!(names(&log).is_empty());
        for _ in 0..3 {
            reconcile(&config, &qmp, &mut nics).await;
        }
        assert_eq!(
            names(&log),
            [
                "device_del nic-lan",
                "qom-list",
                "netdev_del nic-lan",
                "getfd nic-lan-t0",
                "getfd nic-lan-v0",
                "netdev_add nic-lan fds=nic-lan-t0 vhostfds=nic-lan-v0",
                "device_add nic-lan bus=nicport0 mac=02:00:00:00:00:01",
            ]
        );
        assert_eq!(nics.attached["lan"].anchor.as_deref(), Some("anchor-2@1:9"));
        assert!(!changing(&nics));
        qmp.shutdown().await;
    }

    #[tokio::test]
    async fn a_refused_nic_leaves_no_descriptor_and_no_backend() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kernel"), []).unwrap();
        let path = dir.path().join("vm.json");
        write_config(
            &path,
            dir.path(),
            json!([{"id":"lan","mac":"02:00:00:00:00:01"}]),
        );
        let mut config = Config::read(&path).unwrap();
        config.cpus = 2;
        fake_node_agent(&config.node_agent_socket, Arc::default());
        let log = Arc::new(Mutex::new(Vec::new()));
        let refusals = Refusals::default();
        let socket = dir.path().join("qmp.sock");
        fake_qmp_refusing(&socket, log.clone(), refusals.clone());
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let mut nics = Nics::default();
        let granted = [
            "getfd nic-lan-t0",
            "getfd nic-lan-t1",
            "getfd nic-lan-v0",
            "getfd nic-lan-v1",
            "netdev_add nic-lan fds=nic-lan-t0:nic-lan-t1 vhostfds=nic-lan-v0:nic-lan-v1",
        ];
        let plugged = "device_add nic-lan bus=nicport0 mac=02:00:00:00:00:01";

        // QEMU keeps the named descriptors of a netdev it refuses.
        *refusals.lock().unwrap() = [("netdev_add", ("GenericError", "no"))].into();
        reconcile(&config, &qmp, &mut nics).await;
        assert!(nics.detail.take().is_some() && nics.attached.is_empty());
        let closed = [
            "closefd nic-lan-t0",
            "closefd nic-lan-t1",
            "closefd nic-lan-v0",
            "closefd nic-lan-v1",
        ];
        assert_eq!(names(&log), [&granted[..], &closed].concat());

        // A backend without its device would keep the tap's queues.
        *refusals.lock().unwrap() = [("device_add", ("GenericError", "no"))].into();
        nics.retry_at = None;
        reconcile(&config, &qmp, &mut nics).await;
        assert!(nics.detail.take().is_some() && nics.attached.is_empty());
        assert_eq!(
            names(&log),
            [&granted[..], &[plugged, "netdev_del nic-lan"]].concat()
        );

        // Accepted: two queues and their interrupt vectors.
        refusals.lock().unwrap().clear();
        nics.retry_at = None;
        reconcile(&config, &qmp, &mut nics).await;
        assert_eq!(nics.detail, None);
        let (_, device) = log.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            device,
            json!({"driver":"virtio-net-pci","id":"nic-lan","netdev":"nic-lan","bus":"nicport0",
                "mac":"02:00:00:00:00:01","romfile":"","mq":true,"vectors":6})
        );
        assert_eq!(names(&log), [&granted[..], &[plugged]].concat());
        qmp.shutdown().await;
    }

    #[tokio::test]
    async fn a_nic_keeps_its_backend_until_the_guest_releases_it() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kernel"), []).unwrap();
        let path = dir.path().join("vm.json");
        let lan = json!({"id":"lan","mac":"02:00:00:00:00:01"});
        write_config(&path, dir.path(), json!([lan]));
        let config = Config::read(&path).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let refusals = Refusals::default();
        let socket = dir.path().join("qmp.sock");
        fake_qmp_refusing(&socket, log.clone(), refusals.clone());
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let mut nics = Nics::booted(&config, &BTreeMap::new());
        write_config(&path, dir.path(), json!([]));

        // The guest sits on an earlier request, so the device stays.
        let pending = "Device nic-lan is already in the process of unplug";
        *refusals.lock().unwrap() = [("device_del", ("GenericError", pending))].into();
        for _ in 0..3 {
            reconcile(&config, &qmp, &mut nics).await;
        }
        assert_eq!(nics.detail, None);
        assert!(changing(&nics) && nics.attached.contains_key("lan"));
        assert_eq!(names(&log), ["device_del nic-lan", "qom-list", "qom-list"]);

        // Asked again, it lets go. A backend that is gone by then is no error.
        *refusals.lock().unwrap() =
            [("netdev_del", ("GenericError", "Device 'nic-lan' not found"))].into();
        nics.removing
            .insert("lan".into(), Instant::now() - 2 * UNPLUG_PATIENCE);
        reconcile(&config, &qmp, &mut nics).await;
        reconcile(&config, &qmp, &mut nics).await;
        assert_eq!(nics.detail, None);
        assert!(!changing(&nics) && nics.attached.is_empty());
        assert_eq!(
            names(&log),
            [
                "qom-list",
                "device_del nic-lan",
                "qom-list",
                "netdev_del nic-lan"
            ]
        );
        qmp.shutdown().await;
    }

    #[tokio::test]
    async fn re_plugged_nics_keep_their_root_ports() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kernel"), []).unwrap();
        let path = dir.path().join("vm.json");
        let lan = json!({"id":"lan","mac":"02:00:00:00:00:01"});
        let wan = json!({"id":"wan","mac":"02:00:00:00:00:03"});
        let dmz = json!({"id":"dmz","mac":"02:00:00:00:00:05"});
        write_config(&path, dir.path(), json!([lan, wan, dmz]));
        let config = Config::read(&path).unwrap();
        let serving = Arc::new(Mutex::new("anchor-1".to_owned()));
        fake_node_agent(&config.node_agent_socket, serving.clone());
        let log = Arc::new(Mutex::new(Vec::new()));
        let socket = dir.path().join("qmp.sock");
        fake_qmp(&socket, log.clone());
        let (qmp, _events) = Qmp::new(&socket).await.unwrap();
        let held = Some("anchor-1".to_owned());
        let mut nics = Nics::booted(
            &config,
            &[
                ("lan".to_owned(), held.clone()),
                ("wan".to_owned(), held.clone()),
                ("dmz".to_owned(), held),
            ]
            .into(),
        );
        let slot = |nics: &Nics, id: &str| nics.attached[id].slot;
        assert_eq!(
            (slot(&nics, "lan"), slot(&nics, "wan"), slot(&nics, "dmz")),
            (0, 1, 2)
        );

        // lan goes, freeing nicport0; then wan's and dmz's anchors are
        // replaced. Each comes back on its own port, not the lowest free.
        write_config(&path, dir.path(), json!([wan, dmz]));
        reconcile(&config, &qmp, &mut nics).await;
        reconcile(&config, &qmp, &mut nics).await;
        assert!(!nics.attached.contains_key("lan") && !changing(&nics));
        *serving.lock().unwrap() = "anchor-2".to_owned();
        nics.probed_at = None;
        for _ in 0..12 {
            reconcile(&config, &qmp, &mut nics).await;
        }
        assert_eq!(nics.detail, None);
        let plugged: Vec<_> = names(&log)
            .into_iter()
            .filter(|n| n.starts_with("device_add"))
            .collect();
        assert_eq!(
            plugged,
            [
                "device_add nic-wan bus=nicport1 mac=02:00:00:00:00:03",
                "device_add nic-dmz bus=nicport2 mac=02:00:00:00:00:05",
            ]
        );
        assert_eq!(nics.attached["wan"].anchor.as_deref(), Some("anchor-2"));
        assert_eq!(nics.attached["dmz"].anchor.as_deref(), Some("anchor-2"));

        // A new NIC takes a port no detached NIC held, and an explicit
        // slot is honoured while free.
        let mgmt = json!({"id":"mgmt","mac":"02:00:00:00:00:07","slot":3});
        write_config(&path, dir.path(), json!([wan, dmz, mgmt]));
        reconcile(&config, &qmp, &mut nics).await;
        assert_eq!(slot(&nics, "mgmt"), 3);
        let extra = json!({"id":"extra","mac":"02:00:00:00:00:09"});
        write_config(&path, dir.path(), json!([wan, dmz, mgmt, extra]));
        reconcile(&config, &qmp, &mut nics).await;
        assert_eq!(slot(&nics, "extra"), 0, "only lan's old port is left");
        qmp.shutdown().await;
    }
}
