use super::*;
use crate::image::BaseImageSpec;
use std::sync::Mutex;

pub(crate) mod kube;

#[derive(Default)]
pub(crate) struct FakeCluster {
    pub(crate) jobs: Mutex<Vec<(String, JobState)>>,
    pub(crate) deleted_jobs: Mutex<Vec<(String, Option<BaseImageStatus>)>>,
    pub(crate) fail_write_cleanup_once: Mutex<bool>,
    pub(crate) created: Mutex<Vec<serde_json::Value>>,
    pub(crate) status: Mutex<Option<BaseImageStatus>>,
    pub(crate) finalizers: Mutex<Option<Vec<String>>>,
    pub(crate) claim: Mutex<Option<Owned<ObservedClaim>>>,
    pub(crate) snapshot: Mutex<Option<Owned<ObservedSnapshot>>>,
    pub(crate) sources: Mutex<Vec<serde_json::Value>>,
}

#[async_trait::async_trait]
impl ImportCluster for FakeCluster {
    async fn check_image(&self, image: &BaseImage) -> Result<BaseImage> {
        let mut current = image.clone();
        if let Some(status) = self.status.lock().unwrap().clone() {
            current.status = Some(status);
        }
        Ok(current)
    }
    async fn job(&self, _: &BaseImage, name: &str) -> Result<Option<ObservedJob>> {
        Ok(self
            .jobs
            .lock()
            .unwrap()
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, s)| ObservedJob {
                state: s.clone(),
                uid: "job-uid".into(),
                resource_version: "1".into(),
                claim_uid: self.created.lock().unwrap().iter().rev().find_map(|job| {
                    (job["metadata"]["name"] == name)
                        .then(|| job["metadata"]["annotations"][CLAIM_UID].as_str())
                        .flatten()
                        .map(str::to_owned)
                }),
            }))
    }
    async fn create_job(&self, _: &BaseImage, job: &serde_json::Value) -> Result<()> {
        let name = job["metadata"]["name"].as_str().unwrap().to_owned();
        self.jobs.lock().unwrap().push((name, JobState::Running));
        self.created.lock().unwrap().push(job.clone());
        Ok(())
    }
    async fn delete_job(&self, _: &BaseImage, name: &str, _: Option<&ObservedJob>) -> Result<()> {
        self.deleted_jobs
            .lock()
            .unwrap()
            .push((name.into(), self.status.lock().unwrap().clone()));
        if name.ends_with("-write") {
            let mut fail = self.fail_write_cleanup_once.lock().unwrap();
            if *fail {
                *fail = false;
                anyhow::bail!("simulated write Job cleanup failure");
            }
        }
        self.jobs.lock().unwrap().retain(|(n, _)| n != name);
        Ok(())
    }
    async fn patch_status(&self, _: &BaseImage, status: &BaseImageStatus) -> Result<()> {
        *self.status.lock().unwrap() = Some(status.clone());
        Ok(())
    }
    async fn set_finalizer(&self, image: &BaseImage, present: bool) -> Result<()> {
        let mut finalizers: Vec<_> = image
            .finalizers()
            .iter()
            .filter(|f| *f != FINALIZER)
            .cloned()
            .collect();
        if present {
            finalizers.push(FINALIZER.into());
        }
        *self.finalizers.lock().unwrap() = Some(finalizers);
        Ok(())
    }
    async fn image_claim(&self, _: &BaseImage) -> Result<Owned<ObservedClaim>> {
        Ok(self.claim.lock().unwrap().clone().unwrap_or(Owned::Absent))
    }
    async fn create_image_claim(&self, _: &BaseImage, claim: &serde_json::Value) -> Result<()> {
        self.sources.lock().unwrap().push(claim.clone());
        *self.claim.lock().unwrap() = Some(Owned::Ours(ObservedClaim {
            uid: "claim-1".into(),
            capacity_bytes: None,
            deleting: false,
        }));
        Ok(())
    }
    async fn image_snapshot(&self, _: &BaseImage) -> Result<Owned<ObservedSnapshot>> {
        Ok(self
            .snapshot
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Owned::Absent))
    }
    async fn create_image_snapshot(
        &self,
        _: &BaseImage,
        snapshot: &serde_json::Value,
    ) -> Result<()> {
        self.sources.lock().unwrap().push(snapshot.clone());
        *self.snapshot.lock().unwrap() = Some(Owned::Ours(ObservedSnapshot {
            uid: "snapshot-1".into(),
            source_claim: snapshot["spec"]["source"]["persistentVolumeClaimName"]
                .as_str()
                .map(str::to_owned),
            ready: false,
            restore_bytes: None,
            error: None,
            deleting: false,
        }));
        Ok(())
    }
}

pub(crate) const SHA: &str = "809dc3e0e993cd8ec736e28d55b8356ccc4ee9051cad9ad1be66fad9a79470f1";

pub(crate) fn bimg(name: &str) -> BaseImage {
    let spec: BaseImageSpec = serde_json::from_value(json!({"image": "cirros", "generation": 2, "title": "CirrOS 0.6.3",
        "os": "cirros", "version": "0.6.3", "source": {"url": "https://download.cirros-cloud.net/0.6.3/cirros-0.6.3-x86_64-disk.img",
        "sha256": "7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b", "format": "qcow2"}}))
    .unwrap();
    let mut image = BaseImage::new(name, spec);
    image.metadata.namespace = Some("qrab".into());
    image.metadata.uid = Some("uid-bimg".into());
    image.metadata.generation = Some(1);
    image.metadata.finalizers = Some(vec![FINALIZER.into()]);
    image
}

pub(crate) struct H {
    pub(crate) cluster: Arc<FakeCluster>,
    pub(crate) importer: Importer,
    pub(crate) image: BaseImage,
}

impl H {
    pub(crate) fn with(backend: ImportBackend) -> Self {
        let cluster = Arc::new(FakeCluster::default());
        let importer = Importer {
            cluster: cluster.clone(),
            backend,
            namespace: "qrab".into(),
            job_image: "registry.example.org/qrab/operator@sha256:aa".into(),
            service_account: "qrab-image-importer".into(),
        };
        Self {
            cluster,
            importer,
            image: bimg("cirros-g2"),
        }
    }
    /// Reconcile once, carrying the written status forward like the API.
    pub(crate) async fn step(&mut self) -> Duration {
        let next = self.importer.reconcile(&self.image).await.unwrap();
        if let Some(status) = self.cluster.status.lock().unwrap().clone() {
            self.image.status = Some(status);
        }
        next
    }
    pub(crate) fn finish(&self, job: &str, state: JobState) {
        let mut jobs = self.cluster.jobs.lock().unwrap();
        let entry = jobs.iter_mut().find(|(n, _)| n == job).expect(job);
        entry.1 = state;
    }
    pub(crate) fn phase(&self) -> ImagePhase {
        self.image.phase()
    }
    fn csi(snapshot_class: Option<&str>) -> Self {
        Self::with(ImportBackend::Csi(CsiImages {
            storage_class: Some("fast-block".into()),
            snapshot_class: snapshot_class.map(Into::into),
        }))
    }
    /// Inspected and written: the write Job is waiting for its report.
    async fn csi_written(&mut self) {
        self.step().await;
        self.finish(
            "cirros-g2-inspect",
            JobState::Succeeded(r#"{"virtualSize":117440512}"#.into()),
        );
        self.step().await;
        assert_eq!(self.phase(), ImagePhase::Staging);
        self.step().await;
        assert_eq!(self.phase(), ImagePhase::Writing);
        self.finish(
            "cirros-g2-write",
            JobState::Succeeded(format!(r#"{{"sizeBytes":117440512,"sha256":"{SHA}"}}"#)),
        );
    }
    fn bound(&self, capacity: u64) {
        let mut claim = self.cluster.claim.lock().unwrap();
        if let Some(Owned::Ours(claim)) = claim.as_mut() {
            claim.capacity_bytes = Some(capacity);
        }
    }
}

#[tokio::test]
async fn a_misnamed_image_fails_without_creating_anything() {
    let mut h = H::csi(None);
    h.image = bimg("cirros-latest");
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Failed);
    assert!(
        h.image
            .status
            .as_ref()
            .unwrap()
            .message
            .contains("must be named cirros-g2")
    );
    assert!(h.cluster.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn csi_imports_write_one_owned_claim_and_seal_its_ready_snapshot() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    let claim = h.cluster.sources.lock().unwrap()[0].clone();
    assert_eq!(claim["metadata"]["name"], "image-cirros-g2");
    assert_eq!(
        claim["spec"],
        json!({"accessModes":["ReadWriteOnce"],"volumeMode":"Block","storageClassName":"fast-block",
            "resources":{"requests":{"storage":"117440512"}}})
    );
    let labels = &claim["metadata"]["labels"];
    assert_eq!(
        (
            &labels["app.kubernetes.io/component"],
            &labels["qrab.dev/image"],
            &labels["qrab.dev/image-generation"],
            &labels["qrab.dev/owner-uid"]
        ),
        (
            &json!("image-source"),
            &json!("cirros"),
            &json!("2"),
            &json!("uid-bimg")
        )
    );
    assert_eq!(claim["metadata"]["ownerReferences"], owner(&h.image));
    // The write Job maps exactly that claim, holds no credential and is
    // bound to the claim's UID.
    let write = h.cluster.created.lock().unwrap()[1].clone();
    assert_eq!(write["metadata"]["annotations"][CLAIM_UID], "claim-1");
    let pod = &write["spec"]["template"]["spec"];
    assert_eq!(
        pod["containers"][0]["command"],
        json!([
            "/usr/local/bin/qrab-operator",
            "image-job",
            "write-block",
            "--url",
            "https://download.cirros-cloud.net/0.6.3/cirros-0.6.3-x86_64-disk.img",
            "--sha256",
            "7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b",
            "--format",
            "qcow2",
            "--size-bytes",
            "117440512"
        ])
    );
    assert_eq!(
        pod["containers"][0]["volumeDevices"],
        json!([{"name":"image","devicePath":"/dev/qrab/image"}])
    );
    assert_eq!(
        pod["volumes"][1],
        json!({"name":"image","persistentVolumeClaim":{"claimName":"image-cirros-g2"}})
    );
    assert!(!write.to_string().contains("secret"));
    // The written claim is snapshotted, and sealed once the snapshot is ready.
    h.bound(128 << 20);
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Sealing);
    let snapshot = h.cluster.sources.lock().unwrap()[1].clone();
    assert_eq!(
        snapshot["spec"],
        json!({"volumeSnapshotClassName":"csi-snap","source":{"persistentVolumeClaimName":"image-cirros-g2"}})
    );
    assert_eq!(snapshot["metadata"]["labels"], claim["metadata"]["labels"]);
    assert_eq!(snapshot["metadata"]["ownerReferences"], owner(&h.image));
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Sealing, "not ready yet");
    if let Some(Owned::Ours(s)) = h.cluster.snapshot.lock().unwrap().as_mut() {
        s.ready = true;
        s.restore_bytes = Some(128 << 20);
    }
    h.step().await;
    let status = h.image.status.clone().unwrap();
    assert_eq!(status.phase, ImagePhase::Sealed);
    assert_eq!(
        status.source,
        Some(CloneSource {
            kind: CloneSourceKind::VolumeSnapshot,
            name: "image-cirros-g2".into(),
            uid: "snapshot-1".into(),
        })
    );
    assert_eq!(
        (
            status.size_bytes,
            status.capacity_bytes,
            status.sha256.as_deref()
        ),
        (Some(117440512), Some(128 << 20), Some(SHA))
    );
    assert!(h.image.csi_launchable());
    assert!(h.cluster.jobs.lock().unwrap().is_empty());
    // Retiring keeps the source: only new clones stop (in the operator).
    assert_eq!(h.step().await, IDLE);
    h.image.spec.retired = true;
    h.step().await;
    let status = h.image.status.clone().unwrap();
    assert_eq!(status.phase, ImagePhase::Retired);
    assert!(status.source.is_some() && status.message.contains("kept"));
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn without_a_snapshot_class_the_written_claim_is_the_clone_source() {
    let mut h = H::csi(None);
    h.csi_written().await;
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Writing, "waits until bound");
    h.bound(117440512);
    h.step().await;
    let status = h.image.status.clone().unwrap();
    assert_eq!(status.phase, ImagePhase::Sealed);
    assert_eq!(
        status.source,
        Some(CloneSource {
            kind: CloneSourceKind::PersistentVolumeClaim,
            name: "image-cirros-g2".into(),
            uid: "claim-1".into(),
        })
    );
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 1, "no snapshot");
}

#[tokio::test]
async fn csi_imports_never_adopt_foreign_sources_or_reports_for_another_claim() {
    // A same-name claim that is not this BaseImage's blocks without writes.
    let mut h = H::csi(Some("csi-snap"));
    *h.cluster.claim.lock().unwrap() = Some(Owned::Foreign);
    h.step().await;
    h.finish(
        "cirros-g2-inspect",
        JobState::Succeeded(r#"{"virtualSize":117440512}"#.into()),
    );
    assert_eq!(h.step().await, BLOCKED);
    assert!(
        h.image
            .status
            .as_ref()
            .unwrap()
            .message
            .contains("not this BaseImage's")
    );
    assert!(h.cluster.sources.lock().unwrap().is_empty());
    assert_eq!(h.cluster.created.lock().unwrap().len(), 1, "no write Job");
    // A write report for a replaced claim (another UID) is not sealed.
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    *h.cluster.claim.lock().unwrap() = Some(Owned::Ours(ObservedClaim {
        uid: "claim-2".into(),
        capacity_bytes: Some(117440512),
        deleting: false,
    }));
    h.step().await;
    let status = h.image.status.clone().unwrap();
    assert_eq!((status.phase, status.attempts), (ImagePhase::Pending, 1));
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 1, "no snapshot");
    // The retry writes the current claim.
    h.step().await;
    let created = h.cluster.created.lock().unwrap().clone();
    assert_eq!(
        created.last().unwrap()["metadata"]["annotations"][CLAIM_UID],
        "claim-2"
    );
    // A foreign same-name snapshot is never recorded.
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.bound(117440512);
    *h.cluster.snapshot.lock().unwrap() = Some(Owned::Foreign);
    assert_eq!(h.step().await, BLOCKED);
    assert_eq!(h.phase(), ImagePhase::Writing);
    assert!(h.image.status.as_ref().unwrap().source.is_none());
    // A failed write retries on the same claim and never touches storage.
    let mut h = H::csi(None);
    h.csi_written().await;
    h.finish("cirros-g2-write", JobState::Failed("{}".into()));
    h.step().await;
    assert_eq!(h.image.status.as_ref().unwrap().attempts, 1);
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Writing);
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 1, "one claim");
}

#[tokio::test]
async fn a_sealed_snapshot_survives_job_cleanup_and_a_stale_reconcile() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.bound(128 << 20);
    h.step().await;
    let stale = h.image.clone();
    if let Some(Owned::Ours(snapshot)) = h.cluster.snapshot.lock().unwrap().as_mut() {
        snapshot.ready = true;
        snapshot.restore_bytes = Some(128 << 20);
    }
    h.step().await;
    let sealed = h.image.status.clone().unwrap();
    assert_eq!(sealed.phase, ImagePhase::Sealed);
    assert_eq!(sealed.source.as_ref().unwrap().uid, "snapshot-1");
    assert!(
        h.cluster
            .deleted_jobs
            .lock()
            .unwrap()
            .iter()
            .any(|(name, status)| {
                name == "cirros-g2-write"
                    && status
                        .as_ref()
                        .is_some_and(|status| status.phase == ImagePhase::Sealed)
            })
    );
    let created = h.cluster.created.lock().unwrap().len();
    h.importer.reconcile(&stale).await.unwrap();
    assert_eq!(h.cluster.created.lock().unwrap().len(), created);
    assert_eq!(h.cluster.status.lock().unwrap().as_ref(), Some(&sealed));
}

#[tokio::test]
async fn a_ready_snapshot_recovers_after_its_verified_write_job_disappears() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.bound(128 << 20);
    h.step().await;
    assert_eq!(h.phase(), ImagePhase::Sealing);
    h.cluster
        .jobs
        .lock()
        .unwrap()
        .retain(|(name, _)| name != "cirros-g2-write");
    if let Some(Owned::Ours(snapshot)) = h.cluster.snapshot.lock().unwrap().as_mut() {
        snapshot.ready = true;
        snapshot.restore_bytes = Some(128 << 20);
    }
    assert_eq!(h.step().await, IDLE);
    let status = h.image.status.as_ref().unwrap();
    assert_eq!(status.phase, ImagePhase::Sealed);
    assert_eq!(status.source.as_ref().unwrap().uid, "snapshot-1");
    assert_eq!(status.attempts, 0);
    assert_eq!(
        h.cluster.created.lock().unwrap().len(),
        2,
        "no second write"
    );
}

#[tokio::test]
async fn cleanup_failure_keeps_the_sealed_snapshot_and_retries_deletion() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.bound(128 << 20);
    h.step().await;
    if let Some(Owned::Ours(snapshot)) = h.cluster.snapshot.lock().unwrap().as_mut() {
        snapshot.ready = true;
    }
    *h.cluster.fail_write_cleanup_once.lock().unwrap() = true;
    let stale = h.image.clone();
    let error = h.importer.reconcile(&stale).await.unwrap_err();
    assert!(error.to_string().contains("cleanup failure"), "{error}");
    let sealed = h.cluster.status.lock().unwrap().clone().unwrap();
    assert_eq!(sealed.phase, ImagePhase::Sealed);
    assert_eq!(sealed.source.as_ref().unwrap().uid, "snapshot-1");
    assert_eq!(h.cluster.created.lock().unwrap().len(), 2);
    assert_eq!(h.importer.reconcile(&stale).await.unwrap(), IDLE);
    assert!(h.cluster.jobs.lock().unwrap().is_empty());
    assert_eq!(h.cluster.status.lock().unwrap().as_ref(), Some(&sealed));
}

#[tokio::test]
async fn a_snapshot_without_a_verified_write_digest_stays_unsealed() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.bound(128 << 20);
    h.step().await;
    h.cluster.status.lock().unwrap().as_mut().unwrap().sha256 = Some("invalid".into());
    h.cluster
        .jobs
        .lock()
        .unwrap()
        .retain(|(name, _)| name != "cirros-g2-write");
    if let Some(Owned::Ours(snapshot)) = h.cluster.snapshot.lock().unwrap().as_mut() {
        snapshot.ready = true;
    }
    assert_eq!(h.step().await, BLOCKED);
    let status = h.image.status.as_ref().unwrap();
    assert_eq!(status.phase, ImagePhase::Sealing);
    assert!(status.source.is_none());
    assert_eq!(
        h.cluster.created.lock().unwrap().len(),
        2,
        "no second write"
    );
}

#[tokio::test]
async fn a_non_hex_write_report_never_creates_a_snapshot() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.finish(
        "cirros-g2-write",
        JobState::Succeeded(format!(
            r#"{{"sizeBytes":117440512,"sha256":"{}"}}"#,
            "Z".repeat(64)
        )),
    );
    h.step().await;
    let status = h.image.status.as_ref().unwrap();
    assert_eq!((status.phase, status.attempts), (ImagePhase::Pending, 1));
    assert!(status.source.is_none());
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 1, "only the claim");
}

#[tokio::test]
async fn a_deleting_write_job_cannot_fail_a_verified_import() {
    let mut h = H::csi(Some("csi-snap"));
    h.csi_written().await;
    h.finish("cirros-g2-write", JobState::Deleting);
    assert_eq!(h.step().await, BUSY);
    assert_eq!(h.phase(), ImagePhase::Writing);
    assert_eq!(h.image.status.as_ref().unwrap().attempts, 0);
    assert_eq!(h.cluster.sources.lock().unwrap().len(), 1);
}
