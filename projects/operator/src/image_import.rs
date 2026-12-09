//! The image importer (`qrab-operator image-importer`): drives each
//! BaseImage from Pending to Sealed.
//!
//! CSI ([`ImportBackend::Csi`], selected like the operator's disk backend):
//! inspect Job → block PVC `image-<image>-g<gen>` → write Job on that exact
//! claim → VolumeSnapshot `image-<image>-g<gen>` (with
//! `QRAB_IMAGE_SNAPSHOT_CLASS`) → the exact clone source in `status.source`.
//! Both objects are BaseImage-owned; a foreign one is never adopted.
//!
//! The Jobs hold no Kubernetes token.
use crate::{
    image::{BaseImage, BaseImageStatus, CloneSource, CloneSourceKind, ImagePhase, source_name},
    image_job::{self, Failure, Inspected, Written},
};
use anyhow::{Context as _, Result};
use kube::{Resource, ResourceExt};
use serde_json::json;
use std::{sync::Arc, time::Duration};

pub const FINALIZER: &str = "qrab.dev/image-stage";
pub const MANAGER: &str = "qrab-image-importer";
pub const MAX_ATTEMPTS: u32 = 3;
pub const CONTAINER: &str = "image-job";
/// The CSI write Job's annotation naming the image claim UID it writes.
pub const CLAIM_UID: &str = "qrab.dev/image-claim-uid";
/// `app.kubernetes.io/component` of the CSI clone-source PVC and snapshot.
pub const SOURCE_COMPONENT: &str = "image-source";
pub const IMAGE_LABEL: &str = "qrab.dev/image";
pub const GENERATION_LABEL: &str = "qrab.dev/image-generation";
const MIB: u64 = 1 << 20;
const MIN_STAGE: u64 = 16 * MIB;
pub(crate) const BUSY: Duration = Duration::from_secs(10);
pub(crate) const IDLE: Duration = Duration::from_secs(600);
pub(crate) const BLOCKED: Duration = Duration::from_secs(60);

/// A Job as the importer sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobState {
    Running,
    /// Foreground deletion is still draining the report Pod.
    Deleting,
    /// The container's termination message.
    Succeeded(String),
    Failed(String),
}

/// The exact Job whose termination report was observed.
#[derive(Debug, Clone)]
pub struct ObservedJob {
    pub state: JobState,
    pub uid: String,
    pub resource_version: String,
    /// [`CLAIM_UID`]: the image claim a CSI write Job was created for.
    pub claim_uid: Option<String>,
}

/// A CSI clone-source object `image-<image>-g<gen>`: absent, someone
/// else's (never adopted), or this BaseImage incarnation's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owned<T> {
    Absent,
    Foreign,
    Ours(T),
}

/// This BaseImage's image claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedClaim {
    pub uid: String,
    /// The bound capacity; `None` until bound.
    pub capacity_bytes: Option<u64>,
    pub deleting: bool,
}

/// This BaseImage's VolumeSnapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedSnapshot {
    pub uid: String,
    /// `spec.source.persistentVolumeClaimName`.
    pub source_claim: Option<String>,
    pub ready: bool,
    pub restore_bytes: Option<u64>,
    /// `status.error.message` from the snapshot controller.
    pub error: Option<String>,
    pub deleting: bool,
}

mod cluster;
pub use cluster::KubeImportCluster;

#[async_trait::async_trait]
pub trait ImportCluster: Send + Sync {
    /// Refuse a stale parent and reconcile from the current API status.
    async fn check_image(&self, image: &BaseImage) -> Result<BaseImage>;
    async fn job(&self, image: &BaseImage, name: &str) -> Result<Option<ObservedJob>>;
    async fn create_job(&self, image: &BaseImage, job: &serde_json::Value) -> Result<()>;
    /// Deletes a Job and its Pods; absent is fine.
    async fn delete_job(
        &self,
        image: &BaseImage,
        name: &str,
        observed: Option<&ObservedJob>,
    ) -> Result<()>;
    async fn patch_status(&self, image: &BaseImage, status: &BaseImageStatus) -> Result<()>;
    /// Change only this controller's finalizer on the current object.
    async fn set_finalizer(&self, image: &BaseImage, present: bool) -> Result<()>;
    /// The CSI image claim `image-<image>-g<gen>`.
    async fn image_claim(&self, image: &BaseImage) -> Result<Owned<ObservedClaim>>;
    /// Creates [`render_claim`]'s claim; an existing claim must be ours.
    async fn create_image_claim(&self, image: &BaseImage, claim: &serde_json::Value) -> Result<()>;
    /// The CSI VolumeSnapshot `image-<image>-g<gen>`.
    async fn image_snapshot(&self, image: &BaseImage) -> Result<Owned<ObservedSnapshot>>;
    /// Creates [`render_snapshot`]'s snapshot; an existing one must be ours.
    async fn create_image_snapshot(
        &self,
        image: &BaseImage,
        snapshot: &serde_json::Value,
    ) -> Result<()>;
}

/// Where sealed generations live.
pub enum ImportBackend {
    Csi(CsiImages),
}

/// The importer's CSI settings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CsiImages {
    /// `QRAB_DISK_STORAGE_CLASS`, as for the operator's disk claims: CSI
    /// clones stay within one class (one driver, for snapshots).
    pub storage_class: Option<String>,
    /// `QRAB_IMAGE_SNAPSHOT_CLASS`; unset seals into the claim itself.
    pub snapshot_class: Option<String>,
}

impl CsiImages {
    /// The CSI settings when the operator's disk-backend selection
    /// ([`crate::provision::backend_from_env`]) picks CSI, else `None`.
    ///
    /// ```
    /// use qrab_operator::image_import::CsiImages;
    /// fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    ///     move |name| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
    /// }
    /// let csi = CsiImages::from_env(env(&[("QRAB_IMAGE_SNAPSHOT_CLASS", "csi-snap")])).unwrap();
    /// assert_eq!(csi.unwrap().snapshot_class.as_deref(), Some("csi-snap"));
    /// assert!(CsiImages::from_env(env(&[("QRAB_IMAGE_SNAPSHOT_CLASS", "Snap_1")])).is_err());
    /// ```
    pub fn from_env(
        var: impl Fn(&str) -> Option<String>,
    ) -> std::result::Result<Option<Self>, String> {
        let Some(disks) = crate::provision::backend_from_env(&var)? else {
            return Ok(None);
        };
        let snapshot_class = var("QRAB_IMAGE_SNAPSHOT_CLASS").filter(|c| !c.is_empty());
        if let Some(class) = &snapshot_class
            && !crate::meta::dns_name(class)
        {
            return Err(format!(
                "QRAB_IMAGE_SNAPSHOT_CLASS {class:?} is not a VolumeSnapshotClass name"
            ));
        }
        Ok(Some(Self {
            storage_class: disks.storage_class,
            snapshot_class,
        }))
    }
}

pub struct Importer {
    pub cluster: Arc<dyn ImportCluster>,
    pub backend: ImportBackend,
    pub namespace: String,
    /// Pinned image for the Job containers (qrab-operator with qemu-img).
    pub job_image: String,
    pub service_account: String,
}

pub fn inspect_job_name(name: &str) -> String {
    format!("{name}-inspect")
}
pub fn write_job_name(name: &str) -> String {
    format!("{name}-write")
}

/// The stage capacity for a raw size: whole MiB, at least 16 MiB.
///
/// ```
/// assert_eq!(qrab_operator::image_import::stage_capacity(117440512), 117440512);
/// assert_eq!(qrab_operator::image_import::stage_capacity(512), 16 << 20);
/// assert_eq!(qrab_operator::image_import::stage_capacity((20 << 20) + 512), 21 << 20);
/// ```
pub fn stage_capacity(size: u64) -> u64 {
    size.div_ceil(MIB).saturating_mul(MIB).max(MIN_STAGE)
}

pub(crate) fn owner(image: &BaseImage) -> serde_json::Value {
    json!([{
        "apiVersion": "qrab.dev/v1alpha1", "kind": "BaseImage",
        "name": image.name_any(), "uid": image.uid().unwrap_or_default(),
        "controller": true, "blockOwnerDeletion": false,
    }])
}

pub(crate) fn labels(image: &BaseImage, component: &str) -> serde_json::Value {
    json!({
        "app.kubernetes.io/name": "qrab-image-job",
        "app.kubernetes.io/component": component,
        "app.kubernetes.io/instance": image.name_any(),
        "app.kubernetes.io/managed-by": MANAGER,
        "qrab.dev/owner-uid": image.uid().unwrap_or_default(),
    })
}

/// The clone source's labels; admission derives its name from them.
fn source_labels(image: &BaseImage) -> serde_json::Value {
    let mut labels = labels(image, SOURCE_COMPONENT);
    labels["app.kubernetes.io/name"] = json!("qrab-image");
    labels[IMAGE_LABEL] = json!(image.spec.image);
    labels[GENERATION_LABEL] = json!(image.spec.generation.to_string());
    labels
}

fn source_metadata(image: &BaseImage, namespace: &str) -> serde_json::Value {
    json!({"name": source_name(&image.spec.image, image.spec.generation), "namespace": namespace,
        "labels": source_labels(image), "ownerReferences": owner(image)})
}

/// The block PVC a CSI generation is written to: `capacity` bytes of the
/// configured class, BaseImage-owned (garbage collected with it).
pub fn render_claim(
    image: &BaseImage,
    namespace: &str,
    csi: &CsiImages,
    capacity: u64,
) -> serde_json::Value {
    let mut claim = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": source_metadata(image, namespace),
        "spec": {"accessModes": ["ReadWriteOnce"], "volumeMode": "Block",
            "resources": {"requests": {"storage": capacity.to_string()}}},
    });
    if let Some(class) = &csi.storage_class {
        claim["spec"]["storageClassName"] = json!(class);
    }
    claim
}

/// The VolumeSnapshot of the written claim, of the same name.
pub fn render_snapshot(image: &BaseImage, namespace: &str, class: &str) -> serde_json::Value {
    let metadata = source_metadata(image, namespace);
    let claim = metadata["name"].clone();
    json!({
        "apiVersion": "snapshot.storage.k8s.io/v1", "kind": "VolumeSnapshot",
        "metadata": metadata,
        "spec": {"volumeSnapshotClassName": class, "source": {"persistentVolumeClaimName": claim}},
    })
}

/// What a write Job writes to.
enum Target<'a> {
    /// The CSI image claim of this UID, mapped at [`image_job::DEVICE`].
    Claim(&'a str),
}

/// Where the Job is (or the transition the reconcile already saved).
pub(crate) type Step<T> = std::result::Result<T, Duration>;

impl Importer {
    /// One Job Pod: no token, no privileges, a sized scratch volume, and the
    /// report in the termination message.
    pub fn render_job(
        &self,
        image: &BaseImage,
        component: &str,
        args: Vec<String>,
        scratch: u64,
    ) -> serde_json::Value {
        self.render(image, component, args, scratch, None)
    }

    /// The CSI write Job (`image-job write-block`) for the claim `claim_uid`.
    pub fn render_block_job(
        &self,
        image: &BaseImage,
        size: u64,
        claim_uid: &str,
    ) -> serde_json::Value {
        let mut args = Self::source_args(image);
        args.extend(["--size-bytes".into(), size.to_string()]);
        self.render(
            image,
            "write",
            args,
            size.saturating_mul(2) + (1 << 30),
            Some(Target::Claim(claim_uid)),
        )
    }

    fn render(
        &self,
        image: &BaseImage,
        component: &str,
        args: Vec<String>,
        scratch: u64,
        target: Option<Target>,
    ) -> serde_json::Value {
        let name = image.name_any();
        let job = if component == "inspect" {
            inspect_job_name(&name)
        } else {
            write_job_name(&name)
        };
        let mode = match target {
            Some(Target::Claim(_)) => "write-block",
            _ => component,
        };
        let mut command = vec![
            "/usr/local/bin/qrab-operator".to_owned(),
            "image-job".into(),
            mode.into(),
        ];
        command.extend(args);
        let mounts = vec![json!({"name": "work", "mountPath": image_job::WORK_DIR})];
        let mut volumes = vec![
            json!({"name": "work", "emptyDir": {"sizeLimit": format!("{}Mi", scratch.div_ceil(MIB))}}),
        ];
        let mut devices = Vec::new();
        let mut annotations = serde_json::Map::new();
        match target {
            None => {}
            Some(Target::Claim(uid)) => {
                devices.push(json!({"name": "image", "devicePath": image_job::DEVICE}));
                volumes.push(json!({"name": "image", "persistentVolumeClaim": {
                    "claimName": source_name(&image.spec.image, image.spec.generation)}}));
                annotations.insert(CLAIM_UID.into(), json!(uid));
            }
        }
        let mut container = json!({
            "name": CONTAINER,
            "image": self.job_image,
            // Always: with the digest pinned this costs a manifest check, and
            // the registry authorizes every Job's pull, which a node's image
            // cache would otherwise serve.
            "imagePullPolicy": "Always",
            "command": command,
            "terminationMessagePolicy": "File",
            "resources": {"requests": {"cpu": "250m", "memory": "256Mi"}, "limits": {"memory": "1Gi"}},
            "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
                "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": mounts,
        });
        if !devices.is_empty() {
            container["volumeDevices"] = devices.into();
        }
        let mut metadata = json!({"name": job, "namespace": self.namespace,
            "labels": labels(image, component), "ownerReferences": owner(image)});
        if !annotations.is_empty() {
            metadata["annotations"] = annotations.into();
        }
        json!({
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": metadata,
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": 7200,
                "template": {
                    "metadata": {"labels": labels(image, component)},
                    "spec": {
                        "serviceAccountName": self.service_account,
                        "automountServiceAccountToken": false,
                        "enableServiceLinks": false,
                        "restartPolicy": "Never",
                        // Tolerated, so that a cluster whose nodes are all
                        // control-plane nodes can run the Jobs.
                        "tolerations": [{"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}],
                        "securityContext": {"runAsNonRoot": true, "runAsUser": 10001, "runAsGroup": 10001,
                            "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [container],
                        "volumes": volumes,
                    }
                }
            }
        })
    }

    pub(crate) fn source_args(image: &BaseImage) -> Vec<String> {
        let s = &image.spec.source;
        vec![
            "--url".into(),
            s.url.clone(),
            "--sha256".into(),
            s.sha256.clone(),
            "--format".into(),
            s.format.as_str().into(),
        ]
    }

    pub(crate) async fn save(&self, image: &BaseImage, status: &BaseImageStatus) -> Result<()> {
        if image.status.as_ref() != Some(status) {
            self.cluster.patch_status(image, status).await?;
        }
        Ok(())
    }

    pub(crate) async fn clean(&self, image: &BaseImage) -> Result<()> {
        let name = image.name_any();
        self.cluster
            .delete_job(image, &inspect_job_name(&name), None)
            .await?;
        self.cluster
            .delete_job(image, &write_job_name(&name), None)
            .await?;
        match &self.backend {
            ImportBackend::Csi(_) => Ok(()),
        }
    }

    /// Aborts an unsealed stage. `false` while a seal is in progress. A CSI
    /// image claim is rewritten by the next attempt and garbage collected
    /// with its BaseImage, so there is nothing to abort.
    pub(crate) async fn abort(&self, _image: &BaseImage) -> Result<bool> {
        match &self.backend {
            ImportBackend::Csi(_) => Ok(true),
        }
    }

    /// Counts a failed attempt; the last one fails the image.
    pub(crate) async fn attempt_failed(
        &self,
        image: &BaseImage,
        status: &mut BaseImageStatus,
        message: String,
        fatal: bool,
    ) -> Result<Duration> {
        status.attempts += 1;
        status.message = message;
        if fatal || status.attempts >= MAX_ATTEMPTS {
            status.phase = ImagePhase::Failed;
            self.save(image, status).await?;
            if !self.abort(image).await? {
                return Ok(BUSY);
            }
            self.clean(image).await?;
            return Ok(IDLE);
        }
        status.phase = ImagePhase::Pending;
        self.save(image, status).await?;
        Ok(Duration::from_secs(30 * u64::from(status.attempts)))
    }

    /// One reconcile; returns when to look again.
    pub async fn reconcile(&self, image: &BaseImage) -> Result<Duration> {
        let current = self.cluster.check_image(image).await?;
        let image = &current;
        let name = image.name_any();
        let finalizers = image.finalizers().to_vec();
        if image.meta().deletion_timestamp.is_some() {
            if finalizers.iter().any(|f| f == FINALIZER) {
                let sealed = matches!(image.phase(), ImagePhase::Sealed | ImagePhase::Retired);
                if !sealed && !self.abort(image).await? {
                    return Ok(BUSY);
                }
                self.clean(image).await?;
                self.cluster.set_finalizer(image, false).await?;
            }
            return Ok(IDLE);
        }
        let mut status = image.status.clone().unwrap_or_default();
        status.observed_generation = image.meta().generation;
        let expected = BaseImage::expected_name(&image.spec);
        if name != expected {
            status.phase = ImagePhase::Failed;
            status.message = format!(
                "a BaseImage for {} generation {} must be named {expected}",
                image.spec.image, image.spec.generation
            );
            self.save(image, &status).await?;
            return Ok(IDLE);
        }
        if !finalizers.iter().any(|f| f == FINALIZER) {
            self.cluster.set_finalizer(image, true).await?;
        }
        match &self.backend {
            ImportBackend::Csi(csi) => self.reconcile_csi(csi, image, status).await,
        }
    }

    /// 1. Inspect: download, verify and measure. The raw size, once known.
    pub(crate) async fn inspect(
        &self,
        image: &BaseImage,
        status: &mut BaseImageStatus,
    ) -> Result<Step<u64>> {
        if let Some(size) = status.size_bytes {
            return Ok(Ok(size));
        }
        let name = image.name_any();
        let inspect = self.cluster.job(image, &inspect_job_name(&name)).await?;
        match inspect.as_ref().map(|job| &job.state) {
            None => {
                let job = self.render_job(
                    image,
                    "inspect",
                    Self::source_args(image),
                    image_job::MAX_IMAGE_BYTES + (1 << 30),
                );
                self.cluster.create_job(image, &job).await?;
                status.phase = ImagePhase::Inspecting;
                status.message = "Downloading and checking the image.".into();
                self.save(image, status).await?;
                Ok(Err(BUSY))
            }
            Some(JobState::Running | JobState::Deleting) => Ok(Err(BUSY)),
            Some(JobState::Failed(message)) => {
                let failure = serde_json::from_str::<Failure>(message).ok();
                let fatal = failure
                    .as_ref()
                    .is_some_and(|f| f.error == "sha256-mismatch");
                let text = failure
                    .map(|f| f.message)
                    .unwrap_or_else(|| "the inspect Job failed".into());
                let next = self
                    .attempt_failed(image, status, format!("Inspect: {text}"), fatal)
                    .await?;
                self.cluster
                    .delete_job(image, &inspect_job_name(&name), inspect.as_ref())
                    .await?;
                Ok(Err(next))
            }
            Some(JobState::Succeeded(message)) => {
                match serde_json::from_str::<Inspected>(message) {
                    Ok(inspected) if inspected.virtual_size <= image_job::MAX_IMAGE_BYTES => {
                        status.size_bytes = Some(inspected.virtual_size);
                        status.capacity_bytes = Some(stage_capacity(inspected.virtual_size));
                        self.save(image, status).await?;
                        self.cluster
                            .delete_job(image, &inspect_job_name(&name), inspect.as_ref())
                            .await?;
                        Ok(Ok(inspected.virtual_size))
                    }
                    _ => {
                        let next = self
                            .attempt_failed(image, status, "Inspect: no valid report".into(), false)
                            .await?;
                        self.cluster
                            .delete_job(image, &inspect_job_name(&name), inspect.as_ref())
                            .await?;
                        Ok(Err(next))
                    }
                }
            }
        }
    }

    /// A same-name object that is not this BaseImage's blocks the import
    /// until an administrator removes it; it is never adopted.
    pub(crate) async fn blocked(
        &self,
        image: &BaseImage,
        status: &mut BaseImageStatus,
        message: String,
    ) -> Result<Duration> {
        status.message = message;
        self.save(image, status).await?;
        Ok(BLOCKED)
    }

    async fn seal_csi(
        &self,
        image: &BaseImage,
        mut status: BaseImageStatus,
        source: CloneSource,
        capacity: u64,
    ) -> Result<Duration> {
        anyhow::ensure!(
            status.sha256.as_deref().is_some_and(image_job::sha256_hex)
                && status.size_bytes.is_some(),
            "a sealed CSI image needs a verified write"
        );
        status.phase = ImagePhase::Sealed;
        status.adopted = false;
        status.capacity_bytes = Some(capacity);
        status.message = format!("Sealed into {:?} {}.", source.kind, source.name);
        status.source = Some(source);
        // Persist the exact immutable source before deleting the report Job.
        // A later reconcile can now clean up without starting a new write.
        self.save(image, &status).await?;
        self.clean(image).await?;
        Ok(IDLE)
    }

    async fn reconcile_csi(
        &self,
        csi: &CsiImages,
        image: &BaseImage,
        mut status: BaseImageStatus,
    ) -> Result<Duration> {
        let name = image.name_any();
        let source = source_name(&image.spec.image, image.spec.generation);
        match status.phase {
            ImagePhase::Retired | ImagePhase::Failed => {
                self.clean(image).await?;
                return Ok(IDLE);
            }
            ImagePhase::Sealed => {
                // The operator refuses new clones of a retired generation; the
                // source stays until the BaseImage is deleted.
                if image.spec.retired {
                    status.phase = ImagePhase::Retired;
                    status.message = format!(
                        "Retired: no new VMs clone this generation; {source} is kept until the BaseImage is deleted."
                    );
                    self.save(image, &status).await?;
                }
                // A failed cleanup can leave a completed Job behind. Keep
                // Sealed terminal while retrying its UID-bound deletion.
                self.clean(image).await?;
                return Ok(IDLE);
            }
            _ => {}
        }
        if image.spec.retired {
            self.clean(image).await?;
            status.phase = ImagePhase::Retired;
            status.message = "Retired before it was sealed.".into();
            self.save(image, &status).await?;
            return Ok(IDLE);
        }
        let size = match self.inspect(image, &mut status).await? {
            Ok(size) => size,
            Err(next) => return Ok(next),
        };
        // 2. The image claim, written by this BaseImage only.
        let claim = match self.cluster.image_claim(image).await? {
            Owned::Ours(claim) => claim,
            Owned::Foreign => {
                return self
                    .blocked(image, &mut status, format!(
                        "PersistentVolumeClaim {source} exists but is not this BaseImage's; remove it to import this generation."
                    ))
                    .await
            }
            Owned::Absent => {
                let claim = render_claim(image, &self.namespace, csi, stage_capacity(size));
                self.cluster.create_image_claim(image, &claim).await?;
                status.phase = ImagePhase::Staging;
                status.message = format!("Creating the image volume {source}.");
                self.save(image, &status).await?;
                return Ok(BUSY);
            }
        };
        if claim.deleting {
            status.message = format!("The image volume {source} is being deleted.");
            self.save(image, &status).await?;
            return Ok(BUSY);
        }
        // Sealing status records a verified write before the snapshot is
        // created. A Ready owned snapshot remains sufficient when its Job
        // report has already been cleaned up or the controller restarts.
        if status.phase == ImagePhase::Sealing && csi.snapshot_class.is_some() {
            match self.cluster.image_snapshot(image).await? {
                Owned::Foreign => {
                    return self
                        .blocked(
                            image,
                            &mut status,
                            format!("VolumeSnapshot {source} is not this BaseImage's."),
                        )
                        .await;
                }
                Owned::Ours(snapshot) => {
                    if snapshot.source_claim.as_deref() != Some(source.as_str())
                        || snapshot.deleting
                        || status.source.as_ref().is_some_and(|prior| {
                            prior.kind != CloneSourceKind::VolumeSnapshot
                                || prior.name != source
                                || prior.uid != snapshot.uid
                        })
                    {
                        return self
                            .blocked(
                                image,
                                &mut status,
                                format!("VolumeSnapshot {source} has a different source or UID."),
                            )
                            .await;
                    }
                    if !snapshot.ready {
                        return Ok(BUSY);
                    }
                    if !status.sha256.as_deref().is_some_and(image_job::sha256_hex) {
                        return self
                            .blocked(
                                image,
                                &mut status,
                                format!("VolumeSnapshot {source} has no verified write digest."),
                            )
                            .await;
                    };
                    let capacity = snapshot
                        .restore_bytes
                        .or(claim.capacity_bytes)
                        .unwrap_or_else(|| stage_capacity(size));
                    return self
                        .seal_csi(
                            image,
                            status,
                            CloneSource {
                                kind: CloneSourceKind::VolumeSnapshot,
                                name: source,
                                uid: snapshot.uid,
                            },
                            capacity,
                        )
                        .await;
                }
                Owned::Absent => {}
            }
        }
        // 3. Write onto that exact claim.
        let write_name = write_job_name(&name);
        let write = self.cluster.job(image, &write_name).await?;
        let written = match write.as_ref().map(|job| &job.state) {
            None => {
                let job = self.render_block_job(image, size, &claim.uid);
                self.cluster.create_job(image, &job).await?;
                status.phase = ImagePhase::Writing;
                status.message = format!("Converting the image and writing it to {source}.");
                self.save(image, &status).await?;
                return Ok(BUSY);
            }
            Some(JobState::Running | JobState::Deleting) => return Ok(BUSY),
            Some(JobState::Failed(message)) => {
                let text = serde_json::from_str::<Failure>(message)
                    .map(|f| f.message)
                    .unwrap_or_else(|_| "the write Job failed".into());
                let next = self
                    .attempt_failed(image, &mut status, format!("Write: {text}"), false)
                    .await?;
                self.cluster
                    .delete_job(image, &write_name, write.as_ref())
                    .await?;
                return Ok(next);
            }
            Some(JobState::Succeeded(message)) => {
                let same_claim = write
                    .as_ref()
                    .is_some_and(|job| job.claim_uid.as_deref() == Some(claim.uid.as_str()));
                match serde_json::from_str::<Written>(message) {
                    Ok(w)
                        if same_claim
                            && w.size_bytes == size
                            && image_job::sha256_hex(&w.sha256) =>
                    {
                        w
                    }
                    _ => {
                        let next = self
                            .attempt_failed(
                                image,
                                &mut status,
                                format!("Write: no valid report for the image volume {source}"),
                                false,
                            )
                            .await?;
                        self.cluster
                            .delete_job(image, &write_name, write.as_ref())
                            .await?;
                        return Ok(next);
                    }
                }
            }
        };
        // 4. Seal: snapshot the written claim, or use the claim itself.
        let (sealed, capacity) = match &csi.snapshot_class {
            None => {
                let Some(capacity) = claim.capacity_bytes else {
                    status.message = format!("Waiting for {source} to report its capacity.");
                    self.save(image, &status).await?;
                    return Ok(BUSY);
                };
                let kind = CloneSourceKind::PersistentVolumeClaim;
                ((kind, claim.uid.clone()), capacity)
            }
            Some(class) => match self.cluster.image_snapshot(image).await? {
                Owned::Foreign => {
                    return self
                        .blocked(image, &mut status, format!(
                            "VolumeSnapshot {source} exists but is not this BaseImage's; remove it to import this generation."
                        ))
                        .await
                }
                Owned::Absent => {
                    let snapshot = render_snapshot(image, &self.namespace, class);
                    self.cluster.create_image_snapshot(image, &snapshot).await?;
                    status.phase = ImagePhase::Sealing;
                    status.sha256 = Some(written.sha256);
                    status.message = format!("Snapshotting {source}.");
                    self.save(image, &status).await?;
                    return Ok(BUSY);
                }
                Owned::Ours(snapshot) => {
                    if snapshot.source_claim.as_deref() != Some(source.as_str())
                        || snapshot.deleting
                    {
                        return self
                            .blocked(image, &mut status, format!(
                                "VolumeSnapshot {source} is being deleted or does not snapshot the image volume."
                            ))
                            .await;
                    }
                    if !snapshot.ready {
                        status.phase = ImagePhase::Sealing;
                        status.sha256 = Some(written.sha256);
                        status.message = match snapshot.error {
                            Some(error) => format!("Snapshotting {source}: {error}"),
                            None => format!("Waiting for VolumeSnapshot {source} to be ready."),
                        };
                        self.save(image, &status).await?;
                        return Ok(BUSY);
                    }
                    let capacity = snapshot
                        .restore_bytes
                        .or(claim.capacity_bytes)
                        .unwrap_or_else(|| stage_capacity(size));
                    ((CloneSourceKind::VolumeSnapshot, snapshot.uid), capacity)
                }
            },
        };
        let (kind, uid) = sealed;
        status.size_bytes = Some(size);
        status.sha256 = Some(written.sha256);
        self.seal_csi(
            image,
            status,
            CloneSource {
                kind,
                name: source,
                uid,
            },
            capacity,
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests;
