//! Kubernetes effects are conditional on the BaseImage and child incarnations.
use super::*;
use anyhow::{bail, ensure};
use k8s_openapi::{
    api::{
        batch::v1::Job,
        core::v1::{PersistentVolumeClaim, Pod},
    },
    apimachinery::pkg::apis::meta::v1::ObjectMeta,
};
use kube::{
    Api,
    api::{DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams, Preconditions},
    core::{ApiResource, GroupVersionKind},
};

pub struct KubeImportCluster {
    pub jobs: Api<Job>,
    pub pods: Api<Pod>,
    pub images: Api<BaseImage>,
    pub claims: Api<PersistentVolumeClaim>,
    pub snapshots: Api<DynamicObject>,
}

fn identity(metadata: &ObjectMeta) -> Result<Preconditions> {
    ensure!(
        metadata.uid.as_deref().is_some_and(|s| !s.is_empty())
            && metadata
                .resource_version
                .as_deref()
                .is_some_and(|s| !s.is_empty()),
        "object UID and resourceVersion are required"
    );
    Ok(Preconditions {
        uid: metadata.uid.clone(),
        resource_version: metadata.resource_version.clone(),
    })
}

fn owned(metadata: &ObjectMeta, image: &BaseImage, name: &str) -> Result<()> {
    let uid = image
        .uid()
        .filter(|s| !s.is_empty())
        .context("BaseImage UID is required")?;
    ensure!(
        metadata.name.as_deref() == Some(name)
            && metadata.namespace == image.namespace()
            && metadata.owner_references.as_deref().is_some_and(|owners| {
                matches!(owners, [owner] if owner.api_version == "qrab.dev/v1alpha1"
                    && owner.kind == "BaseImage" && owner.name == image.name_any()
                    && owner.uid == uid && owner.controller == Some(true))
            }),
        "{name} is not owned by this BaseImage incarnation"
    );
    Ok(())
}

/// A clone source this BaseImage incarnation created: its single controller,
/// its owner-UID, component and image labels, and the name they derive.
fn source_owned(metadata: &ObjectMeta, image: &BaseImage) -> bool {
    let name = source_name(&image.spec.image, image.spec.generation);
    let labels = metadata.labels.clone().unwrap_or_default();
    let label = |key: &str| labels.get(key).map(String::as_str);
    owned(metadata, image, &name).is_ok()
        && label("qrab.dev/owner-uid") == image.uid().as_deref()
        && label("app.kubernetes.io/component") == Some(SOURCE_COMPONENT)
        && label(IMAGE_LABEL) == Some(image.spec.image.as_str())
        && label(GENERATION_LABEL) == Some(image.spec.generation.to_string().as_str())
}

impl KubeImportCluster {
    pub fn new(client: kube::Client, namespace: &str) -> Self {
        let snapshot = ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk("snapshot.storage.k8s.io", "v1", "VolumeSnapshot"),
            "volumesnapshots",
        );
        Self {
            jobs: Api::namespaced(client.clone(), namespace),
            pods: Api::namespaced(client.clone(), namespace),
            images: Api::namespaced(client.clone(), namespace),
            claims: Api::namespaced(client.clone(), namespace),
            snapshots: Api::namespaced_with(client, namespace, &snapshot),
        }
    }

    async fn source_claim(&self, image: &BaseImage) -> Result<Owned<ObservedClaim>> {
        let name = source_name(&image.spec.image, image.spec.generation);
        let Some(claim) = self.claims.get_opt(&name).await? else {
            return Ok(Owned::Absent);
        };
        let spec = claim.spec.as_ref();
        if !source_owned(&claim.metadata, image)
            || spec.and_then(|s| s.volume_mode.as_deref()) != Some("Block")
        {
            return Ok(Owned::Foreign);
        }
        identity(&claim.metadata)?;
        let status = claim.status.as_ref();
        let capacity_bytes = status
            .filter(|s| s.phase.as_deref() == Some("Bound"))
            .and_then(|s| s.capacity.as_ref()?.get("storage"))
            .and_then(|q| crate::csi::quantity_bytes(&q.0));
        Ok(Owned::Ours(ObservedClaim {
            uid: claim.metadata.uid.clone().expect("checked UID"),
            capacity_bytes,
            deleting: claim.metadata.deletion_timestamp.is_some(),
        }))
    }

    async fn source_snapshot(&self, image: &BaseImage) -> Result<Owned<ObservedSnapshot>> {
        let name = source_name(&image.spec.image, image.spec.generation);
        // A cluster without the snapshot API answers 404 like a missing object.
        let Some(object) = self.snapshots.get_opt(&name).await? else {
            return Ok(Owned::Absent);
        };
        if !source_owned(&object.metadata, image) {
            return Ok(Owned::Foreign);
        }
        identity(&object.metadata)?;
        let data = &object.data;
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        Ok(Owned::Ours(ObservedSnapshot {
            uid: object.metadata.uid.clone().expect("checked UID"),
            source_claim: text(&data["spec"]["source"]["persistentVolumeClaimName"]),
            ready: data["status"]["readyToUse"] == json!(true),
            restore_bytes: data["status"]["restoreSize"]
                .as_str()
                .and_then(crate::csi::quantity_bytes),
            error: text(&data["status"]["error"]["message"]),
            deleting: object.metadata.deletion_timestamp.is_some(),
        }))
    }

    /// Refresh only metadata/status progress. An old reconcile must not cross
    /// recreation, spec changes or the beginning of deletion. Refreshing the
    /// version permits multiple status writes within one reconcile.
    async fn current(&self, observed: &BaseImage) -> Result<BaseImage> {
        identity(&observed.metadata)?;
        ensure!(
            observed.metadata.generation.is_some(),
            "BaseImage generation is required"
        );
        let current = self.images.get(&observed.name_any()).await?;
        identity(&current.metadata)?;
        ensure!(
            current.uid() == observed.uid()
                && current.namespace() == observed.namespace()
                && current.metadata.generation == observed.metadata.generation
                && current.spec == observed.spec
                && current.metadata.deletion_timestamp.is_some()
                    == observed.metadata.deletion_timestamp.is_some(),
            "BaseImage changed while the importer was reconciling"
        );
        Ok(current)
    }

    async fn owned_job(&self, image: &BaseImage, name: &str) -> Result<Option<Job>> {
        let job = self.jobs.get_opt(name).await?;
        if let Some(job) = &job {
            owned(&job.metadata, image, name)?;
            identity(&job.metadata)?;
        }
        Ok(job)
    }
}

fn termination_message(pods: &[Pod], job: &Job, succeeded: bool) -> String {
    pods.iter()
        .filter(|pod| {
            pod.namespace() == job.namespace()
                && pod.owner_references().iter().any(|owner| {
                    owner.api_version == "batch/v1"
                        && owner.kind == "Job"
                        && owner.name == job.name_any()
                        && Some(&owner.uid) == job.metadata.uid.as_ref()
                        && owner.controller == Some(true)
                })
        })
        .filter_map(|pod| pod.status.as_ref()?.container_statuses.as_ref())
        .flatten()
        .filter(|container| container.name == CONTAINER)
        .filter_map(|container| container.state.as_ref()?.terminated.as_ref())
        .filter(|terminated| !succeeded || terminated.exit_code == 0)
        .find_map(|terminated| terminated.message.clone())
        .unwrap_or_default()
}

#[async_trait::async_trait]
impl ImportCluster for KubeImportCluster {
    async fn check_image(&self, image: &BaseImage) -> Result<BaseImage> {
        self.current(image).await
    }

    async fn job(&self, image: &BaseImage, name: &str) -> Result<Option<ObservedJob>> {
        self.current(image).await?;
        let Some(job) = self.owned_job(image, name).await? else {
            return Ok(None);
        };
        let done = |kind: &str| {
            job.status
                .as_ref()
                .and_then(|s| s.conditions.as_ref())
                .is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|c| c.type_ == kind && c.status == "True")
                })
        };
        let (succeeded, failed) = (done("Complete"), done("Failed"));
        let state = if job.metadata.deletion_timestamp.is_some() {
            JobState::Deleting
        } else if succeeded || failed {
            let pods = self
                .pods
                .list(
                    &ListParams::default().labels(&format!("batch.kubernetes.io/job-name={name}")),
                )
                .await?;
            let message = termination_message(&pods.items, &job, succeeded);
            if succeeded {
                JobState::Succeeded(message)
            } else {
                JobState::Failed(message)
            }
        } else {
            JobState::Running
        };
        let claim_uid = job.annotations().get(CLAIM_UID).cloned();
        Ok(Some(ObservedJob {
            state,
            uid: job.metadata.uid.expect("checked UID"),
            resource_version: job.metadata.resource_version.expect("checked version"),
            claim_uid,
        }))
    }

    async fn create_job(&self, image: &BaseImage, value: &serde_json::Value) -> Result<()> {
        self.current(image).await?;
        let job: Job = serde_json::from_value(value.clone())?;
        let name = job.name_any();
        owned(&job.metadata, image, &name)?;
        match self.jobs.create(&PostParams::default(), &job).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if error.code == 409 => {
                self.owned_job(image, &name)
                    .await?
                    .context("conflicting Job disappeared")?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn delete_job(
        &self,
        image: &BaseImage,
        name: &str,
        observed: Option<&ObservedJob>,
    ) -> Result<()> {
        self.current(image).await?;
        let Some(job) = self.owned_job(image, name).await? else {
            return Ok(());
        };
        if job.metadata.deletion_timestamp.is_some() {
            return Ok(());
        }
        let preconditions = identity(&job.metadata)?;
        if let Some(observed) = observed {
            ensure!(
                preconditions.uid.as_deref() == Some(&observed.uid)
                    && preconditions.resource_version.as_deref()
                        == Some(&observed.resource_version),
                "Job changed after its report was observed"
            );
        }
        match self
            .jobs
            .delete(
                name,
                &DeleteParams::foreground().preconditions(preconditions),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if error.code == 404 => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    async fn patch_status(&self, image: &BaseImage, status: &BaseImageStatus) -> Result<()> {
        let current = self.current(image).await?;
        if let Some(previous) = current.status.as_ref() {
            match previous.phase {
                ImagePhase::Sealed => ensure!(
                    matches!(status.phase, ImagePhase::Sealed | ImagePhase::Retired)
                        && status.source == previous.source
                        && status.sha256 == previous.sha256,
                    "a sealed BaseImage cannot regress or change its source"
                ),
                ImagePhase::Retired => ensure!(
                    status.phase == ImagePhase::Retired
                        && status.source == previous.source
                        && status.sha256 == previous.sha256,
                    "a retired BaseImage cannot regress or change its source"
                ),
                ImagePhase::Failed => ensure!(
                    status.phase == ImagePhase::Failed,
                    "a failed BaseImage cannot resume the import"
                ),
                _ => {}
            }
        }
        self.images.patch_status(&image.name_any(), &PatchParams::default(), &Patch::Merge(json!({
            "metadata":{"uid":current.metadata.uid,"resourceVersion":current.metadata.resource_version},
            "status":status
        }))).await?;
        Ok(())
    }

    async fn set_finalizer(&self, image: &BaseImage, present: bool) -> Result<()> {
        let current = self.current(image).await?;
        let mut finalizers: Vec<_> = current
            .finalizers()
            .iter()
            .filter(|f| *f != FINALIZER)
            .cloned()
            .collect();
        if present {
            finalizers.push(FINALIZER.into());
        }
        if finalizers == current.finalizers() {
            return Ok(());
        }
        self.images.patch(&image.name_any(), &PatchParams::default(), &Patch::Merge(json!({
            "metadata":{"uid":current.metadata.uid,"resourceVersion":current.metadata.resource_version,"finalizers":finalizers}
        }))).await?;
        Ok(())
    }

    async fn image_claim(&self, image: &BaseImage) -> Result<Owned<ObservedClaim>> {
        self.current(image).await?;
        self.source_claim(image).await
    }

    async fn create_image_claim(&self, image: &BaseImage, value: &serde_json::Value) -> Result<()> {
        self.current(image).await?;
        let claim: PersistentVolumeClaim = serde_json::from_value(value.clone())?;
        ensure!(
            source_owned(&claim.metadata, image),
            "the image claim must be this BaseImage's"
        );
        match self.claims.create(&PostParams::default(), &claim).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if error.code == 409 => {
                match self.source_claim(image).await? {
                    Owned::Ours(_) => Ok(()),
                    _ => bail!("a conflicting image claim is not this BaseImage's"),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn image_snapshot(&self, image: &BaseImage) -> Result<Owned<ObservedSnapshot>> {
        self.current(image).await?;
        self.source_snapshot(image).await
    }

    async fn create_image_snapshot(
        &self,
        image: &BaseImage,
        value: &serde_json::Value,
    ) -> Result<()> {
        self.current(image).await?;
        let snapshot: DynamicObject = serde_json::from_value(value.clone())?;
        ensure!(
            source_owned(&snapshot.metadata, image),
            "the image snapshot must be this BaseImage's"
        );
        match self
            .snapshots
            .create(&PostParams::default(), &snapshot)
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if error.code == 409 => {
                match self.source_snapshot(image).await? {
                    Owned::Ours(_) => Ok(()),
                    _ => bail!("a conflicting image snapshot is not this BaseImage's"),
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}
