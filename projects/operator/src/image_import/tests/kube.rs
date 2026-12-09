//! Real adapter requests against a private, version-checking API fixture.
use super::*;
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::Value;
use std::future::IntoFuture;

const IMAGE_PATH: &str = "/apis/qrab.dev/v1alpha1/namespaces/qrab/baseimages/cirros-g2";
const JOB_PATH: &str = "/apis/batch/v1/namespaces/qrab/jobs/cirros-g2-inspect";

pub(crate) struct ApiObjects {
    pub(crate) image: Value,
    job: Option<Value>,
    pods: Vec<Value>,
    job_deletes: Vec<Value>,
    image_patches: Vec<Value>,
    job_delete_replacement: Option<Value>,
    image_patch_conflict: bool,
}

#[derive(Clone)]
pub(crate) struct ApiState(pub(crate) Arc<Mutex<ApiObjects>>);

pub(crate) fn failure(code: StatusCode) -> Response {
    let reason = match code {
        StatusCode::NOT_FOUND => "NotFound",
        StatusCode::CONFLICT => "Conflict",
        StatusCode::UNPROCESSABLE_ENTITY => "Invalid",
        _ => "InternalError",
    };
    (
        code,
        Json(json!({"apiVersion":"v1","kind":"Status","status":"Failure",
        "code":code.as_u16(),"reason":reason,"message":"fixture refused request"})),
    )
        .into_response()
}

async fn current_image(State(state): State<ApiState>) -> Json<Value> {
    Json(state.0.lock().unwrap().image.clone())
}

async fn patch_image(State(state): State<ApiState>, Json(patch): Json<Value>) -> Response {
    let mut state = state.0.lock().unwrap();
    if state.image_patch_conflict {
        state.image["metadata"]["resourceVersion"] = json!("concurrent-22");
    }
    if patch["metadata"]["uid"] != state.image["metadata"]["uid"]
        || patch["metadata"]["resourceVersion"] != state.image["metadata"]["resourceVersion"]
    {
        return failure(StatusCode::CONFLICT);
    }
    state.image_patches.push(patch.clone());
    json_patch::merge(&mut state.image, &patch);
    state.image["metadata"]["resourceVersion"] =
        json!(format!("write-{}", state.image_patches.len()));
    Json(state.image.clone()).into_response()
}

async fn current_job(State(state): State<ApiState>) -> Response {
    match &state.0.lock().unwrap().job {
        Some(job) => Json(job.clone()).into_response(),
        None => failure(StatusCode::NOT_FOUND),
    }
}

async fn create_job() -> Response {
    failure(StatusCode::CONFLICT)
}

async fn delete_job(State(state): State<ApiState>, Json(params): Json<Value>) -> Response {
    let mut state = state.0.lock().unwrap();
    state.job_deletes.push(params.clone());
    if let Some(replacement) = state.job_delete_replacement.take() {
        state.job = Some(replacement);
    }
    let Some(job) = &state.job else {
        return failure(StatusCode::NOT_FOUND);
    };
    if params["preconditions"]["uid"] != job["metadata"]["uid"]
        || params["preconditions"]["resourceVersion"] != job["metadata"]["resourceVersion"]
    {
        return failure(StatusCode::CONFLICT);
    }
    Json(state.job.take().unwrap()).into_response()
}

async fn pods(State(state): State<ApiState>) -> Json<Value> {
    Json(
        json!({"apiVersion":"v1","kind":"PodList","metadata":{},"items":state.0.lock().unwrap().pods}),
    )
}

pub(crate) struct Fixture {
    pub(crate) image: BaseImage,
    pub(crate) state: ApiState,
    pub(crate) cluster: Arc<KubeImportCluster>,
    pub(crate) server: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn owned_job(image: &BaseImage) -> Value {
    json!({"apiVersion":"batch/v1","kind":"Job",
        "metadata":{"name":"cirros-g2-inspect","namespace":"qrab","uid":"job-1","resourceVersion":"3",
            "ownerReferences":owner(image)},
        "status":{"conditions":[{"type":"Complete","status":"True"}]}})
}

fn report_pod(job_uid: &str, message: &str) -> Value {
    json!({"apiVersion":"v1","kind":"Pod",
    "metadata":{"name":format!("pod-{job_uid}"),"namespace":"qrab","uid":format!("pod-{job_uid}"),
        "ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","name":"cirros-g2-inspect","uid":job_uid,"controller":true}]},
    "status":{"phase":"Succeeded","containerStatuses":[{
        "name":CONTAINER,"image":"fixture","imageID":"fixture","ready":false,"restartCount":0,
        "state":{"terminated":{"exitCode":0,"message":message}}
    }]}})
}

impl Fixture {
    pub(crate) async fn new() -> Self {
        let mut image = bimg("cirros-g2");
        image.metadata.resource_version = Some("11".into());
        let state = ApiState(Arc::new(Mutex::new(ApiObjects {
            image: serde_json::to_value(&image).unwrap(),
            job: Some(owned_job(&image)),
            pods: vec![report_pod("job-1", "{\"virtualSize\":16777216}")],
            job_deletes: vec![],
            image_patches: vec![],
            job_delete_replacement: None,
            image_patch_conflict: false,
        })));
        let app = Router::new()
            .route(IMAGE_PATH, get(current_image).patch(patch_image))
            .route(
                &format!("{IMAGE_PATH}/status"),
                axum::routing::patch(patch_image),
            )
            .route(JOB_PATH, get(current_job).delete(delete_job))
            .route(
                "/apis/batch/v1/namespaces/qrab/jobs",
                axum::routing::post(create_job),
            )
            .route("/api/v1/namespaces/qrab/pods", get(pods));
        let app = app.with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = ::kube::Client::try_from(::kube::Config::new(
            format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap(),
        ))
        .unwrap();
        let server =
            tokio::spawn(async move { axum::serve(listener, app).into_future().await.unwrap() });
        Self {
            image,
            state,
            cluster: Arc::new(KubeImportCluster::new(client, "qrab")),
            server,
        }
    }
}

#[tokio::test]
async fn kube_adapter_never_consumes_or_deletes_a_foreign_same_name_job() {
    let fixture = Fixture::new().await;
    fixture.state.0.lock().unwrap().job.as_mut().unwrap()["metadata"]["ownerReferences"] = json!([{"apiVersion":"batch/v1","kind":"CronJob","name":"other","uid":"other-owner","controller":true}]);
    let importer = Importer {
        cluster: fixture.cluster.clone(),
        backend: ImportBackend::Csi(CsiImages::default()),
        namespace: "qrab".into(),
        job_image: "fixture".into(),
        service_account: "fixture".into(),
    };
    let error = importer.reconcile(&fixture.image).await.unwrap_err();
    assert!(error.to_string().contains("not owned"), "{error}");
    assert!(fixture.state.0.lock().unwrap().job_deletes.is_empty());
}

#[tokio::test]
async fn job_report_is_bound_to_the_job_uid_and_successful_container() {
    let fixture = Fixture::new().await;
    let expected = "{\"virtualSize\":16777216}";
    let mut wrong_attempt = report_pod("job-1", "failed attempt");
    wrong_attempt["status"]["containerStatuses"][0]["state"]["terminated"]["exitCode"] = json!(1);
    fixture.state.0.lock().unwrap().pods = vec![
        report_pod("old-job", "foreign report"),
        wrong_attempt,
        report_pod("job-1", expected),
    ];
    let observed = fixture
        .cluster
        .job(&fixture.image, "cirros-g2-inspect")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed.state, JobState::Succeeded(expected.into()));
    assert_eq!(observed.uid, "job-1");
    assert_eq!(observed.resource_version, "3");
}

#[tokio::test]
async fn deleting_job_is_not_a_new_failed_report() {
    let fixture = Fixture::new().await;
    {
        let mut state = fixture.state.0.lock().unwrap();
        state.job.as_mut().unwrap()["metadata"]["deletionTimestamp"] =
            json!("2026-12-06T00:00:00Z");
        state.pods.clear();
    }
    let observed = fixture
        .cluster
        .job(&fixture.image, "cirros-g2-inspect")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(observed.state, JobState::Deleting);
    fixture
        .cluster
        .delete_job(&fixture.image, "cirros-g2-inspect", Some(&observed))
        .await
        .unwrap();
    assert!(fixture.state.0.lock().unwrap().job_deletes.is_empty());
}

#[tokio::test]
async fn sealed_status_cannot_regress_or_change_its_source() {
    let fixture = Fixture::new().await;
    let source = CloneSource {
        kind: CloneSourceKind::VolumeSnapshot,
        name: "image-cirros-g2".into(),
        uid: "snapshot-1".into(),
    };
    let sealed = BaseImageStatus {
        phase: ImagePhase::Sealed,
        source: Some(source.clone()),
        sha256: Some("a".repeat(64)),
        ..Default::default()
    };
    fixture.state.0.lock().unwrap().image["status"] = json!(sealed);
    let current = fixture.cluster.check_image(&fixture.image).await.unwrap();
    assert_eq!(current.status.as_ref(), Some(&sealed));
    let writing = BaseImageStatus {
        phase: ImagePhase::Writing,
        ..sealed.clone()
    };
    assert!(
        fixture
            .cluster
            .patch_status(&fixture.image, &writing)
            .await
            .is_err()
    );
    let replacement = BaseImageStatus {
        source: Some(CloneSource {
            uid: "snapshot-2".into(),
            ..source
        }),
        ..sealed.clone()
    };
    assert!(
        fixture
            .cluster
            .patch_status(&fixture.image, &replacement)
            .await
            .is_err()
    );
    assert!(fixture.state.0.lock().unwrap().image_patches.is_empty());
    fixture.state.0.lock().unwrap().image["status"] = json!(BaseImageStatus {
        phase: ImagePhase::Failed,
        ..Default::default()
    });
    assert!(
        fixture
            .cluster
            .patch_status(&fixture.image, &writing)
            .await
            .is_err()
    );
    assert!(fixture.state.0.lock().unwrap().image_patches.is_empty());
}

#[tokio::test]
async fn create_conflict_requires_the_current_baseimage_owner() {
    let fixture = Fixture::new().await;
    let desired = owned_job(&fixture.image);
    fixture
        .cluster
        .create_job(&fixture.image, &desired)
        .await
        .unwrap();
    fixture.state.0.lock().unwrap().job.as_mut().unwrap()["metadata"]["ownerReferences"][0]["uid"] =
        json!("previous-baseimage");
    assert!(
        fixture
            .cluster
            .create_job(&fixture.image, &desired)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn consuming_a_report_cannot_delete_a_replacement_owned_job() {
    let fixture = Fixture::new().await;
    let observed = fixture
        .cluster
        .job(&fixture.image, "cirros-g2-inspect")
        .await
        .unwrap()
        .unwrap();
    fixture.state.0.lock().unwrap().job.as_mut().unwrap()["metadata"]["uid"] = json!("job-2");
    assert!(
        fixture
            .cluster
            .delete_job(&fixture.image, "cirros-g2-inspect", Some(&observed))
            .await
            .is_err()
    );
    assert!(fixture.state.0.lock().unwrap().job_deletes.is_empty());
}

#[tokio::test]
async fn job_cleanup_delete_checks_uid_and_version_at_the_api() {
    for field in ["uid", "resourceVersion"] {
        let fixture = Fixture::new().await;
        let mut replacement = owned_job(&fixture.image);
        replacement["metadata"][field] = json!("replacement");
        fixture.state.0.lock().unwrap().job_delete_replacement = Some(replacement);
        assert!(
            fixture
                .cluster
                .delete_job(&fixture.image, "cirros-g2-inspect", None)
                .await
                .is_err()
        );
        let state = fixture.state.0.lock().unwrap();
        assert_eq!(
            state.job.as_ref().unwrap()["metadata"][field],
            "replacement"
        );
        assert_eq!(
            state.job_deletes[0]["preconditions"],
            json!({"uid":"job-1","resourceVersion":"3"})
        );
        assert_eq!(state.job_deletes[0]["propagationPolicy"], "Foreground");
    }
}

#[tokio::test]
async fn parent_recreation_spec_change_and_deletion_stop_stale_effects() {
    for change in ["uid", "generation", "spec", "deleting"] {
        let fixture = Fixture::new().await;
        {
            let mut state = fixture.state.0.lock().unwrap();
            match change {
                "uid" => state.image["metadata"]["uid"] = json!("replacement-baseimage"),
                "generation" => state.image["metadata"]["generation"] = json!(2),
                "spec" => state.image["spec"]["retired"] = json!(true),
                "deleting" => {
                    state.image["metadata"]["deletionTimestamp"] = json!("2026-11-17T00:00:00Z")
                }
                _ => unreachable!(),
            }
        }
        assert!(
            fixture
                .cluster
                .patch_status(&fixture.image, &BaseImageStatus::default())
                .await
                .is_err(),
            "{change}"
        );
        assert!(
            fixture
                .cluster
                .delete_job(&fixture.image, "cirros-g2-inspect", None)
                .await
                .is_err(),
            "{change}"
        );
        assert!(
            fixture
                .cluster
                .set_finalizer(&fixture.image, false)
                .await
                .is_err(),
            "{change}"
        );
        let state = fixture.state.0.lock().unwrap();
        assert!(state.image_patches.is_empty() && state.job_deletes.is_empty());
    }
}

#[tokio::test]
async fn status_progress_refreshes_versions_and_finalizer_changes_preserve_other_owners() {
    let fixture = Fixture::new().await;
    fixture.state.0.lock().unwrap().image["metadata"]["finalizers"] =
        json!([FINALIZER, "other.example/finalizer"]);
    fixture
        .cluster
        .set_finalizer(&fixture.image, false)
        .await
        .unwrap();
    fixture
        .cluster
        .patch_status(&fixture.image, &BaseImageStatus::default())
        .await
        .unwrap();
    fixture
        .cluster
        .patch_status(
            &fixture.image,
            &BaseImageStatus {
                phase: ImagePhase::Inspecting,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    fixture
        .cluster
        .set_finalizer(&fixture.image, true)
        .await
        .unwrap();
    let state = fixture.state.0.lock().unwrap();
    assert_eq!(
        state.image["metadata"]["finalizers"],
        json!(["other.example/finalizer", FINALIZER])
    );
    assert_eq!(state.image_patches.len(), 4);
    assert_eq!(state.image_patches[0]["metadata"]["resourceVersion"], "11");
    assert_eq!(
        state.image_patches[2]["metadata"]["resourceVersion"],
        "write-2"
    );
}

#[tokio::test]
async fn status_and_finalizer_changes_conflict_with_a_concurrent_api_update() {
    for finalizer in [false, true] {
        let fixture = Fixture::new().await;
        fixture.state.0.lock().unwrap().image_patch_conflict = true;
        let result = if finalizer {
            fixture.cluster.set_finalizer(&fixture.image, false).await
        } else {
            fixture
                .cluster
                .patch_status(&fixture.image, &BaseImageStatus::default())
                .await
        };
        assert!(result.is_err());
        assert!(fixture.state.0.lock().unwrap().image_patches.is_empty());
    }
}

#[tokio::test]
async fn missing_child_identity_refuses_deletion() {
    for field in ["uid", "resourceVersion"] {
        let fixture = Fixture::new().await;
        fixture.state.0.lock().unwrap().job.as_mut().unwrap()["metadata"][field] = Value::Null;
        assert!(
            fixture
                .cluster
                .delete_job(&fixture.image, "cirros-g2-inspect", None)
                .await
                .is_err()
        );
        assert!(fixture.state.0.lock().unwrap().job_deletes.is_empty());
    }
}

#[tokio::test]
async fn owned_job_deletion_and_absent_cleanup_succeed() {
    let fixture = Fixture::new().await;
    let observed = fixture
        .cluster
        .job(&fixture.image, "cirros-g2-inspect")
        .await
        .unwrap()
        .unwrap();
    fixture
        .cluster
        .delete_job(&fixture.image, "cirros-g2-inspect", Some(&observed))
        .await
        .unwrap();
    fixture
        .cluster
        .delete_job(&fixture.image, "cirros-g2-inspect", None)
        .await
        .unwrap();
    assert_eq!(fixture.state.0.lock().unwrap().job_deletes.len(), 1);
    assert!(fixture.state.0.lock().unwrap().job.is_none());
}

const CLAIM_PATH: &str = "/api/v1/namespaces/qrab/persistentvolumeclaims";
const SNAPSHOT_PATH: &str = "/apis/snapshot.storage.k8s.io/v1/namespaces/qrab/volumesnapshots";

/// The CSI clone-source objects, served beside the BaseImage; creates conflict.
async fn source_fixture(
    image: &BaseImage,
    claim: Value,
    snapshot: Value,
) -> (KubeImportCluster, tokio::task::JoinHandle<()>) {
    let image = serde_json::to_value(image).unwrap();
    let conflict = || async { failure(StatusCode::CONFLICT) };
    let app = Router::new()
        .route(IMAGE_PATH, get(move || async move { Json(image) }))
        .route(
            &format!("{CLAIM_PATH}/image-cirros-g2"),
            get(move || async move { Json(claim) }),
        )
        .route(CLAIM_PATH, axum::routing::post(conflict))
        .route(
            &format!("{SNAPSHOT_PATH}/image-cirros-g2"),
            get(move || async move { Json(snapshot) }),
        )
        .route(SNAPSHOT_PATH, axum::routing::post(conflict));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = ::kube::Client::try_from(::kube::Config::new(
        format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap(),
    ))
    .unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, app).into_future().await.unwrap() });
    (KubeImportCluster::new(client, "qrab"), server)
}

#[tokio::test]
async fn kube_adapter_accepts_only_this_baseimages_clone_sources() {
    let mut image = bimg("cirros-g2");
    image.metadata.resource_version = Some("11".into());
    let csi = CsiImages {
        storage_class: None,
        snapshot_class: Some("csi-snap".into()),
    };
    let mut claim = render_claim(&image, "qrab", &csi, 16 << 20);
    claim["metadata"]["uid"] = json!("claim-1");
    claim["metadata"]["resourceVersion"] = json!("4");
    claim["status"] = json!({"phase":"Bound","capacity":{"storage":"32Mi"}});
    let mut snapshot = render_snapshot(&image, "qrab", "csi-snap");
    snapshot["metadata"]["uid"] = json!("snapshot-1");
    snapshot["metadata"]["resourceVersion"] = json!("5");
    snapshot["status"] = json!({"readyToUse":true,"restoreSize":"32Mi"});

    let (cluster, server) = source_fixture(&image, claim.clone(), snapshot.clone()).await;
    assert_eq!(
        cluster.image_claim(&image).await.unwrap(),
        Owned::Ours(ObservedClaim {
            uid: "claim-1".into(),
            capacity_bytes: Some(32 << 20),
            deleting: false
        })
    );
    assert_eq!(
        cluster.image_snapshot(&image).await.unwrap(),
        Owned::Ours(ObservedSnapshot {
            uid: "snapshot-1".into(),
            source_claim: Some("image-cirros-g2".into()),
            ready: true,
            restore_bytes: Some(32 << 20),
            error: None,
            deleting: false
        })
    );
    // A create conflict is accepted only for this BaseImage's own object.
    let rendered = render_claim(&image, "qrab", &csi, 16 << 20);
    cluster.create_image_claim(&image, &rendered).await.unwrap();
    let rendered = render_snapshot(&image, "qrab", "csi-snap");
    cluster
        .create_image_snapshot(&image, &rendered)
        .await
        .unwrap();
    server.abort();

    // Same name and shape, but another owner UID label, another controller
    // UID, another generation label, or a filesystem claim: never ours.
    let variants: [(&str, Value); 4] = [
        ("/metadata/labels/qrab.dev~1owner-uid", json!("other")),
        ("/metadata/ownerReferences/0/uid", json!("other")),
        ("/metadata/labels/qrab.dev~1image-generation", json!("3")),
        ("/spec/volumeMode", json!("Filesystem")),
    ];
    for (path, value) in variants {
        let mut foreign = claim.clone();
        *foreign.pointer_mut(path).unwrap() = value.clone();
        let mut foreign_snapshot = snapshot.clone();
        if let Some(field) = foreign_snapshot.pointer_mut(path) {
            *field = value;
        }
        let (cluster, server) = source_fixture(&image, foreign, foreign_snapshot).await;
        assert_eq!(
            cluster.image_claim(&image).await.unwrap(),
            Owned::Foreign,
            "{path}"
        );
        let rendered = render_claim(&image, "qrab", &csi, 16 << 20);
        assert!(
            cluster.create_image_claim(&image, &rendered).await.is_err(),
            "{path}"
        );
        if path.starts_with("/metadata") {
            assert_eq!(
                cluster.image_snapshot(&image).await.unwrap(),
                Owned::Foreign,
                "{path}"
            );
            let rendered = render_snapshot(&image, "qrab", "csi-snap");
            assert!(
                cluster
                    .create_image_snapshot(&image, &rendered)
                    .await
                    .is_err()
            );
        }
        server.abort();
    }
}
