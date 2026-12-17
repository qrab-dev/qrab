//! Opt-in, bounded local read-only virtual CD-ROM media.
//! The media directory must be a read-only mount that a trusted publisher
//! manages; no network retrieval, arbitrary host paths or credential-bearing
//! URLs exist.
use crate::{Error, Result};
use qapi::{
    BlockdevChangeReadOnlyMode, BlockdevDriver, BlockdevOptions, BlockdevOptionsBranch,
    BlockdevOptionsFile, BlockdevOptionsRaw, BlockdevRef,
    commands::{BlockdevAdd, BlockdevChangeMedium, BlockdevDel, DeviceAdd, Eject},
};
use qapi_protocol::Qmp;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const MEDIA_DEVICE: &str = "qrab-media-cd";
const MEDIA_NODE: &str = "qrab-media";
/// Where the manager's container mounts approved media. A boot disk under
/// this path must be one of the configured policy's images; the policy's own
/// directory comes from `QRAB_MEDIA_ROOT`.
pub(super) const MEDIA_MOUNT: &str = "/var/lib/qrab-media";
const DEFAULT_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct MediaPolicy {
    root: PathBuf,
    max_bytes: u64,
}

impl MediaPolicy {
    /// Explicitly enabled by the manager's environment; never inherit a path
    /// that a control client supplies. The mount and its trusted publisher
    /// must keep approved image paths immutable through QEMU's subsequent
    /// open.
    pub fn from_env() -> Result<Option<Self>> {
        let Some(root) = std::env::var_os("QRAB_MEDIA_ROOT") else {
            return Ok(None);
        };
        let max_bytes = match std::env::var("QRAB_MEDIA_MAX_BYTES") {
            Ok(value) => value
                .parse()
                .map_err(|_| Error::Config("invalid QRAB_MEDIA_MAX_BYTES".into()))?,
            Err(_) => DEFAULT_MAX_BYTES,
        };
        Self::new(PathBuf::from(root), max_bytes).map(Some)
    }

    pub fn new(root: PathBuf, max_bytes: u64) -> Result<Self> {
        if !root.is_absolute() || !(1..=64 * 1024 * 1024 * 1024).contains(&max_bytes) {
            return Err(Error::Config(
                "media requires an absolute directory and a size limit of at most 64 GiB".into(),
            ));
        }
        let root = root
            .canonicalize()
            .map_err(|_| Error::Config("media directory is unavailable".into()))?;
        if !root.is_dir() {
            return Err(Error::Config("media root is not a directory".into()));
        }
        Ok(Self { root, max_bytes })
    }

    /// Apply the same canonical escape/size policy to approved boot media.
    pub(super) fn validate_boot_disk(&self, path: &Path) -> Result<()> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::Config("boot media filename is invalid".into()))?;
        if path.parent() != Some(Path::new(MEDIA_MOUNT)) {
            return Err(Error::Config(
                "boot media must be directly under its approved mount".into(),
            ));
        }
        let approved = self.image_path(name)?;
        let actual = path
            .canonicalize()
            .map_err(|_| Error::Config("boot media is unavailable at its approved mount".into()))?;
        if actual != approved {
            return Err(Error::Config(
                "boot media does not resolve to the image checked by its configured policy".into(),
            ));
        }
        Ok(())
    }
    fn image_path(&self, name: &str) -> Result<PathBuf> {
        if !valid_image_name(name) {
            return Err(Error::Config(
                "Image must be a local .iso or .img filename".into(),
            ));
        }
        let path = self
            .root
            .join(name)
            .canonicalize()
            .map_err(|_| Error::Config("media image is unavailable".into()))?;
        if !path.starts_with(&self.root) {
            return Err(Error::Config(
                "media image is outside its configured directory".into(),
            ));
        }
        let metadata = path
            .metadata()
            .map_err(|_| Error::Config("media image is unavailable".into()))?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > self.max_bytes {
            return Err(Error::Config(
                "media image must be a nonempty regular file within the configured size limit"
                    .into(),
            ));
        }
        if path.to_str().is_none() {
            return Err(Error::Config("media image path is not UTF-8".into()));
        }
        Ok(path)
    }

    /// Empty IDE CD-ROM is provisioned at boot on q35. IDE hotplug is not
    /// universally supported; the fallback insertion path returns QMP errors.
    pub fn arguments(&self, args: &mut Vec<String>) {
        args.extend([
            "-device".into(),
            format!("ide-cd,id={MEDIA_DEVICE},bus=ide.0"),
        ]);
    }
}

pub fn valid_image_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && (name.ends_with(".iso") || name.ends_with(".img"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum MediaOperation {
    Status,
    Insert { image: String },
    Eject,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaStatus {
    pub enabled: bool,
    pub connected: bool,
    pub inserted: bool,
    pub image_name: Option<String>,
    pub size_bytes: Option<u64>,
}

fn media_block(block: &qapi::BlockInfo) -> bool {
    block
        .qdev
        .as_deref()
        .is_some_and(|id| id == MEDIA_DEVICE || id.ends_with(&format!("/{MEDIA_DEVICE}")))
        || block.device == MEDIA_DEVICE
}

#[allow(deprecated)] // Generated current commands retain deprecated optional device slots.
pub(super) async fn execute(
    qmp: &Qmp,
    policy: Option<&MediaPolicy>,
    operation: MediaOperation,
) -> Result<MediaStatus> {
    let Some(policy) = policy else {
        return if operation == MediaOperation::Status {
            Ok(MediaStatus::default())
        } else {
            Err(Error::Config("virtual media is disabled".into()))
        };
    };
    let current = status(qmp, policy).await?;
    match &operation {
        MediaOperation::Status => return Ok(current),
        MediaOperation::Insert { image } => {
            let path = policy.image_path(image)?;
            if current.connected {
                let mut change = BlockdevChangeMedium::new(path.to_string_lossy().into_owned());
                change.id = Some(MEDIA_DEVICE.into());
                change.format = Some("raw".into());
                change.force = Some(false);
                change.read_only_mode = Some(BlockdevChangeReadOnlyMode::ReadOnly);
                qmp.execute(&change).await?;
            } else {
                // A QMP-only deployment can attempt to add the device. If its
                // bus cannot hotplug, fail honestly and release the new backend.
                let image = BlockdevOptionsFile::new(path.to_string_lossy().into_owned());
                let mut file = BlockdevOptions::default();
                file.driver = Some(BlockdevDriver::File);
                file.read_only = Some(true);
                file.u = Some(Box::new(BlockdevOptionsBranch::File(image)));
                let file = Box::new(BlockdevRef::Definition(file));
                let mut block = BlockdevAdd::default();
                block.driver = Some(BlockdevDriver::Raw);
                block.node_name = Some(MEDIA_NODE.into());
                block.read_only = Some(true);
                block.u = Some(BlockdevOptionsBranch::Raw(BlockdevOptionsRaw::new(file)));
                qmp.execute(&block).await?;
                let mut add = DeviceAdd::new("ide-cd".into());
                add.id = Some(MEDIA_DEVICE.into());
                add.bus = Some("ide.0".into());
                add.arguments = Some(serde_json::Map::from_iter([(
                    "drive".into(),
                    MEDIA_NODE.into(),
                )]));
                let result = qmp.execute(&add).await;
                if let Err(error) = result {
                    let _ = qmp.execute(&BlockdevDel::new(MEDIA_NODE.into())).await;
                    return Err(error.into());
                }
            }
        }
        MediaOperation::Eject => {
            if !current.connected || !current.inserted {
                return Ok(current);
            }
            let mut eject = Eject::default();
            eject.id = Some(MEDIA_DEVICE.into());
            eject.force = Some(false);
            qmp.execute(&eject).await?;
        }
    }
    let observed = status(qmp, policy).await?;
    if matches!(operation, MediaOperation::Eject) && observed.inserted {
        return Err(Error::Spawn(
            "the guest has not released virtual media".into(),
        ));
    }
    if matches!(operation, MediaOperation::Insert { .. }) && !observed.inserted {
        return Err(Error::Spawn(
            "QEMU did not confirm inserted virtual media".into(),
        ));
    }
    Ok(observed)
}

async fn status(qmp: &Qmp, policy: &MediaPolicy) -> Result<MediaStatus> {
    let blocks = qmp.execute(&super::inventory::query_block(qmp)).await?;
    let Some(block) = blocks.iter().find(|b| media_block(b)) else {
        return Ok(MediaStatus {
            enabled: true,
            ..Default::default()
        });
    };
    let inserted = block.inserted.as_ref();
    // QEMU owns the authoritative medium state; only return a basename from
    // the allowlisted directory, never arbitrary QMP file strings.
    let image_name = inserted.and_then(|i| {
        let path = Path::new(&i.file);
        path.strip_prefix(&policy.root)
            .ok()?
            .file_name()?
            .to_str()
            .filter(|name| valid_image_name(name))
            .map(str::to_owned)
    });
    Ok(MediaStatus {
        enabled: true,
        connected: true,
        inserted: inserted.is_some() && !block.tray_open.unwrap_or(false),
        image_name,
        size_bytes: inserted
            .and_then(|i| i.image.as_ref())
            .and_then(|i| u64::try_from(i.virtual_size).ok()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pod::mock::{self, qemu_answers};
    use qapi::{
        BlockDeviceInfo, BlockInfo, BlockdevCacheInfo, BlockdevDetectZeroesOptions, ImageInfo,
        QapiCommand, commands::QueryBlock,
    };

    /// The configured CD drive, with `image` of three bytes in it if any.
    #[allow(deprecated)] // The generated slots of earlier releases stay empty.
    fn cd(image: Option<&str>) -> Vec<BlockInfo> {
        let mut drive = BlockInfo::new(String::new(), false, true, "unknown".into());
        drive.qdev = Some(format!("/machine/peripheral/{MEDIA_DEVICE}"));
        drive.inserted = image.map(|image| {
            let mut medium = BlockDeviceInfo::new("raw".into(), false, image.into(), true);
            medium.node_name = Some(MEDIA_NODE.into());
            medium.active = Some(true);
            medium.backing_file_depth = Some(0);
            medium.children = Some(vec![]);
            medium.detect_zeroes = Some(BlockdevDetectZeroesOptions::Off);
            medium.cache = Some(BlockdevCacheInfo::new(false, false, true));
            medium.image = Some(ImageInfo::new(image.into(), "raw".into(), 3));
            for limit in [
                &mut medium.bps,
                &mut medium.bps_rd,
                &mut medium.bps_wr,
                &mut medium.iops,
                &mut medium.iops_rd,
                &mut medium.iops_wr,
                &mut medium.write_threshold,
            ] {
                *limit = Some(0);
            }
            medium
        });
        vec![drive]
    }

    #[test]
    fn boot_policy_does_not_accept_a_namesake_under_a_different_root() {
        let dir = tempfile::tempdir().unwrap();
        let name = format!(
            "boot-{}.img",
            dir.path().file_name().unwrap().to_str().unwrap()
        );
        std::fs::write(dir.path().join(&name), [1]).unwrap();
        let policy = MediaPolicy::new(dir.path().to_owned(), 4).unwrap();
        assert!(
            policy.image_path(&name).is_ok(),
            "the approved namesake exists"
        );
        let actual = Path::new(MEDIA_MOUNT).join(name);
        assert!(
            policy.validate_boot_disk(&actual).is_err(),
            "another root's namesake must not validate the QEMU boot path"
        );
    }

    #[test]
    fn local_policy_rejects_traversal_urls_symlink_escape_and_size_excess() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("media");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("rescue.iso"), [1, 2, 3]).unwrap();
        std::fs::write(dir.path().join("private.iso"), [1]).unwrap();
        std::os::unix::fs::symlink(dir.path().join("private.iso"), root.join("escape.iso"))
            .unwrap();
        let policy = MediaPolicy::new(root, 3).unwrap();
        assert!(policy.image_path("rescue.iso").is_ok());
        for name in [
            "../private.iso",
            "https://example/rescue.iso",
            "/private.iso",
            "escape.iso",
            ".hidden.iso",
            "no.iso",
        ] {
            assert!(policy.image_path(name).is_err(), "{name}");
        }
        std::fs::write(policy.root.join("large.iso"), [0; 4]).unwrap();
        assert!(policy.image_path("large.iso").is_err());
    }
    #[tokio::test]
    #[allow(deprecated)]
    async fn existing_cd_insert_and_eject_are_verified_read_only_nonforce_operations() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("rescue.iso"), [1, 2, 3]).unwrap();
        let policy = MediaPolicy::new(dir.path().to_owned(), 1024).unwrap();
        let path = dir.path().join("qmp.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let image = dir.path().join("rescue.iso").to_str().unwrap().to_owned();
        let server = tokio::spawn(async move {
            let mut session = mock::qemu(&listener, mock::RELEASE).await;
            let mut query = QueryBlock::default();
            query.flat = Some(true);
            let mut change = BlockdevChangeMedium::new(image.clone());
            change.id = Some(MEDIA_DEVICE.into());
            change.format = Some("raw".into());
            change.force = Some(false);
            change.read_only_mode = Some(BlockdevChangeReadOnlyMode::ReadOnly);
            let mut eject = Eject::default();
            eject.id = Some(MEDIA_DEVICE.into());
            eject.force = Some(false);
            let (empty, loaded) = (cd(None), cd(Some(&image)));
            qemu_answers(&mut session, &query, &empty).await;
            qemu_answers(&mut session, &change, &()).await;
            qemu_answers(&mut session, &query, &loaded).await;
            qemu_answers(&mut session, &query, &loaded).await;
            qemu_answers(&mut session, &eject, &()).await;
            qemu_answers(&mut session, &query, &empty).await;
        });
        let (qmp, _) = Qmp::new(&path).await.unwrap();
        let inserted = execute(
            &qmp,
            Some(&policy),
            MediaOperation::Insert {
                image: "rescue.iso".into(),
            },
        )
        .await
        .unwrap();
        assert!(inserted.inserted);
        assert_eq!(inserted.image_name.as_deref(), Some("rescue.iso"));
        assert!(
            !serde_json::to_string(&inserted)
                .unwrap()
                .contains(dir.path().to_str().unwrap())
        );
        let ejected = execute(&qmp, Some(&policy), MediaOperation::Eject)
            .await
            .unwrap();
        assert!(!ejected.inserted && ejected.image_name.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_device_hotplug_releases_the_new_block_backend() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("rescue.iso");
        std::fs::write(&image, [1]).unwrap();
        let policy = MediaPolicy::new(dir.path().to_owned(), 1024).unwrap();
        let path = dir.path().join("qmp.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let mut session = mock::qemu(&listener, mock::RELEASE).await;
            let mut query = QueryBlock::default();
            query.flat = Some(true);
            qemu_answers(&mut session, &query, &vec![]).await;
            let (_, args) = session.recv_command().await.unwrap();
            assert_eq!(
                args,
                serde_json::json!({
                    "driver":"raw","node-name":MEDIA_NODE,"read-only":true,
                    "file":{"driver":"file","filename":image,"read-only":true}
                })
            );
            session.send_reply::<BlockdevAdd>(&()).await.unwrap();
            let (name, args) = session.recv_command().await.unwrap();
            assert_eq!(name, DeviceAdd::NAME);
            assert_eq!(
                args,
                serde_json::json!({
                    "driver":"ide-cd","id":MEDIA_DEVICE,"bus":"ide.0","drive":MEDIA_NODE
                })
            );
            session
                .send_error("GenericError", "bus does not support hotplug")
                .await
                .unwrap();
            qemu_answers(&mut session, &BlockdevDel::new(MEDIA_NODE.into()), &()).await;
        });
        let (qmp, _) = Qmp::new(&path).await.unwrap();
        assert!(
            execute(
                &qmp,
                Some(&policy),
                MediaOperation::Insert {
                    image: "rescue.iso".into()
                }
            )
            .await
            .is_err()
        );
        qmp.shutdown().await;
        server.await.unwrap();
    }
}
