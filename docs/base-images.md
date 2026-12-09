# Base images

A base image is a sealed, read-only generation that VM root disks clone. With
the default CSI disk backend it is the VolumeSnapshot (or block PVC)
`image-<name>-g<generation>` in the VMs' namespace
([CSI backend](#the-csi-backend)).
Generations never change; a new release or rebuild
is a new generation. Image admins create a BaseImage for each generation, and
the image importer turns it into a sealed generation.
No root command runs per image, and no root code parses a downloaded file.

## BaseImage

The CirrOS example walks through image import, boot, and SSH login.
[CirrOS guide](cirros.md)

```yaml
apiVersion: qrab.dev/v1alpha1
kind: BaseImage
metadata: {name: cirros-g2, namespace: qrab}   # always <image>-g<generation>
spec:
  image: cirros            # 1-32 of [a-z0-9-]
  generation: 2            # 1-999999
  title: CirrOS 0.6.3
  os: cirros
  version: 0.6.3
  source:
    url: https://download.cirros-cloud.net/0.6.3/cirros-0.6.3-x86_64-disk.img
    sha256: 7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b   # of the downloaded file
    format: qcow2          # or raw
  retired: false           # true stops new clones; irreversible
```

`kubectl -n qrab get bimg` shows each generation's phase. Everything but
`retired` is immutable (CEL), and a retired generation stays retired. The
importer refuses a BaseImage whose name is not `<image>-g<generation>` (that
rule exceeds the API server's CEL cost budget). Status: `phase` (Pending,
Inspecting, Staging, Writing, Sealing, Sealed, Retired, Failed), `sizeBytes`
(raw), `capacityBytes` (the sealed volume; clones must be at least this
big), `sha256` (of the raw image, measured as it was sealed), `adopted`,
`attempts`, `message` and, with CSI, `source`: the exact clone source of the
generation,

```yaml
status:
  phase: Sealed
  source: {kind: VolumeSnapshot, name: image-cirros-g2, uid: 0f0c...}   # or kind: PersistentVolumeClaim
```

which the operator clones and nothing else ([operator.md](operator.md#disks)).

## The importer

The importer, `qrab-operator image-importer` (Deployment
`qrab-image-importer`), selects its backend exactly as the operator selects its
disk backend (`QRAB_DISK_BACKEND`, [operator.md](operator.md#disks)); the
generic bundle `contrib/kubernetes/image-importer/base` runs
[the CSI backend](#the-csi-backend). Every backend first runs the **inspect**
Job: download over HTTPS (redirects must stay on HTTPS, at most 64 GiB), check
the upstream SHA-256 *before* anything parses the file, then require a
self-contained input before `qemu-img info` reports the virtual size. A
bounded qcow2 v2/v3 fixed-header preflight rejects backing-file offset/length
declarations and external data files before any qemu-img invocation. A wrong
digest or dependency fails the image at once.

Kubernetes child names are reusable. The importer accepts a Job only when it
has the exact current BaseImage controller UID, and consumes a report only
from a Pod controlled by that observed Job UID. Successful reports require a
zero container exit code. Job cleanup checks UID/resourceVersion, including
the identity of a Job whose report was consumed. A create conflict must prove
the existing Job's owner before it is accepted.

Status/finalizer writes refresh
the API version while requiring the same BaseImage UID, generation, spec and
deletion state. The parent is also checked before reconciliation and storage
mutations, so a known stale object cannot change the backend before its later
status write is refused. Finalizer changes preserve other controllers' entries. These
API conditions do not make the backend storage operations one transaction;
intentional adoption of an existing sealed backend generation is unchanged.

The inspect and write Jobs run the importer's image (`qrab/operator`, which
carries `qemu-img`) as `qrab-operator image-job inspect|write`, with no
Kubernetes token (`automountServiceAccountToken: false`), a read-only root,
UID 10001 and an emptyDir scratch volume.
They need only HTTPS on the internet and DNS: restrict their egress to that
with a network policy.
They report through their termination message: `{"virtualSize":N}`,
`{"sizeBytes":N,"sha256":"..."}` or
`{"error":"sha256-mismatch"|"import-failed","message":"..."}`.

## The CSI backend

The generic bundle `contrib/kubernetes/image-importer/base` runs this
backend: `QRAB_DISK_BACKEND=csi` with empty `QRAB_DISK_STORAGE_CLASS` and
`QRAB_IMAGE_SNAPSHOT_CLASS`.
A site overlay pins the importer image and `QRAB_IMAGE_JOB_IMAGE` (the same
operator digest) and sets the two classes; its prerequisites are only the
ServiceAccount `qrab-image-importer` with its image-pull identity.

With CSI (`QRAB_DISK_BACKEND=csi`, or unset) the importer reads
`QRAB_DISK_STORAGE_CLASS` (the operator's disk class: CSI clones stay in one
class, snapshots in one driver) and `QRAB_IMAGE_SNAPSHOT_CLASS` (a
VolumeSnapshotClass; unset seals into the claim itself).
Per BaseImage it:

1. runs the same **inspect** Job (download, SHA-256, preflight, virtual
   size);
2. creates the block PVC `image-<name>-g<gen>`: `volumeMode: Block`,
   `ReadWriteOnce`, the configured class, the size rounded up to whole MiB (at
   least 16 MiB), labels `app.kubernetes.io/component: image-source`,
   `qrab.dev/image`, `qrab.dev/image-generation` and `qrab.dev/owner-uid`, and
   a controller ownerReference to the BaseImage;
3. runs the **write** Job as `image-job write-block`: download, check and
   preflight again, convert to raw and hash it, then write it onto the claim,
   mapped as the raw block device `/dev/qrab/image`, flush it and read it back
   with `O_DIRECT` (past the page cache); the Job fails unless the volume
   returns the same SHA-256. The Job carries the claim's UID
   (`qrab.dev/image-claim-uid`), and its report seals only that claim
   incarnation;
4. with a snapshot class, creates the VolumeSnapshot `image-<name>-g<gen>` of
   that claim (same labels and owner) and waits until it is ready to use;
5. records the snapshot (else the bound claim) by kind, name and UID in
   `status.source`, its restore size (else the bound capacity) as
   `capacityBytes`, and the write Job's SHA-256 as `sha256`.

The importer saves `Sealed` and the exact source UID before deleting its
Jobs. If a verified write Job is already gone, a Ready owned snapshot and
the saved write digest can finish sealing. Deleting Jobs do not count as
failed attempts; later cleanup retries neither rewrite the claim nor
replace a sealed source UID.

A same-name PVC or VolumeSnapshot that is not this BaseImage's (another
owner, owner UID, labels or volume mode) is never adopted: the import waits,
with a message, until an administrator removes it. A failed or unreported
write retries on the same claim (a replaced claim is written again); the
third failure leaves the image Failed. Nothing is fenced or aborted: the next
attempt rewrites the claim, and a Failed image's claim stays until its
BaseImage is deleted.

Retiring a sealed generation keeps its source: the operator refuses new
clones of it and existing VMs keep theirs. The
PVC and snapshot are garbage collected when the BaseImage is deleted, which is
how a CSI generation is reclaimed (the snapshot's content follows its class's
`deletionPolicy`); a deleted BaseImage cannot be adopted again.
With a snapshot class both objects remain, since
some drivers keep snapshots inside their source volume.

The write Job needs the container runtime to give a mapped block device to
UID 10001, as VM Pods do ([operator.md](operator.md#disks)). The importer's
Role adds `persistentvolumeclaims` and `volumesnapshots` `get, create` (no
update or delete), and the ValidatingAdmissionPolicy
`qrab-image-importer-sources` (`contrib/kubernetes/image-importer/base/source-policy.yaml`)
confines those creates to exactly these shapes: the name must be derived from
the image and generation labels, the single BaseImage controller must be named
`<image>-g<generation>` and carry the `qrab.dev/owner-uid` UID, claims are
block claims without a data source, and a snapshot snapshots the claim of its
own name. `contrib/kubernetes/image-importer/check-image-source-policy.sh` checks the
policy on a live cluster.

Trust: the upstream SHA-256 an image admin enters is the root of trust. The
digest covers the downloaded file, not any file or network backing dependency
named by image metadata. Import Jobs therefore require standalone raw/qcow2
inputs; flatten a backing chain in its trusted preparation environment first.
The preflight checks dependency declarations only; QEMU remains responsible
for full format validation. The write Job converts only a self-contained file
that matches the digest.
With CSI the write Job reads the volume back itself, which catches a
short or damaged write but is not a measurement independent of the Job. A compromised converter could still write other bytes, but only
for a file the admin pinned.

## Verification

The explicit single-file boundary fixture check needs only the pinned current
`qemu-img` and private temporary files, not a cluster, guest or storage target:

```sh
QRAB_TEST_QEMU_IMG=/path/to/current/qemu-img \
  cargo test --locked -p qrab-operator real_qcow2_fixtures_keep_the_single_file_boundary -- --ignored --nocapture
```

It checks standalone qcow2 v2/v3/extended-L2 images, refuses backing and
external-data dependencies, and demonstrates conversion of a benign external
marker in the unguarded baseline. Default image-job tests validate truncated
headers, dependency declarations and refusal before tool launch without QEMU.

## Deploying

With the CSI backend:

1. Create the ServiceAccount `qrab-image-importer` and its image-pull
   authorization (the cluster's own configuration).
2. Apply a site overlay of `contrib/kubernetes/image-importer/base` that pins
   the importer image and `QRAB_IMAGE_JOB_IMAGE` and sets
   `QRAB_DISK_STORAGE_CLASS` and `QRAB_IMAGE_SNAPSHOT_CLASS`.
