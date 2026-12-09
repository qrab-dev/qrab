# Minimal VM operator

`qrab-operator` reconciles namespaced `VirtualMachine` resources in
`qrab.dev/v1alpha1`. It owns one Pod and ConfigMap per VM, plus the disk
claims described below.
It also owns the NIC anchor Pods described below.
Each VM Pod runs `qrab-manager` (QEMU, OVMF UEFI and swtpm TPM2), by default
under QEMU's TCG emulation.
`spec.accelerator: kvm` selects KVM instead ([KVM acceleration](#kvm-acceleration)).
Guest NICs are opt-in (`spec.nics`); each is a kernel tap in a separate NIC
anchor Pod, so guest traffic never enters the VM Pod (see [Guest NICs](#guest-nics)).
No guest Kubernetes token, VIF, arbitrary Pod template, leader election, VM
admission webhook or cluster-wide controller is involved. Use one operator
replica with `Recreate` deployment strategy.

State, media and catalog PVCs stay explicit infrastructure resources.
This keeps identity retention independent of controller garbage collection.
The operator reads PVCs and creates the block claims of `spec.disks`
([Disks](#disks)).
It cannot change VM specs or manage another namespace.
The guest NIC component is the exception: with it the operator also writes
cluster-scoped NIC address pools and CiliumNode pool entries, and with
`QRAB_NIC_ROUTES=frr` FRRConfigurations in `frr-k8s-system`
([Guest NICs](#guest-nics), [Stable addresses](networking.md#stable-addresses)).

## Site configuration

No site value is compiled in. The generic bundle `contrib/kubernetes/operator`
leaves the required values empty or names the reserved placeholder
`registry.example.org`, so the operator refuses to start until a site overlay
sets them.

| Setting | Where it comes from |
| --- | --- |
| Manager image | `QRAB_VM_IMAGE` (required): `<registry>[:port]/<path>@sha256:<digest>`. A VM's `spec.image` may only name another digest of that repository. The CRD accepts any digest-pinned reference; a site overlay may narrow its pattern to its own registry. |
| Operator image | The Deployment's image, pinned by the site overlay (kustomize `images:`). The image importer's `QRAB_IMAGE_JOB_IMAGE` must likewise be pinned by digest. |

A site overlay is a kustomization of its own.
A minimal one pins both images:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- ../qrab/contrib/kubernetes/operator    # this checkout
images:
- name: registry.example.org/qrab/operator
  newName: <registry>/qrab/operator
  digest: sha256:<operator image digest>
patches:
- patch: |-
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: qrab-operator
    spec:
      template:
        spec:
          containers:
          - name: operator
            env:
            - name: QRAB_VM_IMAGE
              value: <registry>/qrab/manager@sha256:<manager image digest>
```

## Create a VM

The operator runs as the `qrab-operator` ServiceAccount; VM Pods use the
separate `qrab-manager` ServiceAccount without a mounted API token. The
namespace, both ServiceAccounts and any image-pull authorization are the
cluster's own configuration: the bundles do not create them, and some
registries bind pull authorization to a ServiceAccount's UID, so keep them
stable. Create them first, then apply a site overlay of the generic operator
bundle `contrib/kubernetes/operator`.
Label the namespace to enforce Pod Security restricted, which every Pod the
operator renders meets.
VMs are applied on their own, so a platform apply never creates or retargets
a VM:

```sh
kubectl create namespace qrab
kubectl label namespace qrab pod-security.kubernetes.io/enforce=restricted
kubectl -n qrab create serviceaccount qrab-operator
kubectl -n qrab create serviceaccount qrab-manager
kubectl apply -k <site overlay of contrib/kubernetes/operator>
kubectl wait --for=condition=Established crd/virtualmachines.qrab.dev
kubectl -n qrab rollout status deployment/qrab-operator --timeout=180s
kubectl -n qrab get qvm,pod,pvc
```

`contrib/kubernetes/operator` is the generic bundle; it carries no site
values and needs a site overlay ([Site configuration](#site-configuration)).
A site that adds a disk backend (below) updates the operator only through its
overlay.

The operator refuses to adopt resources with another owner UID, including an
unowned Pod with the same name. Do not delete or recreate the namespace or
image-pull ServiceAccounts.

A VM keeps its UEFI variables and TPM state on a filesystem PVC that outlives
it. This one uses the default StorageClass, one CSI disk ([Disks](#disks)) and
no guest NIC:

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: basic-vm-state
  namespace: qrab
spec:
  accessModes: [ReadWriteOncePod]
  volumeMode: Filesystem
  resources:
    requests:
      storage: 1Gi
---
apiVersion: qrab.dev/v1alpha1
kind: VirtualMachine
metadata:
  name: basic-vm
  namespace: qrab
spec:
  stateVolumeClaim: basic-vm-state
  memoryMiB: 512
  cpus: 1
  running: true
  bootDisk: /opt/qrab/demo/boot.img
  disks:
  - id: data
    sizeBytes: 4294967296
```

`image` may optionally override the operator's default manager-image digest in
the repository of its `QRAB_VM_IMAGE` ([Site configuration](#site-configuration)). The bundled ESP boot disk is fixed to `/opt/qrab/demo/boot.img`. CRs cannot
expose mounted credentials, TPM state or arbitrary container files as disks. The demo is a GPT/FAT ESP with
a systemd-stub UKI, kernel, command line and initramfs; it is a RAM-only terminal
guest, not a desktop or persistent OS disk. There is no BIOS/direct-kernel
fallback for operator VMs. Future guest disk/storage choices can extend this
small API without exposing arbitrary Pod specifications.

## The node agent

KVM VMs and guest NICs need qrab-node-agent, a privileged DaemonSet that hands
VM managers the host resources their Pods cannot open themselves
([networking.md](networking.md#tap-datapath)). Every node that runs it needs:

- Linux 6.5 or newer: the agent identifies its callers with `SO_PEERPIDFD`
  and exits on older kernels;
- cgroup v2, with kubelet's standard `/kubepods.slice` (systemd) or
  `/kubepods` (cgroupfs) root;
- the `tun` and `vhost_net` modules (`/dev/net/tun`, `/dev/vhost-net`): the
  agent exits without them, even on a node that runs only KVM VMs;
- for KVM VMs, `/dev/kvm` and the node label `qrab.dev/kvm=true`
  ([KVM acceleration](#kvm-acceleration)).

Its bundle `contrib/kubernetes/node-agent/base` holds the DaemonSet in
`qrab-node`, its RBAC and status policy, and the socket claim that VM Pods
mount. Like the operator's bundle, it creates neither its namespace nor its
ServiceAccount. Its RBAC and the claim live in `qrab`, so create that
namespace ([Create a VM](#create-a-vm)) first. A site overlay pins the
agent's image, the operator image, which ships the agent, under the same
name as for the operator:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- ../qrab/contrib/kubernetes/node-agent/base    # this checkout
images:
- name: registry.example.org/qrab/operator
  newName: <registry>/qrab/operator
  digest: sha256:<operator image digest>
```

```sh
kubectl create namespace qrab-node
kubectl label namespace qrab-node pod-security.kubernetes.io/enforce=privileged
kubectl -n qrab-node create serviceaccount qrab-node-agent
kubectl apply -k <site overlay of contrib/kubernetes/node-agent/base>
kubectl -n qrab-node rollout status daemonset/qrab-node-agent
```

## Guest NICs

[networking.md](networking.md) is the full description. In short:

```yaml
spec:
  nics:
  - name: lan
    securityGroups: [web]
```

Guest NICs work with either accelerator; the VM Pod mounts qrab-node-agent's
socket through the `qrab-node-agent` claim ([KVM acceleration](#kvm-acceleration)).
They need Cilium ([Cilium requirements](networking.md#cilium-requirements))
and stable NIC addresses
(`QRAB_NIC_ADDRESS_RANGE`, [Stable addresses](networking.md#stable-addresses)).
Without stable addresses the VM is `Blocked` with reason `InvalidSpec`.
`QRAB_NIC_ROUTES` (`cilium`, the default, or `frr`) selects what makes each
NIC's address reachable ([Cilium requirements](networking.md#cilium-requirements)),
and `QRAB_NIC_MASQUERADE` (`true`, the default, or `false`) whether guests
egress the cluster as the node's IP ([Guest egress](networking.md#guest-egress)).

To use guest NICs, install [the node agent](#the-node-agent)
and list the operator bundle's NIC component in the site overlay:

```yaml
resources:
- ../qrab/contrib/kubernetes/operator        # this checkout
components:
- ../qrab/contrib/kubernetes/operator/nics
```

The component sets `QRAB_NIC_ADDRESS_RANGE` to `10.244.128.0/17` and adds
the RBAC and admission policy of the NIC address pools (`nic-addresses.yaml`)
and the default-deny policy of every NIC (`nic-default-deny.yaml`). The range
must lie outside Cilium's default pool
([Stable addresses](networking.md#stable-addresses)). A site with another
range, or with `QRAB_NIC_MASQUERADE=false`, patches the Deployment's
variables and the policy's `range` and `masquerade` variables alike. The
policy's variables are CEL expressions, so the range is a quoted string; the
`test` operations stop the build if the variables move:

```yaml
patches:
- patch: |-
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: qrab-operator
    spec:
      template:
        spec:
          containers:
          - name: operator
            env:
            - name: QRAB_NIC_ADDRESS_RANGE
              value: 10.250.0.0/16
            - name: QRAB_NIC_MASQUERADE
              value: "false"
- target:
    kind: ValidatingAdmissionPolicy
    name: qrab-operator-nic-addresses
  patch: |-
    - op: test
      path: /spec/variables/0/name
      value: range
    - op: replace
      path: /spec/variables/0/expression
      value: "'10.250.0.0/16'"
    - op: test
      path: /spec/variables/1/name
      value: masquerade
    - op: replace
      path: /spec/variables/1/expression
      value: "false"
```

- **Anchor Pods.** For each NIC the operator creates an anchor Pod
  `<vm>-nic-<name>-<node>`, controller-owned by the VM, which runs
  `qrab-manager anchor` (it waits for SIGTERM) as the `qrab-manager`
  ServiceAccount with no API token. It is restricted, with no ports, probes
  or volumes, and its IP is the guest's.
  It is annotated with the NIC's address pool
  (`ipam.cilium.io/ip-pool`, `ipam.cilium.io/require-pool-match: "true"`) and
  `qrab.dev/nic-datapath: tap`, which selects it for qrab-node-agent.
- **Anchor labels.** `app.kubernetes.io/name: qrab`,
  `app.kubernetes.io/component: vm-nic`, `app.kubernetes.io/instance: <vm>`,
  `qrab.dev/owner-uid`, `qrab.dev/nic: <name>`, and one
  `sg.qrab.dev/<group>: ""` per security group. Nothing is per
  Pod, so a second anchor of the same NIC shares its Cilium identity.
- **Default deny.** The operator creates no policy for a NIC. The NIC
  component's `qrab-guest-nic-default-deny` selects every anchor, so **a NIC
  has no ingress or egress until a security-group policy allows it**
  ([networking.md](networking.md#default-deny-baseline)).
- **Placement.** The anchor is created once the VM Pod is scheduled and is
  pinned to that node (`matchFields metadata.name`). A VM Pod on another node
  gets new anchors; anchors on other nodes are annotated
  `qrab.dev/retire-after` and then deleted.
- **Readiness and status.** qrab-node-agent builds the NIC's tap in the anchor's
  network namespace and sets the anchor's readiness gate
  `qrab.dev/nic-plumbed`. `status.nics` reports `name`, `mac`,
  `podName`, `ip` (the pool address), `address` and `ready` (the anchor's
  readiness).
- **Startup.** The VM Pod does not wait for anchors. Its config gets
  `nics: [{id, mac}]` and the seed's static addresses, and the manager waits
  for qrab-node-agent before starting QEMU. The MAC is `02:` plus five bytes of
  SHA-256 over the VM UID and NIC name.
- **Changes.**
  - Adding or removing a NIC patches the VM ConfigMap without replacing the
    VM Pod: the template hash and the restart decision leave out `nics` and
    the seed's network-config, and with stable addresses every KVM VM and
    every TCG VM with a NIC gets `nic_slots: 4` root ports, so the manager
    plugs NICs live ([networking.md](networking.md#hot-attach-and-detach)).
    A VM's first NIC and its last are the exception: adding the first or
    removing the last restarts the VM unless it is a KVM VM with
    `spec.cloudInit`. A TCG VM gets its root ports, and a VM without
    `spec.cloudInit` its cloud-init seed, with its first NIC.
  - Security-group changes patch anchor labels in place.
  - A missing or failed anchor is recreated on the VM Pod's node with the
    same address.
  - Removing a NIC deletes its anchor and then releases its address.
    Deleting the VM stops its anchors before releasing their addresses.
- **Selectors.** Anchors share `app.kubernetes.io/instance` with their VM.
  Anything meant for the VM Pod must also select
  `app.kubernetes.io/component: vm`.

## cloud-init seed

`spec.cloudInit` is opt-in. With it, the VM gets a read-only cloud-init NoCloud
disk labelled `cidata` and configures itself from it:

```yaml
spec:
  cloudInit:
    hostname: web-1          # DNS label; defaults to metadata.name
    userData: |              # verbatim, at most 32 KiB; default: empty #cloud-config
      #cloud-config
      ssh_authorized_keys: [ssh-ed25519 AAAA...]
```

- meta-data is generated: `instance-id` is the VM UID, so cloud-init runs its
  per-instance steps once for the lifetime of the CR, not on every Pod.
  `local-hostname` is `hostname` or the VM name. meta-data is written as a JSON
  object. cloud-init reads it as YAML, and JSON is a subset of YAML; CirrOS
  accepts only JSON. Names such as `no` or `0123` therefore stay strings.
- The operator puts the seed under `seed` in the VM ConfigMap's `vm.json`, and
  the manager builds the disk at each start.
  VMs without `cloudInit` render no seed; their ConfigMap and template hash
  are unchanged. Adding, changing or removing `cloudInit` changes the template
  hash and restarts the VM.
- **user-data is stored in the VM ConfigMap.** The operator owns that
  ConfigMap and only the VM Pod mounts it, but anyone who can read ConfigMaps
  in the namespace can read user-data, as with the CR itself. Use it for
  configuration and public keys. Do not put passwords or tokens there. The
  operator never copies user-data into status, events or logs, and its
  validation errors do not quote it.
- Validation: `hostname` must be a DNS label (1..63 lowercase letters, digits,
  hyphens), and `userData` must be at most 32 KiB.
- **Static network-config for NICs.** A VM with `spec.nics` always gets a
  seed, even without `cloudInit`. Its network-config v2 is rendered by
  `resources::seed_network_config`, with one entry per NIC:
  - the interface is matched by its guest MAC and named `ethN`;
  - the address is the NIC's stable address as /32;
  - the default route goes `on-link` via qrab-node-agent's fixed gateway
    `169.254.1.1` on the tap;
  - the nameserver is `169.254.1.1`, which qrab-node-agent redirects to the
    anchor's resolver.
- qrab-node-agent also answers DHCP on each tap with the same address,
  gateway and DNS, for guests that ignore the seed's network-config.

## Disks

`spec.disks` declares disks the operator provisions and grows:

```yaml
spec:
  disks:
  - id: root
    sizeBytes: 10737418240          # grow-only; 16MiB..1TiB in whole MiB
    baseImage: {name: debian, generation: 3}   # optional, immutable
    bootIndex: 0
  - id: scratch
    sizeBytes: 1073741824           # no baseImage: a blank disk
```

One disk backend serves every VM of an operator, chosen by
`QRAB_DISK_BACKEND`:

| `QRAB_DISK_BACKEND` | Disks are | Bundle |
| --- | --- | --- |
| `csi` (default) | `volumeMode: Block` PVCs of any CSI driver | `contrib/kubernetes/operator` |

Each disk's status records the backend that provisioned it
(`status.disks[].backend`, `csi` for a block PVC).
A disk never moves between backends: an operator configured for another
backend reports the VM `Blocked` with reason `DiskBackendMismatch` and
provisions nothing.

### Disk backends

CSI is built in. Any other backend is a cargo feature of `qrab-operator` that
adds a variant to `provision::DiskBackend` with:

- its selection from the environment (`QRAB_DISK_BACKEND=<name>` and the
  backend's own variables), next to `csi`;
- its provisioning, which the controller dispatches to in place of the CSI
  claims, returning the disks to attach;
- its fence after an unclean or unknown loss of the VM's Pod, used by the
  storage guard before a replacement may write, and its cleanup when the VM
  is deleted;
- optionally an image-import backend, a variant of
  `image_import::ImportBackend`, for BaseImages ([base-images.md](base-images.md)).

The backend's name is what its disks record in `status.disks[].backend`, so a
disk stays with the backend that created it. A build without a backend's
feature rejects its `QRAB_DISK_BACKEND` value at startup.

### CSI block PVCs (default)

For each disk the operator creates, or finds again, the PersistentVolumeClaim
`<vm>-disk-<id>`:

- `volumeMode: Block`, the storage request `sizeBytes`, the access mode
  `QRAB_DISK_ACCESS_MODE` (`ReadWriteOnce` by default, `ReadWriteOncePod` or
  `ReadWriteMany`) and the StorageClass `QRAB_DISK_STORAGE_CLASS` (unset or
  empty: the cluster's default class).
- Labels `qrab.dev/vm`, `qrab.dev/disk`, `qrab.dev/owner-uid` and
  `app.kubernetes.io/component: vm-disk`, and a controller ownerReference to
  the VM. An existing claim with that name is used only when the VM owns it,
  with the same disk label, block mode and base image; anything else is an
  ownership conflict, and the operator never adopts it.

The VM Pod maps each claim as a raw block device (`volumeDevices`,
`/dev/qrab/disk-<id>`) into the manager container. The manager attaches it to
QEMU as a `host_device` blockdev (`aio: native`, `cache.direct`, `discard:
unmap`) behind a virtio-blk device with the disk ID as serial and its
`bootIndex`, after any iSCSI disks. The claim does not have to be bound
first, so `WaitForFirstConsumer` classes work; `storageNode` is optional and
only pins the VM's node.

- **Growth.** Raising `sizeBytes` raises the claim's request; the operator
  never lowers it, and a smaller `sizeBytes` is refused. The CSI driver expands
  the volume online. `status.disks[].phase` is `Resizing` until the claim's
  capacity reaches the request, or `ResizeFailed` with the driver's message
  (`ControllerResizeError`/`NodeResizeError` conditions, `*Infeasible`
  allocated-resource statuses). Then the bound capacity goes into the Pod's
  `qrab.dev/disk-capacity` annotation, and the manager grows the running
  guest's disk with `block_resize`, as for iSCSI disks. No restart.
  `status.disks[].capacityBytes` reports the backend's bound capacity. The
  manager's `status.json` separately reports `disk_capacity_bytes` for active
  QEMU drives by disk ID. Compare them while an online resize converges;
  an absent manager entry means QMP has not reported that drive yet.
- **Base images.** `baseImage: {name, generation}` clones the disk through the
  claim's `dataSource` from the VolumeSnapshot or block PVC
  `image-<name>-g<generation>` in the VM's namespace. The BaseImage
  `<name>-g<generation>` decides which:
  - With a BaseImage (the importer writes it, [base-images.md](base-images.md#the-csi-backend)),
    only the source recorded in its `status.source` is cloned, and only that
    exact kind, name and UID. A retired generation is refused with reason
    `BaseImageRetired`; one not yet Sealed with a recorded source (importing,
    failed, being deleted, or sealed by another backend) with
    `BaseImageNotReady`; a recorded source that is gone, replaced (another
    UID) or not usable with `BaseImageUnresolved`.
  - Only without a BaseImage for that generation (no importer, or no BaseImage
    CRD) is an administrator's own source used: the VolumeSnapshot of that name
    (ready to use, `restoreSize` at most `sizeBytes`), else the bound block PVC
    (capacity at most `sizeBytes`), for example a raw image written onto a
    block PVC and snapshotted. Once a BaseImage names the generation, a
    hand-made source of that name is never used.

  Without a usable source the VM is `Blocked` with one of these reasons and no
  claim is created. Sources are read only at creation: retiring or deleting
  them later does not affect existing clones, but drivers differ in whether a
  snapshot can be deleted while clones exist.
- **Removal and deletion.** A disk dropped from `spec.disks` keeps its claim,
  so re-adding the same ID reattaches the same data. Deleting the VM garbage
  collects its claims after its Pods are gone; the volume's data then follows
  the StorageClass `reclaimPolicy` (use `Retain` for a grace period). A claim whose volume is lost blocks the VM with reason
  `DiskClaimLost`.
- **Ownership and recovery.** VM Pods with disks start with the ownership
  scheduling gate `qrab.dev/iscsi-owner`, which the operator removes only after
  it has durably recorded the Pod UID, and the VM and its Pods carry the drain
  finalizers `qrab.dev/iscsi-state` and `qrab.dev/iscsi-drain`, which hold
  replacement and deletion until the old process has demonstrably exited.
  For CSI disks Kubernetes' Pod and volume lifecycle is the fence: after an unclean or unknown loss,
  the operator records the acknowledgment itself (reason
  `StorageReleasedByKubernetes`) once the old Pod is gone or all its containers
  have terminated. A Pod on a lost node is released only when the node is
  fenced (the `node.kubernetes.io/out-of-service` taint) or deleted, or the Pod
  is force-deleted; until then the VM waits with reason
  `VolumeReleasePending`. With `ReadWriteMany` a force-deleted Pod on a
  partitioned node may still write: fence the node first.

The StorageClass must support:

| Feature | Needed for |
| --- | --- |
| `volumeMode: Block` | every disk |
| `allowVolumeExpansion: true`, online expansion | growing `sizeBytes` |
| volume cloning (PVC `dataSource`) or VolumeSnapshots | `baseImage` |

The VM Pod runs as UID/GID 10001, so the container runtime must give a
mapped block device to the Pod's user: containerd's and CRI-O's
`device_ownership_from_security_context = true`. Otherwise QEMU cannot open
the device and the VM fails to start. The operator needs
`persistentvolumeclaims: get, list, watch, create, patch, delete`,
`volumesnapshots: get` and `baseimages: get` in `rbac.yaml`.

The operator watches its `app.kubernetes.io/name=qrab` claims and maps each
event to the claim's controller VirtualMachine (`controller::claim_vm`), so
binding, resize progress and errors reach `status.disks` without waiting for
the periodic reconcile. Dashboard and hand-made state claims are not watched.

The ValidatingAdmissionPolicy `qrab-operator-disk-claims`
(`contrib/kubernetes/operator/disk-claim-policy.yaml`)
confines the operator's ServiceAccount to three kinds of PVC write:

- creating, updating and deleting disk claims in the shape above, with a
  single controller ownerReference to the VirtualMachine named by
  `qrab.dev/vm` and a `qrab.dev/owner-uid` label equal to that owner's UID;
- creating and deleting live-migration target state claims
  `<vm>-state-<6 hex>` (`vm-state`, `Filesystem`, the same single VM
  controller);
- adopting a dashboard-created `<vm>-state` claim: an update that appends only
  the controller ownerReference of the VM its `qrab.dev/vm` annotation names.

`<vm>-disk-<id>` names collide across VMs (`a` + `b-disk-c` and `a-disk-b` +
`c`), so the policy and the operator decide by owner UID, never by name alone.
Image sources `image-<name>-g<generation>` stay read only to the operator; the
importer creates them under its own policy
([base-images.md](base-images.md#the-csi-backend)).
An update must keep the claim's owner UID, `qrab.dev/vm` and `qrab.dev/disk`.
`contrib/kubernetes/operator/check-disk-claim-policy.sh` checks the policy on
a live cluster.

## Power, restart and deletion

```sh
kubectl -n qrab patch qvm "$vm" --type merge -p '{"spec":{"running":false}}'
kubectl -n qrab patch qvm "$vm" --type merge -p '{"spec":{"running":true}}'
kubectl -n qrab patch qvm "$vm" --type merge -p '{"spec":{"restartNonce":"restart-1"}}'
kubectl -n qrab get qvm "$vm" -o yaml
```

`running:true` means the operator keeps a VM Pod and replaces one that exited
or was deleted, about 10 s after it ended. A shutdown or power off from inside
the guest leaves QEMU off inside the Pod, which stays Ready; a new
`restartNonce` replaces the Pod and boots the guest again.
`running:false` deletes the Pod and keeps the VM off; a new `restartNonce`
replaces the Pod. Stop/restart and spec changes reap the old instance before
its replacement; they retain firmware variables, TPM state and its
endorsement key. ConfigMap drift is repaired and the Pod is replaced so its
effective config converges. Required Pod fields, image and state mounts are
checked without treating Kubernetes defaults as drift.

Deleting a CR garbage collects its owned Pod/ConfigMap. **Manual and unproven
state PVCs remain.** A new dashboard launch records the same random launch ID
on its VM and state claim; the operator makes that exact claim VM-owned so
garbage collection deletes it with the VM. Adoption requires both dashboard
labels, matching valid launch IDs, the claim's VM annotation, namespace and
referenced claim name, and no existing controller. A dashboard label alone
never grants deletion authority over identity storage. Legacy claims and
never-bound claims reused from another launch are left retained when this
provenance is absent. Already established controller ownership is unchanged.
Deleting a PVC does not establish that its backing PV or storage data was
destroyed; that follows the storage driver's reclaim contract.
`stateVolumeClaim` is immutable and status pins the PVC UID. A replacement PVC
with the same name is rejected. The runtime binds state to the immutable CR UID
as well as its name: creating a new CR over an old identity volume fails closed.
Restoring/migrating an identity to a new CR is a deliberate recovery operation,
not an automatic adoption path. Never copy a TPM volume to create another VM:
that duplicates its cryptographic identity. Apart from the exact dashboard
claim's GC ownership above, the operator deletes no PVC and does not reset
missing/corrupt initialized TPM state.
The CSI disk claims it creates are VM-owned and garbage collected with the VM
([Disks](#disks)).

Use `ReadWriteOncePod` for state where the driver supports it; single-node
`ReadWriteOnce` is also accepted. Each volume has a runtime owner lock, and
identity files are owner-only. `fsGroupChangePolicy: OnRootMismatch` prevents
routine remounts from broadening retained private-file access.

Status reports `observedGeneration`, `phase`, `ready`, `reason`, `message`, Pod
name/UID/node, the state PVC UID, in-place `resize` progress, provisioned
`disks`, iSCSI release/recovery fields and `conditions`.
VMs with guest NICs also report `nics`.
Invalid specs and ownership conflicts are reported as Blocked rather than
mutating unrelated resources.

The operator has no exec or control socket access to the Pod. The phase and
the `PoweredOff` condition follow the Pod and, where it is read, the guest's
power state:

| Pod and guest | `phase` | `ready` | `reason` | `PoweredOff` condition |
| --- | --- | --- | --- | --- |
| Pod Ready, power state not read (no Redfish) | `Running` | true | `VMRunning` | Unknown (`PowerStateUnavailable`) |
| `spec.running: false`, no Pod | `Stopped` | false | `PowerOff` | True (`PowerOff`) |

Where the power state is not read, a guest that powered off inside its Pod
still shows `Running`, with `PoweredOff` Unknown. Other phases (Pending,
Updating, Stopping, ...) carry no `PoweredOff` condition.
`kubectl wait --for=condition=PoweredOff qvm/<vm>` waits for a power off, and
`--for=jsonpath='{.status.ready}'=true` until the VM is `ready`.

## Resizing a running VM

The VM container is sized from the spec: requests `cpus` / `memoryMiB + 256Mi`,
limits `cpus + 1` / `memoryMiB + 512Mi`, with `resizePolicy: NotRequired` for
cpu and memory. The Pod records the size QEMU booted with in the
`qrab.dev/boot-size` annotation; its ConfigMap and template hash
stay at that boot size, so a size change is not a template change.

```sh
kubectl -n qrab patch qvm "$vm" --type merge -p '{"spec":{"memoryMiB":1024}}'
kubectl -n qrab get qvm "$vm" -o jsonpath='{.status.resize}'
```

- **Growth within the boot maxima**, with memory increments in whole 2 MiB
  blocks relative to the captured boot size, of a Running Pod patches `pods/resize`
  (strategic merge of the manager container's resources, with `metadata.uid` as
  a precondition). No Pod restart. The manager then hot-adds memory/vCPUs
  once the kubelet has applied the new cgroup limits.
- **Shrink**, memory growth between those whole-block sizes, growth beyond
  `maxCpus`/`maxMemoryMiB`, a change of either ceiling,
  or a size change before the Pod is Running takes the existing controlled
  restart path (reason `ResizeRequiresRestart`; firmware/TPM identity retained).
  The guest is never shrunk in place, even though Kubernetes would apply a lower
  memory limit. Lowering a still-Deferred request also restarts: the kubelet may
  admit and apply the larger size (and the manager plug it) concurrently.
  An old Pod whose container limit was already changed to an unrepresentable
  memory size also takes this path, so its exact requested boot size is restored.
- `maxCpus` / `maxMemoryMiB` are optional, boot-time hot-plug ceilings, validated
  by CEL to be ≥ `cpus`/`memoryMiB`. Defaults: 4× the booted size (vCPUs at most
  64; memory at most +64 GiB). **Linux refuses hot-added vCPUs under TCG**, so
  a TCG VM's effective vCPU ceiling is its booted count and CPU growth restarts;
  memory growth is in place.
  `maxCpus` applies to `accelerator: kvm` VMs
  (see [KVM acceleration](#kvm-acceleration)).

`status.resize` reports `phase` (Applied, Proposed, InProgress, Deferred,
Infeasible, Error), the kubelet `message`, requested and applied guest sizes,
and the boot size and ceilings; `kubectl get qvm` shows it in the `Resize`
column. Phases come from `PodResizePending` (Deferred/Infeasible) and
`PodResizeInProgress` conditions, `observedGeneration` and the container
status resources. Kubernetes 1.37 rejects a request beyond the node's
allocatable capacity synchronously (HTTP 403); that is reported as Infeasible
and retried every reconcile. A Deferred resize is retried by the kubelet. The
only RBAC addition is `patch` on `pods/resize`.

The design relies on this in-place resize behavior, observed on Kubernetes
v1.37 with containerd 2.4:

- A `pods/resize` patch of a NotRequired container changes its cgroup
  (`cpu.max`, `memory.max`) within about a second, with `restartCount` and
  `startedAt` unchanged.
- `--type merge` is refused (`only cpu and memory resources are mutable`,
  because it replaces the container list); use a strategic merge patch.
- A request beyond the node's allocatable capacity is refused synchronously
  with 403. A request that fits allocatable but not the node's free capacity
  is accepted and stays `PodResizePending` reason `Deferred`, with the cgroup
  unchanged, until it fits or is reverted.
- A memory *limit* decrease is applied in place by the kubelet, which is why
  the operator never sends one for a running guest.
- The downward-API `limits.cpu`/`limits.memory` files (mounted read-only at
  `/run/qrab-size`) can change before the cgroup does, and show the desired
  size while a resize is Deferred. Hence the manager gates on the cgroup.
- `metadata.uid` in a resize patch acts as a precondition (`metadata.uid:
  field is immutable` on mismatch); labels/annotations in it are ignored.

The rendered VM Pod is checked with ignored tests against a live cluster. The
test namespace needs a `qrab-manager` ServiceAccount for the dry run, and the
image can be any small digest-pinned image:

```sh
QRAB_TEST_NAMESPACE=<scratch namespace> \
QRAB_TEST_IMAGE=<digest-pinned image> \
  cargo test -p qrab-operator --test resize --test contracts -- --ignored
```

They verify that API-server defaulting of the new template does not cause a
restart loop and that the operator's own resize patch reaches `Applied` with
`restartCount` 0.

## KVM acceleration

`spec.accelerator` is `tcg` (the default) or `kvm`.
A `kvm` VM renders `"accelerator":"kvm"` (QEMU `-accel kvm -cpu host`) with
`"kvm_source":"node-agent"`, and honours `maxCpus` for in-place vCPU growth.
Switching the accelerator restarts the VM.

The VM Pod gets no KVM device node, extended resource or CDI device and stays
restricted: no privileged container, capability, hostPath, supplemental host
group or host user namespace pin. Before every QEMU start its manager asks the
node's qrab-node-agent for a `/dev/kvm` descriptor over the agent's socket.
The agent authorizes the caller as it does for tap queues (SO_PEERCRED PID →
cgroup → Pod UID: only a live qrab VM Pod on its node) and sends a fresh
descriptor with SCM_RIGHTS; QEMU gets it as `-add-fd fd=<n>,set=1 -accel
kvm,device=/dev/fdset/1`.
A descriptor works in any user namespace.
The host's `/dev/kvm` stays `root:kvm` 0660; only the privileged agent opens
it.

The socket directory reaches the VM Pod as the read-only claim
`qrab-node-agent` (mounted at `/run/qrab-node-agent` for KVM VMs and VMs with
guest NICs). The `qrab` namespace enforces Pod Security restricted, which
refuses a Pod hostPath volume but admits a claim, so the claim is bound to a
hostPath PersistentVolume of the node agent's directory without node affinity:
each kubelet mounts its own node's directory
(`contrib/kubernetes/node-agent/base/socket-volume.yaml`, part of the
node-agent bundle; it must exist before KVM or networked VMs start).

KVM VMs are placed by the node label `qrab.dev/kvm=true`, which the cluster
admin sets on nodes that have `/dev/kvm` and run qrab-node-agent
(`kubectl label node <node> qrab.dev/kvm=true`); the operator renders it as a
`nodeSelector`.
Without such a node a `kvm` Pod stays Pending. The label is admin-set
rather than written by the agent so the privileged agent gets no write
access to Node objects.

Nested virtualization works: nodes that are themselves KVM guests with nested
virtualization enabled (`kvm_amd`/`kvm_intel` `nested=1`) run VM Pods as
nested (L2) guests.

Hyper-V guests work the same way once Hyper-V exposes virtualization
extensions to them. For a Hyper-V VM, run
`Set-VMProcessor -VMName <vm> -ExposeVirtualizationExtensions $true` while
the VM is off. WSL2 on Windows 11 exposes them by default, so a kind cluster
on WSL2 can run `kvm` VMs once its node is labelled `qrab.dev/kvm=true`.

vCPUs grow in place: a `kvm` VM with `cpus: 1` and `maxCpus: 4` grew to 2
and then 4 vCPUs in the same Pod with no restart. The CRD refuses `cpus`
above `maxCpus`.

## UEFI and TPM

Per-VM writable NVRAM and TPM state live under `/var/lib/qrab/identity` on the
PVC. OVMF CODE and its initial VARS template come from the published image;
subsequent boots reuse retained VARS. QMP, VNC and swtpm control use private Unix
sockets. Both child processes are supervised; a TPM crash fails the VM rather
than leaving a running guest without its identity device.

The guest exposes `/sys/firmware/efi`, `/dev/tpmrm0`, populated SHA256 PCRs and
an EFI event log. Its serial log records an EK public fingerprint that can be
compared across restarts. This is measured boot evidence, not a claim that a
PCR policy is enforced or that Secure Boot is enabled.

## Design rules

- The operator owns only:
  - VM Pods and their ConfigMaps;
  - NIC anchor Pods;
  - the `qrab-nic-<address>` CiliumPodIPPools and FRRConfigurations that
    claim and announce NIC addresses, bounded by `nic-addresses.yaml`;
  - the block PVCs of CSI `spec.disks` (`src/csi.rs`), with every PVC
    write bounded by `disk-claim-policy.yaml`.
- The image importer runs as its own ServiceAccount. It owns only its
  BaseImages' Jobs and, with CSI, the BaseImage-owned `image-<name>-g<gen>`
  PVC and VolumeSnapshot, bounded by `image-importer/base/source-policy.yaml`.
  Bind each of its observations and writes to the exact BaseImage and
  child UIDs.
- Other PVCs stay explicit Kubernetes resources.
  Manual and unproven TPM or firmware identity claims are retained.
- The dashboard deletion flow may give garbage-collection ownership only
  to the exact launch's state claim: matching dashboard labels, VM
  annotation, namespace, referenced claim name and valid launch IDs. Never
  adopt a foreign or legacy claim on the dashboard label alone.
- Run one replica with the `Recreate` rollout strategy.
- The CRDs and the dashboard update policy are generated from the Rust API,
  each by a `qrab-operator` subcommand (`cargo run -p qrab-operator --
  <subcommand>`): `crd` and `dashboard-update-policy` write
  `contrib/kubernetes/operator/{crd,dashboard-update-policy}.json`,
  and `image-crd` writes `contrib/kubernetes/image-importer/base/crd.json`.
  Edit the Rust API and regenerate; `contrib/check-runtime.sh` compares
  them.
- A VM pod gets no guest NIC, no arbitrary Pod template and no Kubernetes API
  token.
  Guest NICs are kernel taps in separate NIC anchor Pods, built by
  qrab-node-agent ([networking](networking.md)).
- Keep image digests pinned, validate ownership before every patch or
  delete, and use the custom resource's immutable UID as the manager's
  `state_id`.

## Build and verification

The normal default tests and strict Clippy include the operator. The CRD is
generated from its Rust API and checked for drift:

```sh
cargo run --locked -p qrab-operator -- crd > contrib/kubernetes/operator/crd.json
bash contrib/check-runtime.sh
```

Build and publish the `manager` image, then the `operator` image, with
`contrib/images/build.sh`; commit source first, publish, then pin all
immutable references and the manager default (`QRAB_VM_IMAGE`) in the site
overlay. Each image records its exact source revision.

The explicit `manager/tests/pod_uefi.rs` test checks two UEFI boots with retained
EK identity, event-log availability, absence of a guest NIC, shutdown/reaping,
a crashed TPM child, and malformed retained TPM refusal.

Hand-declared `iscsiDisks` use QEMU/libiscsi with Secret file references and
a pinned storage node; the owner gate and drain finalizers above apply to them,
and an unclean loss waits for an administrator's fence acknowledgment
(`status.storageRecovery`).
