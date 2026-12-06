# Core-library validation

The normal developer path is the default workspace (`default-members` in the
root `Cargo.toml`).
No QEMU checkout, Python, firmware, privileged hardware or cluster is required for these tests:

```sh
cargo test --locked
bash contrib/check-runtime.sh
bash contrib/check-runtime.sh advisories
```

The advisories check reads the RustSec database and the `[advisories]`
section of `deny.toml`, which ignores only advisories reviewed as unreachable
from qrab's code, each with its reason. Remove an entry once the upstream
dependency moves to a patched release. The `advisories` workflow runs the
same check every day and when `Cargo.lock` or `deny.toml` changes on `main`,
and on pull requests that change them, the check script or the workflow; it
is not a required check, so a new advisory does not block unrelated pull
requests.

The script also checks formatting and runs strict Clippy on the
hand-written crates.
It also verifies that the committed CRDs and the dashboard update policy
match `qrab-operator`'s output. CSI disk coverage is hermetic:
unit tests converge `spec.disks` into block claims without a cluster.

The manager's real-guest tests are ignored by default and need the built guest
assets (`contrib/images`):

| Test | Checks | Inputs |
| --- | --- | --- |
| `pod_runtime` | CLI boot, probes and SIGTERM shutdown | `QRAB_TEST_QEMU`, `QRAB_TEST_QEMU_DATA`, `QRAB_TEST_GUEST` |
| `pod_uefi` | UEFI/TPM boot and retained identity | the above plus `QRAB_TEST_FIRMWARE`, optional `QRAB_TEST_SWTPM` |
| `pod_guest_agent` | ping, freeze/thaw and an update | `QRAB_TEST_QEMU`, `QRAB_TEST_FIRMWARE_DIR`, `QRAB_TEST_KERNEL`, `QRAB_TEST_INITRD` |

Run one with `cargo test --locked -p qrab-manager --test <name> -- --ignored --nocapture`,
or all of them inside a manager image, against its own QEMU, OVMF, swtpm and
demo guest (TCG, no `/dev/kvm` needed):

```sh
bash contrib/tests/real-guest.sh registry.example.org/qrab/manager@sha256:<digest> [TEST...]
```

It builds the tests with the image's pinned Rust toolchain, takes the direct-boot
kernel from the demo UKI and installs `e2fsprogs` for `pod_guest_agent` in a
throwaway container, which needs the image's Debian archive.
The tests run the image's QEMU, Debian 13's QEMU 10.0; `QEMU` and
`QEMU_DATA` name another QEMU binary in the image and its data directory.

One more ignored test edits a real Secure Boot variable store. Give it a
disposable copy of an OVMF variable store with keys enrolled, such as
Debian's `/usr/share/OVMF/OVMF_VARS_4M.ms.fd`, and, optionally, where to
write the edited copy:

```sh
QRAB_TEST_OVMF_VARS=/path/to/OVMF_VARS.fd QRAB_TEST_OVMF_CANDIDATE=/tmp/candidate.fd \
    cargo test --locked -p qrab-manager --lib real_firmware_vars -- --ignored --nocapture
```

## QAPI crates

The QMP/QGA libraries and the QAPI generator are tested in their own
repository; see the
[qrab-qapi testing guide](https://github.com/qrab-dev/qrab-qapi/blob/main/docs/testing.md),
which also covers the real-QEMU and real guest-agent smoke tests.

## kind smoke test

Run from a Git checkout with Bash, Docker, kind, kubectl, and curl. The runner
was tested with kind 0.33.0 and kubectl 1.36.4. The Docker
daemon must run Linux on amd64. The default run uses one node, stock
Calico, a software-emulated VM, and kind's local Filesystem storage.

```sh
contrib/tests/kind-smoke.sh
```

The command builds the operator and manager from the checkout. To avoid the
build on a small machine, supply a matching pair from a registry or from
images you have loaded into Docker.

```sh
contrib/tests/kind-smoke.sh \
  --operator-image "$OPERATOR_IMAGE" --manager-image "$MANAGER_IMAGE"
```

The one-node runs with prebuilt images were exercised on a Docker host
with two vCPUs and 4 GiB of RAM. The runner uses one CoreDNS replica and
a smaller Calico CPU request in one-node mode. The first from-source run needs
room for the Docker build cache and time to compile the images. The
script uses its own cluster, kubeconfig, and loopback registry.

Use `--cni cilium` with Helm installed and `--two-nodes` to place the
policy probes on different nodes. Both CNIs check a booted UEFI/TPM2 VM, a
responsive guest agent, and Pod ingress and egress policy. Calico's test
exercises Kubernetes Pod networking.

On Cilium, `--guest-nic` also checks guest DHCP, guest traffic allowed
and denied by policy, and address reuse after a VM Pod replacement.
It runs QRAB's node agent inside the disposable cluster. Load
`vhost_net` on the Docker host before starting this mode so the kind node
can access `/dev/vhost-net`.

```sh
contrib/tests/kind-smoke.sh --cni cilium --guest-nic --two-nodes
```

The node image, CNI releases, registry, and Pod probe image are pinned in
the runner. Use `--keep` to inspect the cluster and registry afterward.
The command prints their names and the kubeconfig path. Use those values
when you finish inspecting the run.

```sh
kind delete cluster --name "$CLUSTER_NAME" --kubeconfig "$SMOKE_KUBECONFIG"
docker rm -f "$REGISTRY_CONTAINER"
```

With Cilium and block CSI storage, the stock CirrOS example covers image
import and SSH login. [CirrOS guide](cirros.md)

### Check an existing cluster

Point the shared checks at an existing namespace and a running QRAB
demo VM. This reads the VM and creates and removes only its temporary
network probes and policies. Supply two node hostnames to check a
cross-node path.

```sh
contrib/tests/cluster-smoke.sh \
  --context "$KUBE_CONTEXT" --namespace qrab --vm smoke
```
