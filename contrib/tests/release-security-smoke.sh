#!/usr/bin/env bash
# Run the shipped guest, policy and image checks against an explicitly named
# disposable or pre-existing QRAB test cluster. Admission scripts use only
# their own temporary policy identities and server-side dry-run writes.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: release-security-smoke.sh --context CONTEXT --vm NAME
                                 [--client-node NODE --peer-node NODE]
                                 --revision GIT_SHA --manager-image IMAGE

The VM and policies live in namespace qrab. The required manager image
uses the real-guest tests against its own QEMU, firmware and demo guest.
USAGE
}

context=
vm=
client_node=
peer_node=
revision=
manager_image=
while (($#)); do
    case "$1" in
        --context) context=${2:?context required} ;;
        --vm) vm=${2:?VM required} ;;
        --client-node) client_node=${2:?node required} ;;
        --peer-node) peer_node=${2:?node required} ;;
        --revision) revision=${2:?revision required} ;;
        --manager-image) manager_image=${2:?image required} ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift 2
done
[[ -n "$context" && -n "$vm" && -n "$revision" && -n "$manager_image" ]] || { usage >&2; exit 2; }
[[ "$context" =~ ^[a-zA-Z0-9._-]+$ && "$vm" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || exit 2
[[ "$revision" =~ ^[a-f0-9]{40}$ ]] || { echo 'Revision must be a 40-digit Git commit' >&2; exit 2; }
[[ "$manager_image" =~ @sha256:[0-9a-f]{64}$ ]] || { echo 'Manager image needs an OCI digest' >&2; exit 2; }
for command in kubectl awk; do command -v "$command" >/dev/null; done
repo=$(cd "$(dirname "$0")/../.." && pwd)

# The policy scripts use kubectl directly. This exported function pins every
# call, including those in their nested bash commands, to this one context.
kubectl() { command kubectl --context "$context" "$@"; }
export context
export -f kubectl
kubectl get namespace qrab >/dev/null
kubectl -n qrab get "qvm/$vm" >/dev/null

scratch=$(mktemp -d "${TMPDIR:-/tmp}/qrab-release-security.XXXXXXXX")
trap 'find "$scratch" -xdev -depth -delete' EXIT
run() {
    local name=$1
    shift
    printf 'START %s\n' "$name"
    set +e
    "$@" 2>&1 | tee "$scratch/$name.log"
    local results=("${PIPESTATUS[@]}")
    set -e
    local skipped
    skipped=$(awk '/^skip:/{count++} END{print count+0}' "$scratch/$name.log")
    if (( results[0] != 0 || results[1] != 0 )); then
        printf 'FAIL %s skipped_cases=%s\n' "$name" "$skipped" >&2
        return 1
    fi
    printf 'PASS %s skipped_cases=%s\n' "$name" "$skipped"
}
skip() { printf 'SKIP %s reason=%s\n' "$1" "$2"; }

smoke=(bash "$repo/contrib/tests/cluster-smoke.sh" --context "$context" --namespace qrab --vm "$vm")
[[ -z "$client_node" ]] || smoke+=(--client-node "$client_node")
[[ -z "$peer_node" ]] || smoke+=(--peer-node "$peer_node")
smoke+=(--revision "$revision")
run guest-and-pod-policy "${smoke[@]}"
run disk-claim-admission bash "$repo/contrib/kubernetes/operator/check-disk-claim-policy.sh"
if kubectl api-resources --api-group=qrab.dev -o name | awk '$0 == "baseimages.qrab.dev" {found=1} END{exit !found}'; then
    run image-source-admission bash "$repo/contrib/kubernetes/image-importer/check-image-source-policy.sh"
else
    skip image-source-admission needs-baseimage-crd
fi

nodes=$(kubectl get nodes -o jsonpath='{.items[*].metadata.name}')
if [[ "$nodes" == *' '* ]]; then
    run node-agent-status-admission bash "$repo/contrib/kubernetes/node-agent/check-status-policy.sh"
else
    skip node-agent-status-admission needs-two-nodes
fi
if kubectl api-resources --api-group=cilium.io -o name | awk '$0 == "ciliumpodippools.cilium.io" {found=1} END{exit !found}'; then
    run nic-address-admission bash "$repo/contrib/kubernetes/operator/nics/check-nic-address-policy.sh"
else
    skip nic-address-admission needs-cilium-api
fi
command -v podman >/dev/null
run real-guests bash "$repo/contrib/tests/real-guest.sh" "$manager_image"
printf 'PASS release security smoke context=%s vm=%s\n' "$context" "$vm"
