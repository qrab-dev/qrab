#!/usr/bin/env bash
# Own a small, disposable Docker-backed kind cluster and test QRAB with TCG.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: kind-smoke.sh [--cni calico|cilium] [--two-nodes] [--guest-nic] [--keep]
                     [--operator-image IMAGE --manager-image IMAGE]

Default: one node, Calico, a TCG demo VM and Pod NetworkPolicy checks.
--two-nodes places the probes on different nodes.
--guest-nic adds the real guest NIC and policy check on Cilium.
Supply a matching image pair to skip building the images from this checkout.
--keep retains the cluster, its kubeconfig and its loopback registry.
USAGE
}

cni=calico
two_nodes=false
guest_nic=false
keep=false
operator_image=
manager_image=
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --cni) cni=${2:?CNI required}; shift ;;
        --two-nodes) two_nodes=true ;;
        --guest-nic) guest_nic=true ;;
        --keep) keep=true ;;
        --operator-image) operator_image=${2:?operator image required}; shift ;;
        --manager-image) manager_image=${2:?manager image required}; shift ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done
case "$cni" in calico|cilium) ;; *) usage >&2; exit 2 ;; esac
if [[ -z "$operator_image" && -n "$manager_image" || -n "$operator_image" && -z "$manager_image" ]]; then
    echo 'Supply both image references or leave both unset.' >&2
    exit 2
fi
if "$guest_nic" && [[ "$cni" != cilium ]]; then
    echo 'The guest NIC test requires --cni cilium.' >&2
    exit 2
fi
for command in docker kind kubectl curl; do command -v "$command" >/dev/null; done
if [[ "$cni" == cilium ]]; then command -v helm >/dev/null; fi
case "$(docker info --format '{{.OSType}}/{{.Architecture}}')" in
    linux/x86_64|linux/amd64) ;;
    *) echo 'The smoke test requires a Linux amd64 Docker daemon.' >&2; exit 1 ;;
esac

repo="$(cd "$(dirname "$0")/../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/qrab-kind-smoke.XXXXXXXX")"
cluster="qrab-smoke-$(basename "$scratch" | cut -d. -f2 | tr '[:upper:]' '[:lower:]')"
context="kind-$cluster"
export KUBECONFIG="$scratch/kubeconfig"
export KIND_EXPERIMENTAL_PROVIDER=docker
registry=
started=false
tags=()
kube() { kubectl --kubeconfig "$KUBECONFIG" --context "$context" "$@"; }
cleanup() {
    local rc=$?
    trap - EXIT
    if ((rc != 0)) && [[ -s "$KUBECONFIG" ]]; then
        kube get nodes >&2 || :
        kube get pods -A >&2 || :
        kube get events -A --sort-by=.metadata.creationTimestamp | tail -n 20 >&2 || :
    fi
    if ((rc != 0)) && [[ -n "$registry" ]]; then docker logs --tail=15 "$registry" >&2 || :; fi
    if "$keep" && [[ -s "$KUBECONFIG" ]]; then
        printf 'Kept %s. Kubeconfig at %s\n' "$cluster" "$KUBECONFIG"
        if [[ -n "$registry" ]]; then printf 'Loopback registry container %s-registry\n' "$cluster"; fi
    else
        if "$started"; then kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || rc=1; fi
        if [[ -n "$registry" ]]; then docker rm -f "$registry" >/dev/null || rc=1; fi
        for tag in "${tags[@]}"; do
            if docker image inspect "$tag" >/dev/null 2>&1; then
                docker image rm "$tag" >/dev/null || rc=1
            fi
        done
        find "$scratch" -xdev -depth -delete
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

node_image=kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
registry_image=docker.io/library/registry@sha256:5b12b22f21522fe69443079df04c0f3f42cb9977857f3c20404386652a6c6d8e
probe_image=docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
build_revision=
if [[ -z "$operator_image" ]]; then
    build_revision="$(git -C "$repo" rev-parse HEAD)"
    if [[ -n "$(git -C "$repo" status --porcelain)" ]]; then
        build_revision="$build_revision-dirty"
    fi
    for component in operator manager; do
        tag="$cluster-$component:smoke"
        tags+=("$tag")
        docker build --build-arg "QRAB_REVISION=$build_revision" \
            --build-arg QRAB_SOURCE_URL=https://github.com/qrab-dev/qrab \
            --label "org.opencontainers.image.revision=$build_revision" \
            -t "$tag" -f "$repo/contrib/images/Containerfile.$component" "$repo"
    done
    operator_image="$cluster-operator:smoke"
    manager_image="$cluster-manager:smoke"
fi
if [[ "$cni" == cilium ]]; then
    pod_subnet=10.244.0.0/16
    service_subnet=10.96.0.0/16
else
    pod_subnet=10.245.0.0/16
    service_subnet=10.97.0.0/16
fi
cat >"$scratch/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  podSubnet: $pod_subnet
  serviceSubnet: $service_subnet
kubeadmConfigPatches:
- |
  apiVersion: kubelet.config.k8s.io/v1beta1
  kind: KubeletConfiguration
  cgroupRoot: /
nodes:
- role: control-plane
EOF
control="$cluster-control-plane"
worker="$control"
if "$two_nodes"; then
    printf '%s\n' '- role: worker' >>"$scratch/kind.yaml"
    worker="$cluster-worker"
fi

started=true
kind create cluster --name "$cluster" --config "$scratch/kind.yaml" --image "$node_image" --kubeconfig "$KUBECONFIG"
test "$(kube config current-context)" = "$context"
registry="$(docker run -d --name "$cluster-registry" --network kind --publish 127.0.0.1::5000 "$registry_image")"
address="$(docker port "$registry" 5000/tcp)"
[[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]
registry_ready=false
for _ in {1..20}; do
    if curl -fs --connect-timeout 2 --max-time 3 "http://$address/v2/" >/dev/null; then
        registry_ready=true
        break
    fi
    sleep 1
done
if ! "$registry_ready"; then
    echo "The registry did not become ready at $address." >&2
    exit 1
fi
for node in $(kind get nodes --name "$cluster"); do
    hosts_dir="/etc/containerd/certs.d/$address"
    docker exec "$node" mkdir -p "$hosts_dir"
    printf '[host."http://%s-registry:5000"]\n' "$cluster" |
        docker exec -i "$node" tee "$hosts_dir/hosts.toml" >/dev/null
done
if ! "$two_nodes"; then
    kube -n kube-system scale deployment/coredns --replicas=1
fi

if [[ "$cni" == cilium ]]; then
    helm upgrade --install cilium cilium --repo https://helm.cilium.io --version 1.20.5 \
        --kubeconfig "$KUBECONFIG" --namespace kube-system \
        --set ipam.mode=multi-pool \
        --set 'ipam.operator.autoCreateCiliumPodIPPools.default.ipv4.cidrs[0]=10.244.0.0/17' \
        --set ipam.operator.autoCreateCiliumPodIPPools.default.ipv4.maskSize=24 \
        --set routingMode=native --set autoDirectNodeRoutes=true \
        --set ipv4NativeRoutingCIDR=10.244.0.0/16 --set egressMasqueradeInterfaces=eth0 \
        --set kubeProxyReplacement=false --set operator.replicas=1
    kube -n kube-system rollout status daemonset/cilium --timeout=240s
else
    curl -fsSL --retry 2 https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml -o "$scratch/calico.yaml"
    expected=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
    if command -v sha256sum >/dev/null; then
        printf '%s  %s\n' "$expected" "$scratch/calico.yaml" | sha256sum -c -
    else
        printf '%s  %s\n' "$expected" "$scratch/calico.yaml" | shasum -a 256 -c -
    fi
    kube apply --server-side -f "$scratch/calico.yaml"
    if ! "$two_nodes"; then
        # Leave room for the VM's full one-vCPU request on a two-CPU host.
        kube -n kube-system set resources daemonset/calico-node -c calico-node --requests=cpu=150m
    fi
    kube -n kube-system rollout status daemonset/calico-node --timeout=240s
fi
for node in $(kind get nodes --name "$cluster"); do
    kube wait --for=condition=Ready "node/$node" --timeout=150s
done

stage_image() {
    local component="$1" supplied="$2" tag="$address/qrab/$1:smoke" digest
    if ! docker image inspect "$supplied" >/dev/null 2>&1; then docker pull "$supplied" >&2 || return; fi
    docker tag "$supplied" "$tag" || return
    docker push "$tag" >&2 || return
    digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag" |
        awk -v prefix="$address/qrab/$component@" 'index($0, prefix)==1 {print}')" || return
    [[ "${digest#*@}" =~ ^sha256:[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$digest"
}
tags+=("$address/qrab/operator:smoke" "$address/qrab/manager:smoke")
operator="$(stage_image operator "$operator_image")"
manager="$(stage_image manager "$manager_image")"

cp -R "$repo/contrib/kubernetes" "$scratch/kubernetes"
overlay="$scratch/kubernetes/smoke-operator"
mkdir "$overlay"
cat >"$overlay/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- ../operator
images:
- name: registry.example.org/qrab/operator
  newName: $address/qrab/operator
  digest: ${operator#*@}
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
              value: $manager
EOF
kube create namespace qrab
kube label namespace qrab pod-security.kubernetes.io/enforce=restricted
for service_account in qrab-operator qrab-manager; do kube -n qrab create serviceaccount "$service_account"; done
kube apply --server-side -k "$overlay"
kube -n qrab rollout status deploy/qrab-operator --timeout=180s
running_revision="$(kube -n qrab exec deploy/qrab-operator -c operator -- cat /usr/share/qrab/build-revision)"
if [[ -n "$build_revision" ]]; then test "$running_revision" = "$build_revision"; fi
cat <<EOF | kube -n qrab create -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: smoke-state}
spec:
  storageClassName: standard
  volumeMode: Filesystem
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 256Mi}}
---
apiVersion: qrab.dev/v1alpha1
kind: VirtualMachine
metadata: {name: smoke}
spec:
  stateVolumeClaim: smoke-state
  storageNode: $worker
  accelerator: tcg
  memoryMiB: 384
  cpus: 1
  running: true
EOF
"$repo/contrib/tests/cluster-smoke.sh" --context "$context" --namespace qrab --vm smoke \
    --probe-image "$probe_image" --revision "$running_revision" --client-node "$worker" --peer-node "$control"

if "$guest_nic"; then
    tags+=("$cluster-guest:smoke")
    bash "$repo/contrib/tests/kind-guest/smoke.sh" "$scratch" "$context" "$cluster" "$worker" "$control" "$operator" "$probe_image"
fi
printf 'PASS kind smoke test with %s\n' "$cni"
