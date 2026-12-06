#!/usr/bin/env bash
# Called by kind-smoke.sh inside its own Cilium cluster.
set -euo pipefail
scratch=${1:?}
context=${2:?}
cluster=${3:?}
worker=${4:?}
control=${5:?}
operator=${6:?}
probe_image=${7:?}
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
kube() { kubectl --kubeconfig "$scratch/kubeconfig" --context "$context" "$@"; }
qrab() { kube --namespace qrab "$@"; }
test "$(kube config current-context)" = "$context"
test "$context" = "kind-$cluster"
if ! docker exec "$worker" test -c /dev/vhost-net; then
    echo 'The Cilium guest test needs /dev/vhost-net. Load vhost_net on the Docker host before creating kind.' >&2
    exit 1
fi

qrab patch qvm smoke --type=merge -p '{"spec":{"running":false}}'
qrab wait --for=condition=PoweredOff qvm/smoke --timeout=90s
for role in peer unlisted; do
    cat <<EOF | qrab create -f -
apiVersion: v1
kind: Pod
metadata:
  name: guest-probe-$role
  labels: {qrab.dev/kind-guest-probe: $role}
spec:
  automountServiceAccountToken: false
  nodeSelector: {kubernetes.io/hostname: $control}
  tolerations:
  - {key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: probe
    image: $probe_image
    command: [sh, -ec]
    args:
    - |
      if [ "$role" = peer ]; then
        printf 'qrab-peer-ok\n' >/www/index.html
        exec httpd -f -p 8080 -h /www
      fi
      exec sleep 900
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    resources:
      requests: {cpu: 10m, memory: 8Mi}
      limits: {cpu: 100m, memory: 32Mi}
    volumeMounts: [{name: www, mountPath: /www}]
  volumes: [{name: www, emptyDir: {sizeLimit: 1Mi}}]
EOF
done
qrab wait --for=condition=Ready pod/guest-probe-peer pod/guest-probe-unlisted --timeout=150s
peer_ip="$(qrab get pod guest-probe-peer -o jsonpath='{.status.podIP}')"
[[ "$peer_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
test "$(qrab exec guest-probe-peer -- wget -q -T 4 -O - http://127.0.0.1:8080/)" = qrab-peer-ok

fixture="$cluster-guest:smoke"
docker build --build-arg "SMOKE_PEER_IP=$peer_ip" -t "$fixture" \
    -f "$repo/contrib/tests/kind-guest/Containerfile" "$repo"
extract="$(docker create "$fixture" true)"
trap 'docker rm -f "$extract" >/dev/null' EXIT
docker cp "$extract:/out/boot.img" "$scratch/guest-boot.img"
docker rm "$extract" >/dev/null
trap - EXIT
docker exec "$worker" mkdir -p /var/local/qrab-kind-media
docker cp "$scratch/guest-boot.img" "$worker:/var/local/qrab-kind-media/guest-boot.img"
docker exec "$worker" chmod 0444 /var/local/qrab-kind-media/guest-boot.img

kube create namespace qrab-node
kube label namespace qrab-node pod-security.kubernetes.io/enforce=privileged
kube -n qrab-node create serviceaccount qrab-node-agent
agent="$scratch/kubernetes/smoke-agent"
mkdir "$agent"
cat >"$agent/kustomization.yaml" <<EOF
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- ../node-agent/base
images:
- name: registry.example.org/qrab/operator
  newName: ${operator%@*}
  digest: ${operator#*@}
EOF
kube apply --server-side -k "$agent"
kube -n qrab-node rollout status daemonset/qrab-node-agent --timeout=180s
printf '\ncomponents:\n- ../operator/nics\n' >>"$scratch/kubernetes/smoke-operator/kustomization.yaml"
kube apply --server-side -k "$scratch/kubernetes/smoke-operator"
qrab rollout status deploy/qrab-operator --timeout=150s

cat <<EOF | qrab create -f -
apiVersion: v1
kind: PersistentVolume
metadata: {name: qrab-guest-smoke-media}
spec:
  capacity: {storage: 96Mi}
  accessModes: [ReadOnlyMany]
  volumeMode: Filesystem
  persistentVolumeReclaimPolicy: Retain
  storageClassName: ""
  claimRef: {name: smoke-media, namespace: qrab}
  local: {path: /var/local/qrab-kind-media}
  nodeAffinity:
    required:
      nodeSelectorTerms:
      - matchExpressions:
        - {key: kubernetes.io/hostname, operator: In, values: [$worker]}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: smoke-media}
spec:
  storageClassName: ""
  volumeName: qrab-guest-smoke-media
  accessModes: [ReadOnlyMany]
  resources: {requests: {storage: 96Mi}}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: guest-state}
spec:
  storageClassName: standard
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 256Mi}}
---
apiVersion: qrab.dev/v1alpha1
kind: VirtualMachine
metadata: {name: networked}
spec:
  stateVolumeClaim: guest-state
  mediaVolumeClaim: smoke-media
  storageNode: $worker
  accelerator: tcg
  memoryMiB: 384
  cpus: 1
  running: true
  bootDisk: /var/lib/qrab-media/guest-boot.img
  nics:
  - name: lan
    securityGroups: [kind-smoke]
EOF

guest_log() {
    local marker="$1"
    for _ in {1..45}; do
        qrab logs networked -c manager >"$scratch/guest.log"
        if grep -Fq "$marker" "$scratch/guest.log"; then return; fi
        sleep 2
    done
    tail -n 25 "$scratch/guest.log" >&2
    return 1
}
request() {
    qrab exec "guest-probe-$1" -- sh -ec '
        if data="$(wget -q -T 2 -O - "$1")"; then
            printf "%s\n" "$data"
        else
            printf "blocked\n"
        fi
    ' sh "$url"
}
expect_ingress() {
    local wanted="$1" response
    for _ in {1..25}; do
        response="$(request peer)"
        if [[ "$response" == "$wanted" ]]; then return; fi
        sleep 1
    done
    printf 'Expected %s from the guest, got %s\n' "$wanted" "$response" >&2
    return 1
}

qrab wait --for=jsonpath='{.status.ready}'=true qvm/networked --timeout=200s
addr="$(qrab get qvm networked -o jsonpath='{.status.nics[0].address}')"
[[ "$addr" =~ ^10\.244\.(1[2-9][0-9]|2[0-5][0-9])\.[0-9]+$ ]]
test "$(qrab get pod "networked-nic-lan-$worker" -o jsonpath='{.status.podIP}')" = "$addr"
guest_log "QRAB_SMOKE_DHCP $addr"
url="http://$addr:8080/"
expect_ingress blocked
qrab logs networked -c manager >"$scratch/guest.log"
if grep -Fq QRAB_SMOKE_GUEST_EGRESS "$scratch/guest.log"; then
    echo 'The guest reached the peer before an egress rule was installed.' >&2
    exit 1
fi
cat <<'EOF' | qrab create -f -
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: kind-smoke-guest}
spec:
  endpointSelector:
    matchLabels:
      sg.qrab.dev/kind-smoke: ""
  ingress:
  - fromEndpoints:
    - matchLabels: {qrab.dev/kind-guest-probe: peer}
    toPorts:
    - ports: [{port: "8080", protocol: TCP}]
  egress:
  - toEndpoints:
    - matchLabels: {qrab.dev/kind-guest-probe: peer}
    toPorts:
    - ports: [{port: "8080", protocol: TCP}]
EOF
expect_ingress qrab-guest-ok
guest_log QRAB_SMOKE_GUEST_EGRESS
test "$(request unlisted)" = blocked
printf 'PASS Cilium guest DHCP and ingress/egress policy at %s\n' "$addr"

pod_uid="$(qrab get pod networked -o jsonpath='{.metadata.uid}')"
qrab patch qvm networked --type=merge -p '{"spec":{"running":false}}'
qrab wait --for=condition=PoweredOff qvm/networked --timeout=90s
qrab patch qvm networked --type=merge -p '{"spec":{"running":true}}'
qrab wait --for=jsonpath='{.status.ready}'=true qvm/networked --timeout=180s
test "$(qrab get pod networked -o jsonpath='{.metadata.uid}')" != "$pod_uid"
test "$(qrab get qvm networked -o jsonpath='{.status.nics[0].address}')" = "$addr"
guest_log "QRAB_SMOKE_DHCP $addr"
expect_ingress qrab-guest-ok
printf 'PASS the replaced VM Pod retained its guest address\n'
