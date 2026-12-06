#!/usr/bin/env bash
# Check a running QRAB demo VM and same-namespace NetworkPolicy on an
# explicitly selected cluster. Only the uniquely named network probes are
# created, updated or deleted here.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: cluster-smoke.sh --context CONTEXT --namespace NAMESPACE --vm NAME
                        [--client-node NODE --peer-node NODE]
                        [--probe-image IMAGE] [--revision GIT_SHA]

Check a running demo VM's UEFI, TPM2 and guest agent, then check Pod ingress
and egress with a temporary HTTP peer. Node options use kubernetes.io/hostname.
USAGE
}

context=
namespace=
vm=
client_node=
peer_node=
revision=
probe_image=docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --context) context=${2:?context required} ;;
        --namespace) namespace=${2:?namespace required} ;;
        --vm) vm=${2:?VM name required} ;;
        --client-node) client_node=${2:?client node required} ;;
        --peer-node) peer_node=${2:?peer node required} ;;
        --probe-image) probe_image=${2:?probe image required} ;;
        --revision) revision=${2:?revision required} ;;
        *) usage >&2; exit 2 ;;
    esac
    shift 2
done
if [[ -z "$context" || -z "$namespace" || -z "$vm" ]]; then
    usage >&2
    exit 2
fi
[[ "$namespace" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || exit 2
[[ "$vm" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || exit 2
for node in "$client_node" "$peer_node"; do
    [[ -z "$node" || "$node" =~ ^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$ ]] || exit 2
done
[[ "$probe_image" =~ ^[a-zA-Z0-9._/:@-]+$ ]] || exit 2

kube() { kubectl --context "$context" --namespace "$namespace" "$@"; }
scratch="$(mktemp -d "${TMPDIR:-/tmp}/qrab-cluster-smoke.XXXXXXXX")"
run="qrab-smoke-$(basename "$scratch" | cut -d. -f2 | tr '[:upper:]' '[:lower:]')"
created=false
cleanup() {
    local rc=$?
    trap - EXIT
    if ((rc != 0)); then
        kube get "qvm/$vm" -o wide >&2 || :
        if "$created"; then
            kube get pods,networkpolicy -l "qrab.dev/smoke-run=$run" -o wide >&2 || :
        fi
    fi
    if "$created"; then
        kube delete pods,networkpolicy -l "qrab.dev/smoke-run=$run" --ignore-not-found --timeout=60s >/dev/null || rc=1
    fi
    find "$scratch" -xdev -depth -delete
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

kube wait --for=jsonpath='{.status.ready}'=true "qvm/$vm" --timeout=180s
pod="$(kube get "qvm/$vm" -o jsonpath='{.status.podName}')"
test -n "$pod"
actual_revision="$(kube exec "$pod" -c manager -- cat /usr/share/qrab/build-revision)"
if [[ -n "$revision" ]]; then
    test "$actual_revision" = "$revision"
fi
boot_ok=false
for _ in {1..40}; do
    if kube logs "$pod" -c manager > "$scratch/boot.log" &&
       grep -Fq QRAB_UEFI_BOOTED "$scratch/boot.log" &&
       grep -Fq QRAB_TPM2_READY "$scratch/boot.log" &&
       kube exec "$pod" -c manager -- qrab-manager agent ping --config /etc/qrab/vm.json; then
        boot_ok=true
        break
    fi
    sleep 2
done
test "$boot_ok" = true
printf 'PASS VM %s booted with UEFI, TPM2 and a responsive guest agent (%s)\n' "$vm" "$actual_revision"

for role in peer client; do
    if [[ "$role" == peer ]]; then node="$peer_node"; else node="$client_node"; fi
    selector='{}'
    if [[ -n "$node" ]]; then selector="{kubernetes.io/hostname: $node}"; fi
    created=true
    cat <<EOF | kube create -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: $run-$role
  labels: {qrab.dev/smoke-run: $run}
spec:
  podSelector: {matchLabels: {qrab.dev/smoke-run: $run, qrab.dev/smoke-role: $role}}
  policyTypes: [Ingress, Egress]
  ingress: []
  egress: []
---
apiVersion: v1
kind: Pod
metadata:
  name: $run-$role
  labels: {qrab.dev/smoke-run: $run, qrab.dev/smoke-role: $role}
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  terminationGracePeriodSeconds: 2
  nodeSelector: $selector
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
        printf 'qrab-smoke-ok\n' >/www/index.html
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

kube wait --for=condition=Ready "pod/$run-peer" "pod/$run-client" --timeout=150s
peer_ip="$(kube get "pod/$run-peer" -o jsonpath='{.status.podIP}')"
test -n "$peer_ip"
case "$peer_ip" in *:*) peer_ip="[$peer_ip]" ;; esac
url="http://$peer_ip:8080/"

patch_policy() {
    local role="$1" direction="$2" other="$3"
    local rule="[]" endpoint
    case "$direction" in ingress) endpoint=from ;; egress) endpoint=to ;; esac
    if [[ -n "$other" ]]; then
        printf -v rule '[{"%s":[{"podSelector":{"matchLabels":{"qrab.dev/smoke-run":"%s","qrab.dev/smoke-role":"%s"}}}],"ports":[{"protocol":"TCP","port":8080}]}]' "$endpoint" "$run" "$other"
    fi
    kube patch networkpolicy "$run-$role" --type=merge -p '{"spec":{"'"$direction"'":'"$rule"'}}' >/dev/null
}

expect_http() {
    local expected="$1" response
    for _ in {1..20}; do
        # A failed kubectl exec is distinct from a blocked network request.
        response="$(kube exec "$run-client" -- sh -ec '
            if data="$(wget -q -T 2 -O - "$1")"; then
                printf "%s\n" "$data"
            else
                printf "blocked\n"
            fi
        ' sh "$url")"
        if [[ "$response" == "$expected" ]]; then return; fi
        sleep 1
    done
    printf 'Expected %s from the network probe, got %s\n' "$expected" "$response" >&2
    return 1
}

test "$(kube exec "$run-peer" -- wget -q -T 4 -O - http://127.0.0.1:8080/)" = qrab-smoke-ok
patch_policy client egress peer
patch_policy peer ingress client
expect_http qrab-smoke-ok
# Begin each deny check with a working connection. Policy propagation
# must not let the other direction's initial deny satisfy the check.
patch_policy peer ingress ''
expect_http blocked
patch_policy peer ingress client
expect_http qrab-smoke-ok
patch_policy client egress ''
expect_http blocked
patch_policy client egress peer
expect_http qrab-smoke-ok
from="$(kube get "pod/$run-client" -o jsonpath='{.spec.nodeName}')"
to="$(kube get "pod/$run-peer" -o jsonpath='{.spec.nodeName}')"
if [[ -n "$client_node" && -n "$peer_node" && "$client_node" != "$peer_node" ]]; then
    test "$from" != "$to"
fi
printf 'PASS NetworkPolicy denied ingress and egress, and allowed the selected peer (%s to %s)\n' "$from" "$to"
