#!/usr/bin/env bash
# Live check of rbac.yaml's qrab-node-agent-anchor-status policy with server-side
# dry runs. A uniquely named copy is bound to a throwaway identity
# (impersonated with system:masters, with a node-name extra like a Pod-bound
# token's), and a throwaway tap-mode anchor Pod is created in qrab and deleted
# afterwards; the production policy and agent are untouched. Needs an admin
# context that may impersonate, and two nodes or more.
#
#   bash contrib/kubernetes/node-agent/check-status-policy.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
suffix=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
policy=qrab-node-agent-anchor-status-check-$suffix
who=system:serviceaccount:qrab-node-agent-check-$suffix:qrab-node-agent
pod=qrab-node-agent-check-$suffix
cleanup() {
  kubectl -n qrab delete pod "$pod" --ignore-not-found --wait=false >/dev/null
  kubectl delete validatingadmissionpolicybinding "$policy" --ignore-not-found >/dev/null
  kubectl delete validatingadmissionpolicy "$policy" --ignore-not-found >/dev/null
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_denied() {
  local what=$1 output; shift
  if output=$("$@" 2>&1); then fail "$what was allowed"; fi
  case $output in
    *"$policy"*) echo "ok: $what denied" ;;
    *) fail "$what was refused for another reason: $output" ;;
  esac
}
expect_allowed() {
  local what=$1 output; shift
  output=$("$@" 2>&1) || fail "$what was refused: $output"
  echo "ok: $what allowed"
}

python3 - "$here/base/rbac.yaml" "$policy" "$who" <<'EOF' | kubectl apply -f - >/dev/null
import sys
text, policy, who = open(sys.argv[1]).read(), sys.argv[2], sys.argv[3]
docs = [d for d in text.split('\n---\n') if 'kind: ValidatingAdmissionPolicy' in d]
out = '\n---\n'.join(docs).replace('name: qrab-node-agent-anchor-status\n', f'name: {policy}\n')
out = out.replace('policyName: qrab-node-agent-anchor-status\n', f'policyName: {policy}\n')
old = "'system:serviceaccount:qrab-node:qrab-node-agent'"
assert out.count(old) == 1
print(out.replace(old, f"'{who}'"))
EOF

nodes=$(kubectl get nodes -o jsonpath='{.items[*].metadata.name}')
read -r node other _ <<<"$nodes"
[[ -n ${other:-} ]] || fail "needs two nodes or more"
kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  namespace: qrab
  labels: {app.kubernetes.io/name: qrab, app.kubernetes.io/component: vm-nic, qrab.dev/owner-uid: check-$suffix, qrab.dev/nic: lan}
  annotations: {qrab.dev/nic-datapath: tap}
spec:
  nodeName: $node
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: anchor
    image: docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
    command: [sleep, '3600']
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
EOF

patch_status() { # node-extra patch: a write through the status subresource
  kubectl -n qrab patch pod "$pod" --subresource=status --type=strategic --dry-run=server \
    --as="$who" --as-group=system:masters --as-group=system:authenticated \
    ${1:+--as-user-extra=authentication.kubernetes.io/node-name=$1} -p "$2"
}
condition() { # condition-type: a patch setting it
  echo "{\"status\":{\"conditions\":[{\"type\":\"$1\",\"status\":\"True\",\"reason\":\"Check\"}]}}"
}
status() { # node-extra condition-type
  patch_status "$1" "$(condition "$2")"
}
# Policies take effect asynchronously on each API server; wait until a
# known-bad write is refused five times in a row.
refused=0
for _ in $(seq 1 90); do
  if status "$other" qrab.dev/nic-plumbed >/dev/null 2>&1; then
    refused=0
  else
    refused=$((refused + 1)); [ "$refused" -ge 5 ] && break
  fi
  sleep 1
done

expect_allowed "its condition on an anchor of its own node" status "$node" qrab.dev/nic-plumbed
expect_denied "an anchor on another node" status "$other" qrab.dev/nic-plumbed
expect_denied "a token without a node" status "" qrab.dev/nic-plumbed
expect_denied "another condition" status "$node" Ready
expect_denied "a label written through the status" patch_status "$node" '{"metadata":{"labels":{"qrab.dev/nic":"wan"}}}'
expect_denied "an annotation written through the status" patch_status "$node" '{"metadata":{"annotations":{"check.qrab.dev/x":"y"}}}'
expect_denied "a finalizer written through the status" patch_status "$node" '{"metadata":{"finalizers":["check.qrab.dev/x"]}}'
kubectl -n qrab annotate pod "$pod" qrab.dev/nic-datapath=other --overwrite >/dev/null
expect_denied "a NIC Pod not annotated for tap" status "$node" qrab.dev/nic-plumbed
expect_denied "annotating it for tap through the status" patch_status "$node" \
  "{\"metadata\":{\"annotations\":{\"qrab.dev/nic-datapath\":\"tap\"}},$(condition qrab.dev/nic-plumbed | cut -c2-)"
echo "PASS: qrab-node-agent status policy"
