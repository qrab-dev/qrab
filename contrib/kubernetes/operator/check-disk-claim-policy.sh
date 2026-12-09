#!/usr/bin/env bash
# Live check of the operator's PVC admission policy in a disposable namespace.
# Needs cluster-admin (impersonation and cluster-scoped policy objects) and the
# VirtualMachine CRD; creates only uniquely named test objects and removes
# them. Claims name a StorageClass that does not exist, so nothing is
# provisioned. It never touches the qrab namespace or the production policy.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
suffix=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
ns=qrab-claim-policy-$suffix
policy=qrab-operator-disk-claims-check-$suffix
sa=system:serviceaccount:$ns:qrab-operator
class=qrab-policy-check-none
cleanup() {
  kubectl delete validatingadmissionpolicybinding "$policy" --ignore-not-found >/dev/null
  kubectl delete validatingadmissionpolicy "$policy" --ignore-not-found >/dev/null
  kubectl delete namespace "$ns" --ignore-not-found --wait=false >/dev/null
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_denied() {
  local what=$1 output; shift
  if output=$("$@" 2>&1); then fail "$what was allowed"; fi
  case $output in
    *"ValidatingAdmissionPolicy '$policy'"*"denied request:"*) echo "ok: $what denied by $policy" ;;
    *) fail "$what was refused for another reason: $output" ;;
  esac
}
expect_allowed() {
  local what=$1; shift
  "$@" >/dev/null || fail "$what was refused"
  echo "ok: $what allowed"
}

kubectl create namespace "$ns" >/dev/null
sed -e "s/name: qrab-operator-disk-claims$/name: $policy/" \
    -e "s/policyName: qrab-operator-disk-claims$/policyName: $policy/" \
    -e "s/kubernetes.io\/metadata.name: qrab$/kubernetes.io\/metadata.name: $ns/" \
    "$here/disk-claim-policy.yaml" | kubectl apply -f - >/dev/null
kubectl -n "$ns" create serviceaccount qrab-operator >/dev/null
kubectl -n "$ns" create role qrab-operator-claims --verb=get,create,patch,delete --resource=persistentvolumeclaims >/dev/null
kubectl -n "$ns" create rolebinding qrab-operator-claims --role=qrab-operator-claims --serviceaccount="$ns:qrab-operator" >/dev/null
# c1 + disk x-disk-y and c1-disk-x + disk y both name the claim c1-disk-x-disk-y.
for vm in vm1 c1 c1-disk-x; do
  kubectl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: qrab.dev/v1alpha1
kind: VirtualMachine
metadata: {name: $vm}
spec:
  running: false
  stateVolumeClaim: state
EOF
done
uid=$(kubectl -n "$ns" get virtualmachine vm1 -o jsonpath='{.metadata.uid}')
c1=$(kubectl -n "$ns" get virtualmachine c1 -o jsonpath='{.metadata.uid}')
c1x=$(kubectl -n "$ns" get virtualmachine c1-disk-x -o jsonpath='{.metadata.uid}')

hand_claim() { # name
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: $1}
spec: {storageClassName: $class, accessModes: [ReadWriteOnce], volumeMode: Block, resources: {requests: {storage: 64Mi}}}
EOF
}
disk_claim() { # name vm vm-uid disk
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $1
  labels: {app.kubernetes.io/name: qrab, app.kubernetes.io/component: vm-disk, app.kubernetes.io/instance: $2, qrab.dev/owner-uid: '$3', qrab.dev/vm: $2, qrab.dev/disk: $4}
  ownerReferences: [{apiVersion: qrab.dev/v1alpha1, kind: VirtualMachine, name: $2, uid: '$3', controller: true, blockOwnerDeletion: false}]
spec: {storageClassName: $class, accessModes: [ReadWriteOnce], volumeMode: Block, resources: {requests: {storage: 64Mi}}}
EOF
}
state_claim() { # name vm-uid
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $1
  labels: {app.kubernetes.io/name: qrab, app.kubernetes.io/component: vm-state, qrab.dev/owner-uid: '$2'}
  ownerReferences: [{apiVersion: qrab.dev/v1alpha1, kind: VirtualMachine, name: vm1, uid: '$2', controller: true, blockOwnerDeletion: false}]
spec: {storageClassName: $class, accessModes: [ReadWriteOncePod], volumeMode: Filesystem, resources: {requests: {storage: 1Gi}}}
EOF
}
owner_patch() { # vm vm-uid [extra metadata]
  echo "{\"metadata\":{${3:-}\"ownerReferences\":[{\"apiVersion\":\"qrab.dev/v1alpha1\",\"kind\":\"VirtualMachine\",\"name\":\"$1\",\"uid\":\"$2\",\"controller\":true,\"blockOwnerDeletion\":false}]}}"
}
# The importer's BaseImage-owned CSI image source
# (image-importer/base/source-policy.yaml).
image_claim() { # name
  cat <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $1
  labels: {app.kubernetes.io/name: qrab-image, app.kubernetes.io/component: image-source, app.kubernetes.io/managed-by: qrab-image-importer, qrab.dev/owner-uid: 4b4d3c1e-58a8-4a5e-8a4b-8f3a2a5c7d10, qrab.dev/image: cirros, qrab.dev/image-generation: '1'}
  ownerReferences: [{apiVersion: qrab.dev/v1alpha1, kind: BaseImage, name: cirros-g1, uid: 4b4d3c1e-58a8-4a5e-8a4b-8f3a2a5c7d10, controller: true, blockOwnerDeletion: false}]
spec: {storageClassName: $class, accessModes: [ReadWriteOnce], volumeMode: Block, resources: {requests: {storage: 64Mi}}}
EOF
}
create_as_operator() { kubectl -n "$ns" create --as="$sa" -f -; }
patch_as_operator() { kubectl -n "$ns" patch pvc "$1" --type=merge --as="$sa" -p "$2"; }
funcs="$(declare -f hand_claim disk_claim state_claim image_claim create_as_operator); ns=$ns sa=$sa class=$class"

# Hand-made claims, one named like an operator disk, one like a dashboard state claim.
hand_claim data | kubectl -n "$ns" create -f - >/dev/null
hand_claim vm1-disk-data | kubectl -n "$ns" create -f - >/dev/null
kubectl -n "$ns" create -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: vm1-state
  labels: {app.kubernetes.io/managed-by: qrab-dashboard}
  annotations: {qrab.dev/vm: vm1, qrab.dev/launch-id: 0123456789abcdef0123456789abcdef}
spec: {storageClassName: $class, accessModes: [ReadWriteOncePod], volumeMode: Filesystem, resources: {requests: {storage: 1Gi}}}
EOF

# Policies take effect asynchronously on each API server; wait until a
# known-bad write is refused five times in a row.
refused=0
for _ in $(seq 1 90); do
  if disk_claim vm1-disk-x vm1 "$uid" root | create_as_operator >/dev/null 2>&1; then
    refused=0
  else
    refused=$((refused + 1)); [ "$refused" -ge 5 ] && break
  fi
  kubectl -n "$ns" delete pvc vm1-disk-x --ignore-not-found >/dev/null
  sleep 1
done

expect_denied "a misnamed disk claim" sh -c "$funcs; disk_claim vm1-disk-x vm1 $uid root | create_as_operator"
expect_denied "a hand-shaped claim" sh -c "$funcs; hand_claim other | create_as_operator"
expect_denied "an importer-shaped image source claim" sh -c "$funcs; image_claim image-cirros-g1 | create_as_operator"
expect_denied "a disk claim labelled for another VM UID" sh -c "$funcs; disk_claim vm1-disk-root vm1 $uid root | sed \"s/owner-uid: '$uid'/owner-uid: '$c1'/\" | create_as_operator"
expect_denied "a Filesystem disk claim" sh -c "$funcs; disk_claim vm1-disk-root vm1 $uid root | sed 's/volumeMode: Block/volumeMode: Filesystem/' | create_as_operator"
expect_allowed "creating this VM's disk claim" sh -c "$funcs; disk_claim vm1-disk-root vm1 $uid root | create_as_operator"
expect_allowed "updating this VM's disk claim" patch_as_operator vm1-disk-root '{"metadata":{"labels":{"qrab.dev/check":"x"}}}'
expect_denied "re-owning a disk claim to another VM UID" patch_as_operator vm1-disk-root "$(owner_patch vm1 "$c1" "\"labels\":{\"qrab.dev/owner-uid\":\"$c1\"},")"
expect_allowed "creating c1's disk x-disk-y" sh -c "$funcs; disk_claim c1-disk-x-disk-y c1 $c1 x-disk-y | create_as_operator"
expect_denied "hijacking that colliding claim for c1-disk-x's disk y" patch_as_operator c1-disk-x-disk-y \
  "$(owner_patch c1-disk-x "$c1x" "\"labels\":{\"app.kubernetes.io/instance\":\"c1-disk-x\",\"qrab.dev/vm\":\"c1-disk-x\",\"qrab.dev/disk\":\"y\",\"qrab.dev/owner-uid\":\"$c1x\"},")"
expect_denied "labelling a look-alike hand-made claim into a disk claim" patch_as_operator vm1-disk-data \
  "$(owner_patch vm1 "$uid" "\"labels\":{\"app.kubernetes.io/name\":\"qrab\",\"app.kubernetes.io/component\":\"vm-disk\",\"qrab.dev/vm\":\"vm1\",\"qrab.dev/disk\":\"data\",\"qrab.dev/owner-uid\":\"$uid\"},")"
expect_allowed "creating a migration target state claim" sh -c "$funcs; state_claim vm1-state-0a1b2c $uid | create_as_operator"
expect_denied "a state claim without a migration suffix" sh -c "$funcs; state_claim vm1-state-x $uid | create_as_operator"
expect_denied "adopting the dashboard claim for another VM" patch_as_operator vm1-state "$(owner_patch c1 "$c1")"
expect_denied "adopting the dashboard claim while relabelling it" patch_as_operator vm1-state "$(owner_patch vm1 "$uid" '"labels":{"x":"y"},')"
expect_denied "adopting a hand-made claim" patch_as_operator data "$(owner_patch vm1 "$uid")"
expect_allowed "adopting the dashboard claim for its VM" patch_as_operator vm1-state "$(owner_patch vm1 "$uid")"
expect_denied "re-adopting it for another VM" patch_as_operator vm1-state "$(owner_patch c1 "$c1")"
expect_denied "deleting the adopted dashboard claim" kubectl -n "$ns" delete pvc vm1-state --as="$sa"
expect_denied "deleting a look-alike hand-made claim" kubectl -n "$ns" delete pvc vm1-disk-data --as="$sa"
expect_denied "deleting a hand-made claim" kubectl -n "$ns" delete pvc data --as="$sa"
expect_allowed "deleting this VM's disk claim" kubectl -n "$ns" delete pvc vm1-disk-root --as="$sa" --wait=false
expect_allowed "deleting the migration state claim" kubectl -n "$ns" delete pvc vm1-state-0a1b2c --as="$sa" --wait=false
kubectl -n "$ns" get pvc data vm1-disk-data vm1-state >/dev/null || fail "a hand-made or dashboard claim was removed"
[ "$(kubectl -n "$ns" get pvc vm1-disk-data -o jsonpath='{.metadata.labels}')" = "" ] || fail "a hand-made claim was relabelled"
[ "$(kubectl -n "$ns" get pvc c1-disk-x-disk-y -o jsonpath='{.metadata.ownerReferences[0].uid}')" = "$c1" ] || fail "a colliding claim changed owner"
echo "disk claim policy check passed"
