#!/usr/bin/env bash
# Live check of the importer's clone-source admission policy
# (source-policy.yaml) in a disposable namespace. Needs cluster-admin
# (impersonation and cluster-scoped policy objects) and the BaseImage CRD;
# the VolumeSnapshot checks run only where the snapshot API exists. Creates
# only uniquely named test objects and removes them. Claims name a
# StorageClass that does not exist, so nothing is provisioned. It never
# touches the qrab namespace or the production policy.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
suffix=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
ns=qrab-source-policy-$suffix
policy=qrab-image-importer-sources-check-$suffix
sa=system:serviceaccount:$ns:qrab-image-importer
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
sed -e "s/name: qrab-image-importer-sources$/name: $policy/" \
    -e "s/policyName: qrab-image-importer-sources$/policyName: $policy/" \
    -e "s/kubernetes.io\/metadata.name: qrab$/kubernetes.io\/metadata.name: $ns/" \
    "$here/base/source-policy.yaml" | kubectl apply -f - >/dev/null
kubectl -n "$ns" create serviceaccount qrab-image-importer >/dev/null
kubectl -n "$ns" create role qrab-image-sources --verb=get,create,patch,delete \
  --resource=persistentvolumeclaims >/dev/null
kubectl -n "$ns" create rolebinding qrab-image-sources --role=qrab-image-sources \
  --serviceaccount="$ns:qrab-image-importer" >/dev/null
snapshots=false
if kubectl api-resources --api-group=snapshot.storage.k8s.io -o name | grep -qx volumesnapshots.snapshot.storage.k8s.io; then
  snapshots=true
  kubectl -n "$ns" create role qrab-image-snapshots --verb=get,create,delete \
    --resource=volumesnapshots.snapshot.storage.k8s.io >/dev/null
  kubectl -n "$ns" create rolebinding qrab-image-snapshots --role=qrab-image-snapshots \
    --serviceaccount="$ns:qrab-image-importer" >/dev/null
fi
# Real owners, so garbage collection keeps the test objects.
for gen in 1 2; do
  kubectl -n "$ns" apply -f - >/dev/null <<EOF
apiVersion: qrab.dev/v1alpha1
kind: BaseImage
metadata: {name: cirros-g$gen}
spec:
  image: cirros
  generation: $gen
  title: CirrOS
  os: cirros
  version: 0.6.3
  source: {url: 'https://example.org/cirros.img', sha256: '7d6355852aeb6dbcd191bcda7cd74f1536cfe5cbf8a10495a7283a8396e4b75b', format: qcow2}
EOF
done
g1=$(kubectl -n "$ns" get baseimage cirros-g1 -o jsonpath='{.metadata.uid}')
g2=$(kubectl -n "$ns" get baseimage cirros-g2 -o jsonpath='{.metadata.uid}')

metadata() { # name generation owner-uid
  cat <<EOF
metadata:
  name: $1
  labels: {app.kubernetes.io/name: qrab-image, app.kubernetes.io/component: image-source, app.kubernetes.io/instance: cirros-g$2, app.kubernetes.io/managed-by: qrab-image-importer, qrab.dev/owner-uid: '$3', qrab.dev/image: cirros, qrab.dev/image-generation: '$2'}
  ownerReferences: [{apiVersion: qrab.dev/v1alpha1, kind: BaseImage, name: cirros-g$2, uid: '$3', controller: true, blockOwnerDeletion: false}]
EOF
}
image_claim() { # name generation owner-uid
  echo "apiVersion: v1"; echo "kind: PersistentVolumeClaim"; metadata "$@"
  echo "spec: {storageClassName: $class, accessModes: [ReadWriteOnce], volumeMode: Block, resources: {requests: {storage: 64Mi}}}"
}
image_snapshot() { # name generation owner-uid claim
  echo "apiVersion: snapshot.storage.k8s.io/v1"; echo "kind: VolumeSnapshot"; metadata "$1" "$2" "$3"
  echo "spec: {volumeSnapshotClassName: $class, source: {persistentVolumeClaimName: $4}}"
}
hand_claim() { # name
  echo "apiVersion: v1"; echo "kind: PersistentVolumeClaim"; echo "metadata: {name: $1}"
  echo "spec: {storageClassName: $class, accessModes: [ReadWriteOnce], volumeMode: Block, resources: {requests: {storage: 64Mi}}}"
}
create_as_importer() { kubectl -n "$ns" create --as="$sa" -f -; }
funcs="$(declare -f metadata image_claim image_snapshot hand_claim create_as_importer); ns=$ns sa=$sa class=$class"

# An administrator's hand-made source, named like an importer claim.
hand_claim image-cirros-g9 | kubectl -n "$ns" create -f - >/dev/null

# Policies take effect asynchronously on each API server; wait until a
# known-bad write is refused five times in a row.
refused=0
for _ in $(seq 1 90); do
  if image_claim image-cirros-g3 1 "$g1" | create_as_importer >/dev/null 2>&1; then
    refused=0
  else
    refused=$((refused + 1)); [ "$refused" -ge 5 ] && break
  fi
  kubectl -n "$ns" delete pvc image-cirros-g3 --ignore-not-found >/dev/null
  sleep 1
done

expect_denied "a claim named for another generation" sh -c "$funcs; image_claim image-cirros-g3 1 $g1 | create_as_importer"
expect_denied "a claim labelled with another BaseImage's UID" sh -c "$funcs; image_claim image-cirros-g1 1 $g1 | sed \"s/owner-uid: '$g1'/owner-uid: '$g2'/\" | create_as_importer"
expect_denied "a claim owned by another generation's BaseImage" sh -c "$funcs; image_claim image-cirros-g1 1 $g1 | sed 's/name: cirros-g1, uid/name: cirros-g2, uid/' | create_as_importer"
expect_denied "a Filesystem image claim" sh -c "$funcs; image_claim image-cirros-g1 1 $g1 | sed 's/volumeMode: Block/volumeMode: Filesystem/' | create_as_importer"
expect_denied "an image claim cloned from a hand-made claim" sh -c "$funcs; image_claim image-cirros-g1 1 $g1 | sed 's/volumeMode: Block,/volumeMode: Block, dataSource: {kind: PersistentVolumeClaim, name: image-cirros-g9},/' | create_as_importer"
expect_denied "a hand-shaped claim" sh -c "$funcs; hand_claim image-cirros-g2 | create_as_importer"
expect_allowed "creating cirros-g1's image claim" sh -c "$funcs; image_claim image-cirros-g1 1 $g1 | create_as_importer"
expect_denied "relabelling the image claim" kubectl -n "$ns" patch pvc image-cirros-g1 --type=merge --as="$sa" -p '{"metadata":{"labels":{"x":"y"}}}'
expect_denied "deleting the image claim" kubectl -n "$ns" delete pvc image-cirros-g1 --as="$sa" --wait=false
expect_denied "deleting a hand-made claim" kubectl -n "$ns" delete pvc image-cirros-g9 --as="$sa" --wait=false
if $snapshots; then
  expect_denied "a snapshot of another claim" sh -c "$funcs; image_snapshot image-cirros-g1 1 $g1 image-cirros-g9 | create_as_importer"
  expect_denied "a snapshot labelled with another BaseImage's UID" sh -c "$funcs; image_snapshot image-cirros-g1 1 $g1 image-cirros-g1 | sed \"s/owner-uid: '$g1'/owner-uid: '$g2'/\" | create_as_importer"
  expect_allowed "snapshotting cirros-g1's image claim" sh -c "$funcs; image_snapshot image-cirros-g1 1 $g1 image-cirros-g1 | create_as_importer"
  expect_denied "deleting the image snapshot" kubectl -n "$ns" delete volumesnapshot image-cirros-g1 --as="$sa" --wait=false
else
  echo "skip: no snapshot.storage.k8s.io API"
fi
kubectl -n "$ns" get pvc image-cirros-g1 image-cirros-g9 >/dev/null || fail "a claim was removed"
[ "$(kubectl -n "$ns" get pvc image-cirros-g1 -o jsonpath='{.metadata.ownerReferences[0].uid}')" = "$g1" ] || fail "the image claim changed owner"
echo "image source policy check passed"
