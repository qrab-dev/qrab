# Boot CirrOS and log in over SSH

This example imports CirrOS 0.6.3 for x86_64, boots a writable clone, and
allows SSH from one labeled Pod. Use a disposable cluster. The stock
`cirros` account has a public password and passwordless `sudo`.
[CirrOS release documentation](https://github.com/cirros-dev/cirros/blob/0.6.3/README.md#testing-images)

## Prerequisites

- QRAB's operator and image importer in the `qrab` namespace, with a CSI
  StorageClass that supports raw block volumes and cloning. The importer
  needs DNS and HTTPS to fetch the pinned release. The VM's separate
  state claim uses Filesystem mode and the default StorageClass. Set
  `storageClassName` on that claim if your test cluster has no default.
  [Image importer setup](base-images.md#the-csi-backend)
- A container runtime configured to give mapped block devices to the
  Pod's user. For containerd and CRI-O, enable
  `device_ownership_from_security_context`. [CSI block disks](operator.md#csi-block-pvcs-default)
- Cilium and QRAB's node agent and operator NIC component. The component
  installs the guest NIC default-deny policy. The stock kind local-path
  StorageClass provisions Filesystem claims, so use a block-capable CSI
  driver if you try this on kind. [Guest NIC setup](operator.md#guest-nics)
- `kubectl` and an OpenSSH client on your workstation. Use a namespace
  where Pod creation and `pods/exec` are limited to people authorized
  to access the test VM.

The following commands assume `kubectl` points at the test cluster.

## Import the image and start the VM

```sh
example=contrib/kubernetes/examples/cirros
kubectl create -f "$example/base-image.yaml"
kubectl -n qrab wait --for=jsonpath='{.status.phase}'=Sealed \
  bimg/cirros-g1 --timeout=10m
kubectl create -f "$example/vm.yaml"
kubectl -n qrab wait --for=jsonpath='{.status.ready}'=true \
  qvm/cirros --timeout=4m
```

The importer verifies the upstream SHA-256 before parsing the disk. The
VM boots a CSI clone of the sealed image with UEFI and software
acceleration. The example gives the root disk 1 GiB. Increase its
`sizeBytes` before creating the VM if your StorageClass reports a larger
`status.capacityBytes` on `bimg/cirros-g1`. CirrOS uses DHCP on the guest
NIC. [Upstream image checksums](https://download.cirros-cloud.net/0.6.3/SHA256SUMS)

Watch the serial output for the CirrOS login banner. Press Ctrl-C to
leave the log stream.

```sh
kubectl -n qrab logs -f pod/cirros -c manager
```

If your site provides an interactive console for the VM, log in as
`cirros` with `gocubsgo` at its login prompt.

## Allow SSH and log in

The policy admits TCP port 22 on the `cirros-ssh` guest NIC from Pods
labeled `app.kubernetes.io/name: cirros-ssh-client` in `qrab`. A matching
egress policy confines the relay Pod to TCP port 22 on that security group.
The guest NIC keeps its default-deny policy. The SSH client runs on your
workstation and opens its connection through `kubectl exec` and `nc` in
the relay Pod. [Guest NIC security groups](networking.md#security-groups)

```sh
kubectl create -f "$example/ssh.yaml"
kubectl -n qrab wait --for=condition=Ready pod/cirros-ssh-client --timeout=2m
guest_ip=$(kubectl -n qrab get qvm cirros -o jsonpath='{.status.nics[0].address}')
known_hosts=$(mktemp)
ssh -o "UserKnownHostsFile=$known_hosts" \
  -o 'ProxyCommand=kubectl -n qrab exec -i cirros-ssh-client -- nc %h %p' \
  -o PreferredAuthentications=password "cirros@$guest_ip"
```

OpenSSH prompts you to trust the host key on the first connection to
this disposable VM. Accept it to record the key in the temporary
known-hosts file. Enter the stock password `gocubsgo` at the password
prompt. Run `id -un` in the guest to confirm it prints `cirros`, then
`exit`.

## Clean up

```sh
kubectl delete -f "$example/ssh.yaml"
kubectl -n qrab delete qvm cirros
kubectl -n qrab delete pvc cirros-state
kubectl -n qrab delete bimg cirros-g1
rm -f -- "$known_hosts"
```

Delete the BaseImage once you are done with this generation. The VM
deletion removes its cloned root disk according to the StorageClass
reclaim policy. [Base image lifecycle](base-images.md#the-csi-backend)
