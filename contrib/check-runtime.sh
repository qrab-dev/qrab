#!/usr/bin/env bash
# Fast checks. No QEMU checkout, guest image, hardware or cluster needed.
#
# Usage: contrib/check-runtime.sh [STAGE...]
#   fmt     cargo fmt --check
#   test    cargo test
#           and the drift checks of the generated CRDs and policies
#   clippy  strict Clippy (-D warnings)
#   deny    cargo deny licenses
#   advisories
#           cargo deny advisories, which reads the RustSec database from the
#           network; it runs only when named
#   packages
#           each package built alone (cargo check), so the workspace's
#           feature unification cannot hide a missing feature edge
# Without a stage it runs all of them but advisories, deny only when
# cargo-deny is installed.
# Required CI runs fmt, test, clippy and deny. The Clippy job also runs
# packages (.github/workflows/ci.yml). Advisories run on a separate
# schedule (.github/workflows/advisories.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
# The workspace's packages. Those with default features are also checked
# without them: that is the build of a checkout that leaves those features
# out.
workspace_metadata=$(cargo metadata --locked --no-deps --format-version 1)
workspace_packages() {
    python3 -c '
import json, sys
for package in json.load(sys.stdin)["packages"]:
    if sys.argv[1] == "all" or package["features"].get("default"):
        print(package["name"])' "$1" <<< "$workspace_metadata"
}
package_names=$(workspace_packages all)
if [[ -z "$package_names" ]]; then
    printf 'Cargo metadata listed no workspace packages.\n' >&2
    exit 1
fi
mapfile -t packages <<< "$package_names"
defaulted_names=$(workspace_packages defaulted)
without_defaults=()
if [[ -n "$defaulted_names" ]]; then
    mapfile -t without_defaults <<< "$defaulted_names"
fi

stage_fmt() {
    cargo fmt ${packages[@]/#/-p } --check
}

stage_test() {
    bash contrib/tests/check-runtime-packages.sh
    # No Rust test loads the console's wasm client, so check that it builds.
    sh contrib/build-console.sh >/dev/null
    cargo test --locked --workspace
    for package in "${without_defaults[@]}"; do
        cargo test --locked -p "$package" --no-default-features
    done
    crd_check_file=$(mktemp)
    trap 'rm -f "$crd_check_file"' EXIT
    cargo run --locked --quiet -p qrab-operator -- crd > "$crd_check_file"
    cmp contrib/kubernetes/operator/crd.json "$crd_check_file"
    cargo run --locked --quiet -p qrab-operator -- image-crd > "$crd_check_file"
    cmp contrib/kubernetes/image-importer/base/crd.json "$crd_check_file"
    cargo run --locked --quiet -p qrab-operator -- dashboard-update-policy > "$crd_check_file"
    cmp contrib/kubernetes/operator/dashboard-update-policy.json "$crd_check_file"
}

stage_clippy() {
    cargo clippy --locked --workspace --all-targets --no-deps -- -D warnings
    for package in "${without_defaults[@]}"; do
        cargo clippy --locked -p "$package" --no-default-features --all-targets --no-deps -- -D warnings
    done
}

stage_packages() {
    for package in "${packages[@]}"; do
        cargo check --locked -p "$package" --all-targets
    done
}

stage_deny() {
    cargo deny --locked check licenses
}

stage_advisories() {
    cargo deny --locked check advisories
}

if (($# == 0)); then
    set -- fmt test clippy
    set -- "$@" packages
    if command -v cargo-deny >/dev/null 2>&1; then set -- "$@" deny; fi
fi
for stage; do
    case $stage in
        fmt|test|clippy|deny|advisories) "stage_$stage" ;;
        packages) stage_packages ;;
        *) printf 'unknown stage %s (fmt, test, clippy, deny, advisories or packages)\n' "$stage" >&2; exit 2 ;;
    esac
done
