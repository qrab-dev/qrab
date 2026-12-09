#!/usr/bin/env bash
# Record scanner, database, SBOM and vulnerability evidence for the exact
# manager and operator images being considered for a release.
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: check-advisories.sh --manager REPO@sha256:DIGEST
                           --operator REPO@sha256:DIGEST --out NEW_DIRECTORY

Requires Syft, Grype, Python 3 and a current Grype database download.
Images may be prefixed with docker: to read them from a local Docker daemon.
The command fails if a Debian package in either image has an available fix.
USAGE
}

manager=
operator=
out=
while (($#)); do
    case "$1" in
        --manager) manager=${2:?manager reference required} ;;
        --operator) operator=${2:?operator reference required} ;;
        --out) out=${2:?output directory required} ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift 2
done
[[ -n "$manager" && -n "$operator" && -n "$out" ]] || { usage >&2; exit 2; }
for image in "$manager" "$operator"; do
    [[ "$image" =~ ^(docker:)?[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$ ]] || {
        echo 'Every image must be referenced by its OCI manifest digest' >&2
        exit 2
    }
done
for command in syft grype python3 sha256sum; do command -v "$command" >/dev/null; done
if [[ -e "$out" ]]; then
    echo 'Use a new output directory for each scan' >&2
    exit 2
fi
mkdir -m 0700 -- "$out"
syft version -o json > "$out/syft-version.json"
grype version -o json > "$out/grype-version.json"
grype db update > "$out/database-update.log" 2>&1
grype db status -o json > "$out/database.json"
database_path=$(python3 - "$out/database.json" <<'PY'
import json, sys
metadata = json.load(open(sys.argv[1], encoding='utf-8'))
if not metadata.get('valid'):
    raise SystemExit('Grype database is unavailable or invalid')
print(metadata['path'])
PY
)
sha256sum "$database_path" > "$out/database-file.sha256"
printf '%s\n' "$manager" > "$out/manager.ref"
printf '%s\n' "$operator" > "$out/operator.ref"
for component in manager operator; do
    if [[ "$component" == manager ]]; then image=$manager; else image=$operator; fi
    syft "$image" -o "syft-json=$out/$component.sbom.json" > "$out/$component.syft.log" 2>&1
    GRYPE_DB_AUTO_UPDATE=false grype "sbom:$out/$component.sbom.json" -o json > "$out/$component.grype.json"
done
python3 "$(dirname "$0")/summarize-advisories.py" "$out"
(
    cd "$out"
    sha256sum manager.ref operator.ref syft-version.json grype-version.json database.json \
        manager.sbom.json operator.sbom.json manager.grype.json operator.grype.json summary.json \
        database-file.sha256 \
        > SHA256SUMS
)
python3 - "$out/summary.json" <<'PY'
import json, sys
summary = json.load(open(sys.argv[1], encoding='utf-8'))
for component, result in summary['images'].items():
    print(f"{component}: {result['fixed_debian_count']} fixable Debian matches, "
          f"{result['other_match_count']} other matches, "
          f"{result['guest_kernel_match_count']} embedded guest kernel matches")
if summary['fixable_debian']:
    raise SystemExit('Fixable Debian packages remain in a release image; review the recorded matches')
PY
