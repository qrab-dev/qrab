#!/usr/bin/env bash
# Test the runtime gate's package selection without invoking the Rust compiler.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bin"

cat > "$scratch/bin/cargo" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
# Explicit feature checks do not come from the package inventory.
if [[ "$1" == clippy && " $* " == *' --features '* ]]; then
    exit 0
fi
printf '%s\n' "$*" >> "$QRAB_RUNTIME_CALLS"
if [[ "$1" != metadata ]]; then
    exit 0
fi
case "$QRAB_RUNTIME_FIXTURE" in
    unavailable) exit 27 ;;
    malformed) printf 'invalid JSON\n' ;;
    empty) printf '{"packages":[]}\n' ;;
    without_defaults)
        printf '{"packages":[{"name":"core","features":{}}]}\n'
        ;;
    selected)
        printf '%s\n' '{"packages":[{"name":"core","features":{}},{"name":"opt-in","features":{"default":["capability"]}}]}'
        ;;
esac
MOCK
chmod +x "$scratch/bin/cargo"

run_gate() {
    local fixture="$1"
    shift
    : > "$scratch/calls"
    PATH="$scratch/bin:$PATH" QRAB_RUNTIME_FIXTURE="$fixture" \
        QRAB_RUNTIME_CALLS="$scratch/calls" \
        bash "$repo/contrib/check-runtime.sh" "$@"
}

for fixture in unavailable malformed empty; do
    if run_gate "$fixture" packages > "$scratch/failure" 2>&1; then
        printf 'The package gate accepted the %s Cargo metadata fixture.\n' "$fixture" >&2
        exit 1
    fi
    diff -u <(printf '%s\n' 'metadata --locked --no-deps --format-version 1') "$scratch/calls"
done

run_gate selected packages clippy
diff -u - "$scratch/calls" <<'EXPECTED'
metadata --locked --no-deps --format-version 1
check --locked -p core --all-targets
check --locked -p opt-in --all-targets
clippy --locked --workspace --all-targets --no-deps -- -D warnings
clippy --locked -p opt-in --no-default-features --all-targets --no-deps -- -D warnings
EXPECTED

run_gate without_defaults clippy
diff -u - "$scratch/calls" <<'EXPECTED'
metadata --locked --no-deps --format-version 1
clippy --locked --workspace --all-targets --no-deps -- -D warnings
EXPECTED

printf 'PASS runtime package inventory and feature selection\n'
