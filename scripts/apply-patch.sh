#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 /path/to/xous-core" >&2
    exit 2
fi

XOUS_CORE="$1"
PATCH_FILE="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)/firmware/presence-vault.patch"

if [ ! -f "$XOUS_CORE/apps-dabao/dabao-console/Cargo.toml" ]; then
    echo "error: $XOUS_CORE is not an xous-core checkout" >&2
    exit 1
fi

git -C "$XOUS_CORE" apply --check "$PATCH_FILE"
git -C "$XOUS_CORE" apply "$PATCH_FILE"
echo "applied Presence Vault patch to $XOUS_CORE"
