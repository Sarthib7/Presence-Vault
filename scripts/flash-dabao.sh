#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 /path/to/xous-core" >&2
    exit 2
fi

XOUS_CORE="$1"
RELEASE="$XOUS_CORE/target/riscv32imac-unknown-xous-elf/release"
VOLUME="${PV_UF2_VOLUME:-/Volumes/BAOCHIP}"

if [ ! -d "$VOLUME" ]; then
    echo "error: $VOLUME is not mounted" >&2
    echo "hold PROG while plugging in Dabao, then retry" >&2
    exit 1
fi

for image in loader.uf2 xous.uf2 apps.uf2; do
    if [ ! -f "$RELEASE/$image" ]; then
        echo "error: missing $RELEASE/$image" >&2
        exit 1
    fi
done

cp "$RELEASE/loader.uf2" "$VOLUME/loader.uf2"
cp "$RELEASE/xous.uf2" "$VOLUME/xous.uf2"
cp "$RELEASE/apps.uf2" "$VOLUME/apps.uf2"
sync
printf 'copied loader.uf2, xous.uf2 and apps.uf2 to %s\n' "$VOLUME"
printf 'press PROG or reset the board to run the new image\n'
