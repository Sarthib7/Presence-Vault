#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 /path/to/xous-core" >&2
    exit 2
fi

export PATH="$HOME/.cargo/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.95.0}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

cd "$1"
cargo xtask dabao dabao-console --no-timestamp --kernel-feature debug-proc
