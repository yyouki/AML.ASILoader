#!/usr/bin/env sh
set -eu

# Pin the AML headers to a known revision so builds do not silently drift.
AML_REPOSITORY="https://github.com/RusJJ/AndroidModLoader.git"
AML_COMMIT="89abad3c51eb0a8031ac358ff3bce2c38c18ff9c"
AML_DIR="${AML_SDK_DIR:-external/AndroidModLoader}"

if [ -f "$AML_DIR/template_of_mod/mod/amlmod.h" ]; then
    current_commit=$(git -C "$AML_DIR" rev-parse HEAD 2>/dev/null || true)
    if [ "$current_commit" = "$AML_COMMIT" ]; then
        echo "AML SDK is already present at $AML_COMMIT"
        exit 0
    fi
    echo "AML SDK exists at a different revision: $AML_DIR" >&2
    echo "Remove it manually or set AML_SDK_DIR to a clean destination." >&2
    exit 1
fi

if [ -e "$AML_DIR" ]; then
    echo "Destination exists but is not a valid AML SDK checkout: $AML_DIR" >&2
    exit 1
fi

mkdir -p "$(dirname "$AML_DIR")"
git clone --filter=blob:none "$AML_REPOSITORY" "$AML_DIR"
git -C "$AML_DIR" checkout --detach "$AML_COMMIT"

echo "Fetched AML SDK revision $AML_COMMIT into $AML_DIR"
