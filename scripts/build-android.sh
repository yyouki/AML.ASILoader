#!/usr/bin/env sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

AML_SDK_DIR="${AML_SDK_DIR:-$ROOT_DIR/external/AndroidModLoader}"
case "$AML_SDK_DIR" in
    /*) ;;
    *) AML_SDK_DIR="$ROOT_DIR/$AML_SDK_DIR" ;;
esac

if [ ! -f "$AML_SDK_DIR/template_of_mod/mod/amlmod.h" ]; then
    AML_SDK_DIR="$AML_SDK_DIR" ./scripts/bootstrap-aml-sdk.sh
fi

if [ -n "${ANDROID_NDK_HOME:-}" ]; then
    NDK_BUILD="$ANDROID_NDK_HOME/ndk-build"
elif [ -n "${ANDROID_NDK_ROOT:-}" ]; then
    NDK_BUILD="$ANDROID_NDK_ROOT/ndk-build"
else
    NDK_BUILD=""
fi

if [ -z "$NDK_BUILD" ] || [ ! -x "$NDK_BUILD" ]; then
    if [ -n "${ANDROID_HOME:-}" ] && [ -x "$ANDROID_HOME/ndk-bundle/ndk-build" ]; then
        NDK_BUILD="$ANDROID_HOME/ndk-bundle/ndk-build"
    elif [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
        # Use the newest installed side-by-side NDK directory.
        NDK_VERSION=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)
        NDK_BUILD="$NDK_VERSION/ndk-build"
    fi
fi

if [ -z "$NDK_BUILD" ] || [ ! -x "$NDK_BUILD" ]; then
    echo "Android NDK ndk-build was not found. Set ANDROID_NDK_HOME or ANDROID_HOME." >&2
    exit 1
fi

"$NDK_BUILD" \
    NDK_PROJECT_PATH="$ROOT_DIR" \
    APP_BUILD_SCRIPT="$ROOT_DIR/Android.mk" \
    NDK_APPLICATION_MK="$ROOT_DIR/Application.mk" \
    AML_SDK_ROOT="$AML_SDK_DIR/template_of_mod" \
    V=1

# Verify the exact public plugin filenames for both supported Android ABIs.
for ABI in armeabi-v7a arm64-v8a; do
    case "$ABI" in
        armeabi-v7a) EXPECTED_SO="libAsiLoader.so" ;;
        arm64-v8a) EXPECTED_SO="libAsiLoader64.so" ;;
    esac

    if [ ! -f "$ROOT_DIR/libs/$ABI/$EXPECTED_SO" ]; then
        echo "Expected plugin output not found: libs/$ABI/$EXPECTED_SO" >&2
        exit 1
    fi
done
