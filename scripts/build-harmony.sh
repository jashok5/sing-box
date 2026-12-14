#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
SDK_DIR="${DEVECO_SDK_HOME:-/Applications/DevEco-Studio.app/Contents/sdk}"
NATIVE_DIR="${OHOS_NATIVE_HOME:-$SDK_DIR/default/openharmony/native}"
OUTPUT="${HARMONY_OUTPUT:-build/harmony/arm64-v8a/libbox.so}"
fail() { echo "$*" >&2; exit 1; }
[[ -x "$NATIVE_DIR/llvm/bin/aarch64-unknown-linux-ohos-clang" ]] || fail "Missing HarmonyOS native SDK: set OHOS_NATIVE_HOME."
NATIVE_DIR="$(cd "$NATIVE_DIR" && pwd)"
BUILD_DIR="$ROOT_DIR/build/harmony"
mkdir -p "$BUILD_DIR"
# Keep the copied Go toolchain out of the root module's package scan.
if [[ ! -f "$BUILD_DIR/go.mod" ]]; then
  printf '%s\n' 'module sing-box-harmony-build' > "$BUILD_DIR/go.mod"
fi
# 复制并修补固定版本的官方 Go，不修改系统工具链。
export GOTOOLCHAIN="go${HARMONY_GO_VERSION:-1.27.5}"
BASE_GOROOT="$(GOOS= GOARCH= go env GOROOT)"
TOOLCHAIN="$BUILD_DIR/toolchain/$GOTOOLCHAIN-arm64"
PATCH="$ROOT_DIR/scripts/harmony/patches/go-arm64.patch"
if [[ ! -f "$TOOLCHAIN/.sing-box-patch" ]] || ! cmp -s "$PATCH" "$TOOLCHAIN/.sing-box-patch"; then
  [[ ! -e "$TOOLCHAIN" && ! -e "$TOOLCHAIN.tmp" ]] || fail "Stale toolchain: remove $TOOLCHAIN and $TOOLCHAIN.tmp before rebuilding."
  mkdir -p "$(dirname "$TOOLCHAIN")"
  cp -R "$BASE_GOROOT" "$TOOLCHAIN.tmp"
  chmod -R u+w "$TOOLCHAIN.tmp"
  patch --batch --fuzz=0 -p1 -d "$TOOLCHAIN.tmp" < "$PATCH"
  cp "$PATCH" "$TOOLCHAIN.tmp/.sing-box-patch"
  mv "$TOOLCHAIN.tmp" "$TOOLCHAIN"
fi
export GOROOT="$TOOLCHAIN" GOTOOLCHAIN=local
GO_BIN="$GOROOT/bin/go"
export GOOS=linux GOARCH=arm64 CGO_ENABLED=1
export CC="$NATIVE_DIR/llvm/bin/aarch64-unknown-linux-ohos-clang"
export CXX="$NATIVE_DIR/llvm/bin/aarch64-unknown-linux-ohos-clang++"
export CGO_CFLAGS="${CGO_CFLAGS:-} -O2 -ftls-model=global-dynamic"
python3 "$ROOT_DIR/scripts/prepare-harmony.py" "$GO_BIN"
mkdir -p "$(dirname "$OUTPUT")"
OUTPUT="$(cd "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")"
STAGE="$BUILD_DIR/source"
cat > "$STAGE/exports.map" <<'MAP'
{ global: SBVersion; SBFree; SBCheck; SBStart; SBStop; SBStats; SBUpdateNetwork; SBReload; SBSelectOutbound; SBSetClashMode; SBURLTest; SBResetNetwork; SBGetSnapshot; SBSubscribe; SBNextEvent; SBUnsubscribe; SBStartAsync; SBCompleteTun; SBCancelStart; SBGetStartStatus; SBGetTunRequest; local: *; };
MAP
TAGS="${HARMONY_TAGS:-with_gvisor,with_quic,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_shadowsocksr}"
VERSION="${HARMONY_VERSION:-$(git describe --tags --always)}"
cd "$STAGE"
"$GO_BIN" build -mod=readonly -trimpath -buildmode=c-shared -tags "$TAGS" \
  -ldflags "-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=$VERSION -linkmode external -extldflags '-Wl,--version-script=$STAGE/exports.map -Wl,-z,lazy -Wl,-soname,libbox.so'" \
  -o "$OUTPUT" ./experimental/libbox/harmony
"$NATIVE_DIR/llvm/bin/llvm-readelf" -h -l "$OUTPUT" > "$STAGE/elf.txt"
"$NATIVE_DIR/llvm/bin/llvm-readelf" -r "$OUTPUT" > "$STAGE/relocations.txt"
grep -q 'AArch64' "$STAGE/elf.txt" || fail "Output is not AArch64."
grep -q 'TLS' "$STAGE/elf.txt" || fail "Output has no TLS segment."
grep -q 'R_AARCH64_TLSDESC' "$STAGE/relocations.txt" || fail "Output has no TLSDESC relocations."
if grep -q 'R_AARCH64_TLS_TPREL' "$STAGE/relocations.txt"; then
  fail "Unsupported initial-exec TLS relocation."
fi
echo "HarmonyOS arm64 library and header built: $OUTPUT (${OUTPUT%.so}.h)"
