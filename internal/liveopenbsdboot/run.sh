#!/usr/bin/env bash
# Phase-3 live OpenBSD boot under QEMU+EDK2, past the boot> prompt. amd64-only.
#
# One UEFI session, no reboot, no keyboard input:
#   tamago probe: DHCP -> OCI fetch (SHA-256) -> PublishBlockIO ->
#   ConnectController -> LoadImage/StartImage(OpenBSD BOOTX64.EFI) ->
#   efiboot reads hd0a:/etc/boot.conf ("set tty com0", "boot /bsd") from the
#   FFS2 root of the A6 slice -> kernel banner on the serial console.
#
# Pipeline:
#   1. Fetch OpenBSD release files (BOOTX64 miniroot, bsd.rd or bsd) from
#      the CDN, verify each against the release SHA256 file.
#   2. Build the disk with internal/liveopenbsdboot/mkdisk (MBR + the
#      miniroot's ESP + A6 slice: disklabel + FFS2 root with /bsd and
#      /etc/boot.conf).
#   3. Push it to ttl.sh with livefreebsdboot/pushfreebsd (content-agnostic).
#   4. Build the probe with -X main.openbsdBootTargetRef=<ref>, link with pectl.
#   5. Boot qemu-system-x86_64 + OVMF + virtio-net; capture serial to a log.
#   6. Assert the gates, INCLUDING the kernel banner. No soft "bonus".
#
# Environment overrides:
#   OPENBSD_LIVE_ASSETS:  download cache (default ~/.cache/cloudboot-openbsd)
#   OPENBSD_LIVE_VERSION: release (default 8.0)
#   OPENBSD_LIVE_KERNEL:  bsd.rd (default; banner "(RAMDISK_CD)" + installer
#                         prompt) or bsd (GENERIC; banner only, then no root)
#   PECTL_DIR:            go-coff/pectl checkout (default ../../go-coff/pectl)
#   TAMAGO:               tamago-go toolchain root
#   CLOUDBOOT_OVMF_AMD64_CODE / _VARS: EDK2 .fd paths.
#   OPENBSD_LIVE_TIMEOUT: per-run wall-clock cap seconds (default 300)
#   OPENBSD_LIVE_LOG:     where to keep the serial log (default $WORK/qemu.log)
set -euo pipefail

ARCH="${1:-}"
if [[ "$ARCH" != "amd64" ]]; then
    echo "usage: $0 amd64  (amd64-only)" >&2
    exit 2
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TIMEOUT_SECONDS="${OPENBSD_LIVE_TIMEOUT:-300}"
VER="${OPENBSD_LIVE_VERSION:-8.0}"
VERNODOT="${VER//./}"
KERNEL_NAME="${OPENBSD_LIVE_KERNEL:-bsd.rd}"
ASSETS="${OPENBSD_LIVE_ASSETS:-$HOME/.cache/cloudboot-openbsd}"
CDN="https://cdn.openbsd.org/pub/OpenBSD/$VER/amd64"
mkdir -p "$ASSETS/$VER"

sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

fetch_verified() {
    local name="$1" want got
    if [[ ! -s "$ASSETS/$VER/SHA256" ]]; then
        curl -fsSL -o "$ASSETS/$VER/SHA256" "$CDN/SHA256"
    fi
    want="$(grep -E "^SHA256 \\($name\\) = " "$ASSETS/$VER/SHA256" | sed -e 's/.*= //')"
    [[ -n "$want" ]] || { echo "[live-openbsdboot] $name not in release SHA256" >&2; exit 1; }
    if [[ -f "$ASSETS/$VER/$name" ]]; then
        got="$(sha256_of "$ASSETS/$VER/$name")"
        [[ "$got" == "$want" ]] && return 0
    fi
    echo "[live-openbsdboot:$ARCH] downloading $name" >&2
    curl -fsSL -o "$ASSETS/$VER/$name" "$CDN/$name"
    got="$(sha256_of "$ASSETS/$VER/$name")"
    [[ "$got" == "$want" ]] || { echo "[live-openbsdboot] SHA-256 mismatch for $name: got $got want $want" >&2; exit 1; }
}

fetch_verified "miniroot$VERNODOT.img"
fetch_verified "$KERNEL_NAME"

WORK="$(mktemp -d "$HOME/Documents/VCS/GIT/localhost/cloudboot-openbsd-live-XXXXXX")"
trap 'if [[ "${OPENBSD_LIVE_KEEPRUN:-0}" != "1" ]]; then rm -rf "$WORK"; else echo "[KEEP] work dir: $WORK" >&2; fi' EXIT

# 2) Build the disk.
IMG_PATH="$WORK/disk.img"
(cd "$REPO_DIR" && GOWORK=off go run ./internal/liveopenbsdboot/mkdisk \
    -miniroot "$ASSETS/$VER/miniroot$VERNODOT.img" \
    -kernel "$ASSETS/$VER/$KERNEL_NAME" -out "$IMG_PATH") >&2
echo "[live-openbsdboot:$ARCH] disk image ready: $IMG_PATH ($(stat -f %z "$IMG_PATH" 2>/dev/null || stat -c %s "$IMG_PATH") bytes)" >&2

# OVMF firmware
EFI_NAME="BOOTX64-OPENBSDBOOT.EFI"
QEMU_BIN="qemu-system-x86_64"
if [[ -f "/opt/homebrew/share/qemu/edk2-x86_64-code.fd" ]]; then
    FW_CODE_DEFAULT="/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
    FW_VARS_DEFAULT="/opt/homebrew/share/qemu/edk2-i386-vars.fd"
else
    FW_CODE_DEFAULT="$HOME/.pkgx/qemu.org/v9.2.0/share/qemu/edk2-x86_64-code.fd"
    FW_VARS_DEFAULT="$HOME/.pkgx/qemu.org/v9.2.0/share/qemu/edk2-i386-vars.fd"
fi
FW_CODE="${CLOUDBOOT_OVMF_AMD64_CODE:-$FW_CODE_DEFAULT}"
FW_VARS="${CLOUDBOOT_OVMF_AMD64_VARS:-$FW_VARS_DEFAULT}"
[[ -f "$FW_CODE" ]] || { echo "missing OVMF at $FW_CODE (set CLOUDBOOT_OVMF_AMD64_CODE)" >&2; exit 1; }
[[ -f "$FW_VARS" ]] || { echo "missing OVMF vars at $FW_VARS (set CLOUDBOOT_OVMF_AMD64_VARS)" >&2; exit 1; }

# 3) Push image to ttl.sh.
RAND="$(dd if=/dev/urandom bs=64 count=1 2>/dev/null | LC_ALL=C tr -dc 'a-z0-9' | cut -c1-8)"
OCI_REF="ttl.sh/cloudboot-openbsd-${RAND}:24h"
echo "[live-openbsdboot:$ARCH] publishing $IMG_PATH to $OCI_REF" >&2
(cd "$REPO_DIR/internal/livefreebsdboot/pushfreebsd" && \
    GOWORK=off go run . -mbr -src "$IMG_PATH" -dst "$OCI_REF") >&2

# 4) Build the probe EFI with the OCI ref baked in.
TAMAGO="${TAMAGO:-$REPO_DIR/../tamago-pie}"
PECTL_DIR="${PECTL_DIR:-$REPO_DIR/../../go-coff/pectl}"
GOWORK=off GOOS=tamago GOOSPKG=github.com/usbarmory/tamago GOARCH=amd64 CGO_ENABLED=0 \
    "$TAMAGO/bin/go" build \
    -tags linkcpuinit,linkramstart,phase2_pcienum,phase2_snpenum,phase2_blkprintk,phase3_oci_openbsd_boot \
    -trimpath -buildmode=pie \
    -ldflags "-E cpuinit -X main.openbsdBootTargetRef=$OCI_REF" \
    -o "$WORK/app_amd64_openbsdboot.elf" "$REPO_DIR"
(cd "$PECTL_DIR" && \
    GOWORK=off go run . link-pie -o "$WORK/$EFI_NAME" "$WORK/app_amd64_openbsdboot.elf") >&2

# 5) ESP image carrying the probe, then boot QEMU.
ESP="$WORK/esp.img"
dd if=/dev/zero of="$ESP" bs=1048576 count=16 status=none
mformat -i "$ESP" ::
mmd -i "$ESP" ::/EFI ::/EFI/BOOT
mcopy -i "$ESP" "$WORK/$EFI_NAME" "::/EFI/BOOT/BOOTX64.EFI"
cat > "$WORK/startup.nsh" <<EOF
@echo -off
fs0:
\\EFI\\BOOT\\BOOTX64.EFI
EOF
mcopy -i "$ESP" "$WORK/startup.nsh" "::/startup.nsh"

cp "$FW_VARS" "$WORK/vars.fd"
QEMU_ARGS=(
    -machine q35 -cpu max -m 4096
    -display none -no-reboot
    -drive "if=pflash,format=raw,readonly=on,file=$FW_CODE"
    -drive "if=pflash,format=raw,file=$WORK/vars.fd"
    -drive "file=$ESP,format=raw,if=none,id=esp,media=disk"
    -device "ide-hd,drive=esp"
    -netdev "user,id=n0"
    -device "virtio-net-pci,netdev=n0,bus=pcie.0,addr=03.0,disable-legacy=on,disable-modern=off"
    -chardev "stdio,id=char0,mux=off,signal=off"
    -serial "chardev:char0"
)

LOG="${OPENBSD_LIVE_LOG:-$WORK/qemu.log}"
echo "[live-openbsdboot:$ARCH] launching $QEMU_BIN (timeout ${TIMEOUT_SECONDS}s), log $LOG" >&2
START_NS="$(date +%s)"
"$QEMU_BIN" "${QEMU_ARGS[@]}" >"$LOG" 2>&1 </dev/null &
QPID=$!
( sleep "$TIMEOUT_SECONDS" && kill -TERM "$QPID" 2>/dev/null && sleep 1 && kill -KILL "$QPID" 2>/dev/null ) &
KILLER=$!
# Stop as soon as the success marker shows up; otherwise run to the timeout.
if [[ "$KERNEL_NAME" == "bsd.rd" ]]; then DONE_RE="installation program"; else DONE_RE="OpenBSD $VER \\(GENERIC"; fi
while kill -0 "$QPID" 2>/dev/null; do
    if grep -aqE "$DONE_RE" "$LOG"; then kill -TERM "$QPID" 2>/dev/null || true; break; fi
    sleep 1
done
wait "$QPID" 2>/dev/null || true
kill "$KILLER" 2>/dev/null || true
ELAPSED=$(( $(date +%s) - START_NS ))

# 6) Gates. The kernel banner is a hard gate.
PASS=1
MISSING=()
check_gate() {
    if ! grep -aqE "$1" "$LOG"; then PASS=0; MISSING+=("$2"); fi
}
check_gate "phase3-oci-openbsd-boot: lease acquired"                  "lease acquired"
check_gate "phase3-oci-openbsd-boot: streamed .*SHA-256 verified OK"  "image streamed + verified"
check_gate "phase3-oci-openbsd-boot: streamed image header OK"        "image header OK"
check_gate "phase3-oci-openbsd-boot: PublishBlockIO OK"               "PublishBlockIO"
check_gate "phase3-oci-openbsd-boot: ConnectController OK"            "ConnectController"
check_gate "phase3-oci-openbsd-boot: matching SFS child handle"       "SFS-parent filter"
check_gate "phase3-oci-openbsd-boot: OPENBSD-BOOT CHAIN COMPLETE"     "chain complete"
check_gate ">> OpenBSD/amd64 BOOTX64"                                 "efiboot banner"
check_gate "booting hd0a:/bsd"                                        "autoboot of /bsd from boot.conf"
check_gate "OpenBSD $VER \\("                                         "kernel banner"
if [[ "$KERNEL_NAME" == "bsd.rd" ]]; then
    check_gate "OpenBSD $VER \\(RAMDISK_CD\\)"                        "RAMDISK_CD kernel banner"
    check_gate "Welcome to the OpenBSD/amd64 $VER installation program" "installer prompt"
fi

if [[ "$PASS" -eq 1 ]]; then
    echo "[live-openbsdboot:$ARCH] PASS ($KERNEL_NAME reached the kernel, no keyboard input) wall=${ELAPSED}s ref=$OCI_REF"
    grep -aE "OpenBSD $VER|installation program" "$LOG" || true
    exit 0
fi

echo "[live-openbsdboot:$ARCH] FAIL, missing gate(s): ${MISSING[*]} after ${ELAPSED}s" >&2
tail -50 "$LOG" >&2 || true
exit 1
