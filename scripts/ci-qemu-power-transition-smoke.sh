#!/usr/bin/env bash
# End-to-end QEMU hardware reboot + ACPI S5 power-off gate.
#
# Runs QEMU WITHOUT `-no-reboot` and WITHOUT `-no-shutdown`, attached to a real
# GPT + HxFS v7 NVMe namespace (matching `make run-release`):
#   1. Boot #1 -> interactive `hsh` -> type `reboot` -> verify HxFS checkpoint
#      flush + hardware reset -> verify OVMF reboots into Boot #2 cleanly.
#   2. Boot #2 -> interactive `hsh` -> type `poweroff` -> verify HxFS checkpoint
#      flush + `_PTS(5)` + ACPI S5 soft-off -> verify QEMU exits 0 on its own.
set -euo pipefail

profile="${1:-release}"
cpus="${2:-2}"
timeout_seconds="${3:-240}"
artifact_dir="${ARTIFACT_DIR:-ci-artifacts}"
mkdir -p "$artifact_dir" build
log="$artifact_dir/qemu-power-transition-${profile}-smp${cpus}.log"
qmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/huesos-power-qmp.XXXXXX")"
qmp_socket="$qmp_dir/monitor.sock"
nvme_img="$qmp_dir/nvme.img"
rm -f "$log"
qemu_pid=""

emit_fail() {
    local reason="$1"
    printf '::error::ci-qemu-power-transition: %s (profile=%s smp=%s)\n' "$reason" "$profile" "$cpus"
    if [[ -f "$log" ]]; then
        tail -n 45 "$log" | while IFS= read -r line; do
            printf '::error::serial| %s\n' "$line"
        done
    fi
    exit 1
}

cleanup() {
    if [[ -n "$qemu_pid" ]] && kill -0 "$qemu_pid" 2>/dev/null; then
        kill -TERM "$qemu_pid" 2>/dev/null || true
        wait "$qemu_pid" 2>/dev/null || true
    fi
    rm -rf "$qmp_dir"
    echo "init_args=foo" > build/cmdline.txt
}
trap cleanup EXIT

echo "log=verbose" > build/cmdline.txt

case "$profile" in
    debug) CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso PROFILE=debug ;;
    release) CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" make iso-release ;;
    *) echo "unsupported profile: $profile" >&2; exit 2 ;;
esac

HUESOS_NVME_FORCE=1 bash scripts/mknvme-image.sh 96M "$nvme_img"

qemu-system-x86_64 \
    -machine q35 -cpu qemu64 -smp "$cpus" -m 512M \
    -bios third_party/ovmf/OVMF.fd \
    -boot order=d \
    -cdrom build/huesos.iso \
    -drive "id=nvme0,if=none,format=raw,file=$nvme_img" \
    -device "nvme,serial=huesosnvme,drive=nvme0" \
    -net none -display none -serial "file:$log" \
    -qmp "unix:$qmp_socket,server=on,wait=off" &
qemu_pid=$!

set +e
py_err="$(python3 - "$qmp_socket" "$log" "$timeout_seconds" 2>&1 <<'PY'
import json
import socket
import sys
import time

qmp_path, serial_path, timeout_text = sys.argv[1:]
deadline = time.monotonic() + float(timeout_text)


def read_serial():
    try:
        with open(serial_path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def wait_serial_count(marker, min_count):
    while time.monotonic() < deadline:
        contents = read_serial()
        if "KERNEL PANIC" in contents or "[hxfs] PANIC" in contents or "[hsh] PANIC" in contents:
            raise SystemExit(f"panic observed while waiting for {min_count}x {marker!r}")
        if contents.count(marker) >= min_count:
            return contents
        time.sleep(0.15)
    raise SystemExit(f"timed out waiting for {min_count}x {marker!r}")


while time.monotonic() < deadline:
    try:
        qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        qmp.settimeout(5.0)
        qmp.connect(qmp_path)
        break
    except OSError:
        try:
            qmp.close()
        except Exception:
            pass
        time.sleep(0.1)
else:
    raise SystemExit("timed out waiting for QEMU QMP socket")

stream = qmp.makefile("rwb", buffering=0)
greeting = json.loads(stream.readline())
if "QMP" not in greeting:
    raise SystemExit(f"invalid QMP greeting: {greeting!r}")

req_seq = 0


def qmp_cmd(name, arguments=None):
    global req_seq
    req_seq += 1
    req_id = f"req-{req_seq}"
    payload = {"execute": name, "id": req_id}
    if arguments is not None:
        payload["arguments"] = arguments
    stream.write(json.dumps(payload).encode() + b"\r\n")
    while True:
        line = stream.readline()
        if not line:
            return None
        msg = json.loads(line)
        if msg.get("id") == req_id:
            if "error" in msg:
                raise SystemExit(f"QMP {name} failed: {msg['error']}")
            return msg.get("return")


QCODE_MAP = {
    " ": "spc",
    "-": "minus",
    "/": "slash",
    ".": "dot",
    "_": "minus",
    "\n": "ret",
}


def send_line(text):
    for ch in text:
        qcode = QCODE_MAP.get(ch, ch)
        qmp_cmd(
            "input-send-event",
            {
                "events": [
                    {
                        "type": "key",
                        "data": {"down": True, "key": {"type": "qcode", "data": qcode}},
                    }
                ]
            },
        )
        time.sleep(0.05)
        qmp_cmd(
            "input-send-event",
            {
                "events": [
                    {
                        "type": "key",
                        "data": {"down": False, "key": {"type": "qcode", "data": qcode}},
                    }
                ]
            },
        )
        time.sleep(0.05)


qmp_cmd("qmp_capabilities")

# 1. Wait for Boot #1 interactive shell + HxFS package probe + ACPI init.
wait_serial_count("[init] service launch complete; parking as init supervisor", 1)
wait_serial_count("[driver-manager] package-resolve-ok", 1)
wait_serial_count("[driver-manager] ACPI namespace initialized", 1)
wait_serial_count("[hsh] interactive prompt ready", 1)
time.sleep(0.5)

# 2. Type `reboot` in hsh and verify full reboot into Boot #2.
send_line("reboot\n")
wait_serial_count("[init] terminal requested system reboot", 1)
wait_serial_count("[driver-manager] HxFS checkpoint flushed before power transition", 1)
wait_serial_count("[shutdown] all CPUs halted; triggering hardware reset", 1)

wait_serial_count("[init] service launch complete; parking as init supervisor", 2)
wait_serial_count("[driver-manager] package-resolve-ok", 2)
wait_serial_count("[driver-manager] ACPI namespace initialized", 2)
wait_serial_count("[hsh] interactive prompt ready", 2)
time.sleep(0.5)

# 3. Type `poweroff` in Boot #2 hsh and let QEMU exit naturally via ACPI S5.
try:
    send_line("poweroff\n")
except (ConnectionResetError, BrokenPipeError):
    # The guest can complete the whole orderly poweroff (checkpoint,
    # quiesce, S5) between the \n key-down and key-up events, exiting
    # QEMU while keystrokes are still in flight. That natural exit is
    # the success case; the shell side verifies the QEMU process
    # really exited, and the serial gates still require every marker
    # up to "[shutdown] all CPUs halted; entering ACPI S5 power-off",
    # so a QEMU death for any other reason still fails the job.
    pass
wait_serial_count("[init] terminal requested orderly shutdown", 1)
qmp.close()
PY
)"
py_rc=$?
set -e

if [[ "$py_rc" != "0" ]]; then
    emit_fail "QMP driver failed: ${py_err//$'\n'/ | }"
fi

# Wait up to 30s for QEMU to exit naturally on ACPI S5 soft-off (no kill/quit).
exited=0
for _ in $(seq 1 150); do
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        exited=1
        break
    fi
    sleep 0.2
done

if [[ "$exited" != "1" ]]; then
    emit_fail "QEMU did not power off naturally after 'poweroff' command"
fi

set +e
wait "$qemu_pid"
qemu_rc=$?
qemu_pid=""
set -e

if [[ "$qemu_rc" != "0" ]]; then
    emit_fail "QEMU exited with non-zero status $qemu_rc on ACPI S5 poweroff"
fi

if grep -Fq 'KERNEL PANIC' "$log" || grep -Fq '[hxfs] PANIC' "$log"; then
    emit_fail "panic marker detected during power transition smoke"
fi

for marker in \
    "[init] terminal requested system reboot" \
    "[shutdown] all CPUs halted; triggering hardware reset" \
    "[init] terminal requested orderly shutdown" \
    "[init] driver-manager quiesced (s5=true" \
    "[shutdown] all CPUs halted; entering ACPI S5 power-off"
do
    if ! grep -Fq "$marker" "$log"; then
        emit_fail "missing expected power-transition marker: $marker"
    fi
done

flushes="$(grep -Fc '[driver-manager] HxFS checkpoint flushed before power transition' "$log" || true)"
if (( flushes < 2 )); then
    emit_fail "expected >= 2 HxFS checkpoint flushes (reboot + poweroff), got $flushes"
fi

echo "QEMU hardware reboot + ACPI S5 poweroff smoke OK (SMP${cpus}); log: $log"
