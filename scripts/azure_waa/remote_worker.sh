#!/usr/bin/env bash
# Azure WAA shard worker for CompMaster (executed on each Ubuntu 24.04 Azure VM).
#
# Responsibilities:
#   1. Install/verify Docker + zstd/curl/jq/python3 and require nested KVM (/dev/kvm).
#   2. Point Docker storage at the 150 GB NVMe temp SSD (/mnt/waa/docker).
#   3. Download data_v3_golden.img.zst from the private blob using the runtime
#      read-only SAS URL and decompress it to /mnt/waa_storage/data.img.
#   4. Extract the official WAA /client from windowsarena/winarena:latest,
#      overlay the local run.py if provided, install the CompMaster adapter,
#      copy shard_<index>.json, and boot the winarena container (keep-alive).
#   5. Upload the CompMaster bundle into the Windows VM at C:\CompMaster and
#      start CompMaster's MCP server inside Windows via WAA's /setup endpoints.
#   6. Run official run.py --test_all_meta_path /client/shard_<index>.json
#      --agent_name compmaster --model <model> --max_steps <max_steps>.
#   7. On EXIT: remove the temp 0600 secrets file, stop/remove winarena.
#
# Secrets (WAA_IMAGE_SAS_URL, OPENCODE_API_KEY) are sourced from a 0600 file,
# never printed, never put in argv, and removed by the EXIT trap.

set -Eeuo pipefail
umask 077

CONTAINER_NAME="${WAA_CONTAINER_NAME:-winarena}"
IMAGE="${WAA_DOCKER_IMAGE:-windowsarena/winarena:latest}"
WORK_DIR="${WAA_WORK_DIR:-/mnt/waa}"
STORAGE_DIR="${WAA_STORAGE_DIR:-/mnt/waa_storage}"
MODEL="deepseek-v4.1-flash"
MAX_STEPS="25"
SHARD_INDEX=""
SHARD_FILE=""
COMPMASTER_TAR=""
SECRETS_FILE=""
OVERLAY_TAR=""
RESULT_NAME=""
RAM_SIZE="${RAM_SIZE:-12G}"
CPU_CORES="${CPU_CORES:-4}"
MIN_FREE_GB="${MIN_FREE_GB:-50}"

HELPER_HOST_PATH=""
RUN_STARTED=0

usage() {
    cat <<'EOF'
Usage: remote_worker.sh --shard-index N --shard-file PATH --compmaster-tar PATH \
                        --secrets-file PATH [--model NAME] [--max-steps N] \
                        [--result-name NAME] [--waa-overlay-tar PATH] \
                        [--work-dir DIR] [--storage-dir DIR] [--image IMAGE]

All runtime secrets come from the 0600 --secrets-file and are deleted on EXIT.
EOF
}

log() {
    printf '[remote_worker shard=%s] %s\n' "${SHARD_INDEX:-?}" "$*"
}

die() {
    printf '[remote_worker shard=%s] ERROR: %s\n' "${SHARD_INDEX:-?}" "$*" >&2
    exit 1
}

cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -n "${SECRETS_FILE:-}" && -f "${SECRETS_FILE}" ]]; then
        rm -f -- "$SECRETS_FILE"
    fi
    unset WAA_IMAGE_SAS_URL OPENCODE_API_KEY WAA_LLM_API_KEY CM_WAA_MCP_TOKEN REDACT_TOKEN 2>/dev/null || true
    if [[ "${RUN_STARTED}" == "1" ]]; then
        local d=()
        if [[ "$(id -u)" -eq 0 ]]; then
            d=(docker)
        else
            d=(sudo docker)
        fi
        "${d[@]}" stop -t 30 "$CONTAINER_NAME" >/dev/null 2>&1 \
            || "${d[@]}" kill "$CONTAINER_NAME" >/dev/null 2>&1 \
            || true
        "${d[@]}" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
    fi
    if [[ -n "${HELPER_HOST_PATH:-}" && -f "${HELPER_HOST_PATH}" ]]; then
        rm -f -- "$HELPER_HOST_PATH"
    fi
    exit "$rc"
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
    case "$1" in
        --shard-index) SHARD_INDEX="${2:?}"; shift 2 ;;
        --shard-file) SHARD_FILE="${2:?}"; shift 2 ;;
        --compmaster-tar) COMPMASTER_TAR="${2:?}"; shift 2 ;;
        --secrets-file) SECRETS_FILE="${2:?}"; shift 2 ;;
        --model) MODEL="${2:?}"; shift 2 ;;
        --max-steps) MAX_STEPS="${2:?}"; shift 2 ;;
        --result-name) RESULT_NAME="${2:?}"; shift 2 ;;
        --waa-overlay-tar) OVERLAY_TAR="${2:?}"; shift 2 ;;
        --work-dir) WORK_DIR="${2:?}"; shift 2 ;;
        --storage-dir) STORAGE_DIR="${2:?}"; shift 2 ;;
        --image) IMAGE="${2:?}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

[[ -n "$SHARD_INDEX" && "$SHARD_INDEX" =~ ^[0-9]+$ ]] || die "--shard-index (non-negative integer) is required"
[[ -n "$SHARD_FILE" && -f "$SHARD_FILE" ]] || die "--shard-file not found: ${SHARD_FILE:-<empty>}"
[[ -n "$COMPMASTER_TAR" && -f "$COMPMASTER_TAR" ]] || die "--compmaster-tar not found: ${COMPMASTER_TAR:-<empty>}"
[[ -n "$SECRETS_FILE" && -f "$SECRETS_FILE" ]] || die "--secrets-file not found"
[[ "$MAX_STEPS" =~ ^[0-9]+$ && "$MAX_STEPS" -gt 0 ]] || die "--max-steps must be a positive integer"
[[ -n "$RESULT_NAME" ]] || RESULT_NAME="results_shard_${SHARD_INDEX}"
if [[ -n "$OVERLAY_TAR" && ! -f "$OVERLAY_TAR" ]]; then
    die "--waa-overlay-tar not found: $OVERLAY_TAR"
fi

# ---------------------------------------------------------------------------
# Secrets: source silently, never print, keep file 0600 until EXIT trap.
# ---------------------------------------------------------------------------
chmod 600 "$SECRETS_FILE" 2>/dev/null || true
set -a
# shellcheck disable=SC1090
source "$SECRETS_FILE"
set +a
[[ -n "${WAA_IMAGE_SAS_URL:-}" ]] || die "WAA_IMAGE_SAS_URL missing from secrets file"
if [[ -z "${OPENCODE_API_KEY:-}" && -z "${WAA_LLM_API_KEY:-}" ]]; then
    die "OPENCODE_API_KEY missing from secrets file"
fi
if [[ -z "${OPENCODE_API_KEY:-}" ]]; then
    OPENCODE_API_KEY="$WAA_LLM_API_KEY"
fi
if [[ -z "${WAA_LLM_API_KEY:-}" ]]; then
    WAA_LLM_API_KEY="$OPENCODE_API_KEY"
fi
WAA_LLM_MODEL="$MODEL"
export OPENCODE_API_KEY WAA_LLM_API_KEY WAA_LLM_MODEL

# ---------------------------------------------------------------------------
# Privilege helper and basic host checks
# ---------------------------------------------------------------------------
run_root() {
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
    else
        sudo env DEBIAN_FRONTEND=noninteractive "$@"
    fi
}

if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || die "root or sudo is required"
    sudo -n true 2>/dev/null || die "passwordless sudo is required for $(id -un)"
fi

[[ -e /dev/kvm ]] || die "/dev/kvm is missing; Standard_E4ds_v4 nested virtualization is required"

mkdir -p "$WORK_DIR" "$STORAGE_DIR" 2>/dev/null || die "cannot create $WORK_DIR / $STORAGE_DIR"
WORK_DIR="$(cd "$WORK_DIR" && pwd -P)"
STORAGE_DIR="$(cd "$STORAGE_DIR" && pwd -P)"

GOLDEN_ZST="$STORAGE_DIR/data_v3_golden.img.zst"
GOLDEN_IMG="$STORAGE_DIR/data.img"

avail_kb="$(df -Pk "$WORK_DIR" | awk 'NR==2 {print $4}')"
avail_gb=$(( avail_kb / 1024 / 1024 ))
if [[ -s "$GOLDEN_IMG" ]]; then
    required_gb=5
else
    required_gb="$MIN_FREE_GB"
fi
log "NVMe storage: ${avail_gb} GB free at $WORK_DIR (golden storage: $STORAGE_DIR)"
if (( avail_gb < required_gb )); then
    die "insufficient free space at $WORK_DIR: ${avail_gb} GB < ${required_gb} GB"
fi

# ---------------------------------------------------------------------------
# Install prerequisites if missing (idempotent)
# ---------------------------------------------------------------------------
need_install=0
for c in docker zstd curl jq python3; do
    if ! command -v "$c" >/dev/null 2>&1; then
        need_install=1
    fi
done
if (( need_install == 1 )); then
    log "Installing Ubuntu prerequisites (docker.io zstd curl jq python3 ca-certificates)..."
    run_root apt-get update -qq
    run_root apt-get install -y -qq docker.io zstd curl jq python3 ca-certificates
fi

if [[ "$(id -u)" -eq 0 ]]; then
    DOCKER=(docker)
else
    DOCKER=(sudo docker)
fi

if ! "${DOCKER[@]}" info >/dev/null 2>&1; then
    log "Starting Docker daemon..."
    run_root systemctl enable --now docker >/dev/null 2>&1 \
        || run_root service docker start >/dev/null 2>&1 \
        || true
    sleep 2
fi
"${DOCKER[@]}" info >/dev/null 2>&1 || die "Docker daemon is not running"

# Keep Docker's image/container storage on the 150 GB NVMe temp SSD (/mnt/waa/docker).
DOCKER_DATA_ROOT="${DOCKER_DATA_ROOT:-$WORK_DIR/docker}"
run_root mkdir -p "$DOCKER_DATA_ROOT"
current_droot="$("${DOCKER[@]}" info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
if [[ "$current_droot" != "$DOCKER_DATA_ROOT" ]]; then
    log "Configuring Docker data-root to NVMe path: $DOCKER_DATA_ROOT"
    run_root python3 - "$DOCKER_DATA_ROOT" <<'PY'
import json
import os
import sys

target = sys.argv[1]
path = "/etc/docker/daemon.json"
cfg = {}
try:
    with open(path, "r", encoding="utf-8") as fh:
        loaded = json.load(fh)
    if isinstance(loaded, dict):
        cfg = loaded
except FileNotFoundError:
    pass
except Exception:
    cfg = {}
cfg["data-root"] = target
os.makedirs(os.path.dirname(path), exist_ok=True)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PY
    run_root systemctl restart docker >/dev/null 2>&1 \
        || run_root service docker restart >/dev/null 2>&1 \
        || true
    sleep 2
fi
"${DOCKER[@]}" info --format '{{.DockerRootDir}}' >/dev/null 2>&1 \
    || die "Docker daemon check failed after data-root configuration"
log "Docker data-root: $("${DOCKER[@]}" info --format '{{.DockerRootDir}}' 2>/dev/null || echo unknown)"

# ---------------------------------------------------------------------------
# Golden image: download from private blob via runtime SAS, decompress to data.img
# ---------------------------------------------------------------------------
if [[ -s "$GOLDEN_IMG" ]]; then
    log "Reusing existing golden image $GOLDEN_IMG"
else
    log "Downloading golden WAA image blob (data_v3_golden.img.zst) into $STORAGE_DIR (SAS URL redacted)..."
    tmp_part="${GOLDEN_ZST}.part"
    if [[ -s "$tmp_part" ]]; then
        if ! curl -fsSL --retry 4 --retry-delay 5 --retry-all-errors -C - -o "$tmp_part" "$WAA_IMAGE_SAS_URL"; then
            log "Resume failed; restarting golden image download from scratch..."
            rm -f -- "$tmp_part"
            curl -fsSL --retry 4 --retry-delay 5 --retry-all-errors -o "$tmp_part" "$WAA_IMAGE_SAS_URL" \
                || { rm -f -- "$tmp_part"; die "golden image download failed"; }
        fi
    else
        curl -fsSL --retry 4 --retry-delay 5 --retry-all-errors -o "$tmp_part" "$WAA_IMAGE_SAS_URL" \
            || { rm -f -- "$tmp_part"; die "golden image download failed"; }
    fi
    mv -f -- "$tmp_part" "$GOLDEN_ZST"

    log "Decompressing golden image with zstd -T0 --long=31 to $GOLDEN_IMG ..."
    rm -f -- "${GOLDEN_IMG}.tmp"
    if ! zstd -d -T0 --long=31 -f -o "${GOLDEN_IMG}.tmp" "$GOLDEN_ZST"; then
        rm -f -- "${GOLDEN_IMG}.tmp" "$GOLDEN_ZST"
        die "zstd decompression failed"
    fi
    mv -f -- "${GOLDEN_IMG}.tmp" "$GOLDEN_IMG"
    rm -f -- "$GOLDEN_ZST"
    log "Golden image ready at $GOLDEN_IMG."
fi
# Ensure dockur/Windows skips ISO setup and boots directly from the golden data.img.
touch "$STORAGE_DIR/windows.boot"

# ---------------------------------------------------------------------------
# Docker image, CompMaster bundle, WAA client extraction, adapter install
# ---------------------------------------------------------------------------
if ! "${DOCKER[@]}" image inspect "$IMAGE" >/dev/null 2>&1; then
    log "Pulling Docker image $IMAGE (this can take several minutes)..."
    "${DOCKER[@]}" pull "$IMAGE" || die "docker pull failed for $IMAGE"
fi

COMPMASTER_DIR="$WORK_DIR/CompMaster"
rm -rf -- "$COMPMASTER_DIR"
tar -xzf "$COMPMASTER_TAR" -C "$WORK_DIR" || die "failed to extract CompMaster bundle"
[[ -f "$COMPMASTER_DIR/benchmarks/waa_official/install_into_waa.py" ]] \
    || die "CompMaster bundle incomplete (installer missing under CompMaster/benchmarks/waa_official)"

CLIENT_DIR="$WORK_DIR/client"
if [[ ! -f "$CLIENT_DIR/run.py" ]]; then
    log "Extracting official WAA /client from Docker image to $CLIENT_DIR ..."
    rm -rf -- "$CLIENT_DIR"
    mkdir -p "$CLIENT_DIR"
    extract_name="waa_client_extract_$$"
    "${DOCKER[@]}" rm -f "$extract_name" >/dev/null 2>&1 || true
    "${DOCKER[@]}" create --name "$extract_name" --platform linux/amd64 "$IMAGE" >/dev/null
    if ! "${DOCKER[@]}" cp "$extract_name:/client/." "$CLIENT_DIR"; then
        "${DOCKER[@]}" rm -f "$extract_name" >/dev/null 2>&1 || true
        die "failed to extract /client from $IMAGE"
    fi
    "${DOCKER[@]}" rm -f "$extract_name" >/dev/null 2>&1 || true
    run_root chown -R "$(id -u):$(id -g)" "$CLIENT_DIR" >/dev/null 2>&1 || true
fi
[[ -f "$CLIENT_DIR/run.py" ]] || die "WAA client checkout missing run.py at $CLIENT_DIR"

if [[ -n "$OVERLAY_TAR" ]]; then
    log "Applying local WAA run.py overlay from $(basename "$OVERLAY_TAR")..."
    tar -xzf "$OVERLAY_TAR" -C "$CLIENT_DIR" || die "failed to extract WAA overlay"
fi

cp -f -- "$SHARD_FILE" "$CLIENT_DIR/shard_${SHARD_INDEX}.json"
log "Installing CompMaster adapter into WAA client checkout..."
python3 "$COMPMASTER_DIR/benchmarks/waa_official/install_into_waa.py" --waa-dir "$CLIENT_DIR" \
    || die "CompMaster installer failed"

RESULTS_HOST_DIR="$WORK_DIR/$RESULT_NAME"
rm -rf -- "$RESULTS_HOST_DIR"
mkdir -p "$RESULTS_HOST_DIR"

# ---------------------------------------------------------------------------
# Helper script copied into the winarena container to talk to the Windows VM
# HTTP server (20.20.20.21:5000) without requiring curl/requests inside.
# ---------------------------------------------------------------------------
HELPER_HOST_PATH="$WORK_DIR/waa_vm_helper.py"
cat > "$HELPER_HOST_PATH" <<'PY'
#!/usr/bin/env python3
"""Stdlib bridge from the winarena container to the Windows VM WAA server."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid

VM_HOST = os.environ.get("WAA_VM_HOST", "20.20.20.21")
VM_PORT = int(os.environ.get("WAA_VM_PORT", "5000"))
BASE = "http://%s:%d" % (VM_HOST, VM_PORT)


def redact(text: str) -> str:
    token = os.environ.get("REDACT_TOKEN", "")
    if token:
        text = text.replace(token, "***REDACTED***")
    return text


def cmd_probe() -> int:
    try:
        with urllib.request.urlopen(BASE + "/probe", timeout=5) as resp:
            return 0 if int(getattr(resp, "status", 200)) == 200 else 1
    except Exception:
        return 1


def cmd_upload(local_path: str, windows_path: str) -> int:
    try:
        with open(local_path, "rb") as fh:
            payload = fh.read()
    except OSError as exc:
        sys.stderr.write("cannot read upload file: %s\n" % exc)
        return 1
    boundary = "----cmwaa" + uuid.uuid4().hex
    filename = os.path.basename(local_path)
    parts = [
        ("--%s\r\n" % boundary).encode("utf-8"),
        b'Content-Disposition: form-data; name="file_path"\r\n\r\n',
        windows_path.encode("utf-8"),
        b"\r\n",
        ("--%s\r\n" % boundary).encode("utf-8"),
        ('Content-Disposition: form-data; name="file_data"; filename="%s"\r\n' % filename).encode("utf-8"),
        b"Content-Type: application/octet-stream\r\n\r\n",
        payload,
        b"\r\n",
        ("--%s--\r\n" % boundary).encode("utf-8"),
    ]
    body = b"".join(parts)
    req = urllib.request.Request(
        BASE + "/setup/upload",
        data=body,
        method="POST",
        headers={"Content-Type": "multipart/form-data; boundary=%s" % boundary},
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            status = int(getattr(resp, "status", 200))
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        sys.stderr.write("upload HTTP %s: %s\n" % (exc.code, redact(detail[:500])))
        return 1
    except Exception as exc:
        sys.stderr.write("upload failed: %s\n" % redact(str(exc)))
        return 1
    if status != 200 or "File Uploaded" not in text:
        sys.stderr.write("upload rejected (HTTP %s): %s\n" % (status, redact(text[:500])))
        return 1
    sys.stdout.write("uploaded %s (%d bytes)\n" % (windows_path, len(payload)))
    return 0


def cmd_exec(quiet: bool) -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception as exc:
        sys.stderr.write("invalid JSON payload: %s\n" % exc)
        return 2
    if not isinstance(payload, dict) or "command" not in payload:
        sys.stderr.write("JSON payload must be an object with command\n")
        return 2
    req = urllib.request.Request(
        BASE + "/execute",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    status = 0
    raw = ""
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status = exc.code
        raw = exc.read().decode("utf-8", "replace")
    except Exception as exc:
        sys.stderr.write("VM execute transport failed: %s\n" % redact(str(exc)))
        return 1
    try:
        obj = json.loads(raw)
    except Exception:
        obj = {"status": "error", "message": raw}
    if not isinstance(obj, dict):
        obj = {"status": "error", "message": raw}
    out = str(obj.get("output") or "")
    err = str(obj.get("error") or "")
    rc = obj.get("returncode")
    if not isinstance(rc, int):
        rc = 0 if obj.get("status") == "success" else 1
    ok = status == 200 and obj.get("status") == "success" and rc == 0
    if not quiet:
        if out:
            sys.stdout.write(redact(out.rstrip("\n")) + "\n")
        if err:
            sys.stderr.write(redact(err.rstrip("\n")) + "\n")
    if not ok:
        detail = err or out or str(obj.get("message") or raw)
        sys.stderr.write("VM command failed (status=%s rc=%s): %s\n" % (status, rc, redact(detail[:1000])))
        return 1
    return 0


def cmd_health(host: str, port: str) -> int:
    token = os.environ.get("CM_WAA_MCP_TOKEN", "")
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request("http://%s:%s/health" % (host, port), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            body = resp.read().decode("utf-8", "replace")
            if int(getattr(resp, "status", 200)) != 200:
                return 1
            try:
                obj = json.loads(body)
            except Exception:
                obj = {}
            if isinstance(obj, dict) and obj.get("ok") is False:
                return 1
            return 0
    except Exception:
        return 1


def main(argv):
    if not argv:
        sys.stderr.write("usage: waa_vm_helper.py <probe|upload|exec_cmd|health> ...\n")
        return 2
    cmd = argv[0]
    if cmd == "probe":
        return cmd_probe()
    if cmd == "upload" and len(argv) == 3:
        return cmd_upload(argv[1], argv[2])
    if cmd == "exec_cmd":
        quiet = "--quiet" in argv[1:]
        return cmd_exec(quiet)
    if cmd == "health" and len(argv) == 3:
        return cmd_health(argv[1], argv[2])
    sys.stderr.write("invalid helper invocation: %r\n" % (argv,))
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
PY

# ---------------------------------------------------------------------------
# Boot winarena container (keep-alive until we manually exec run.py)
# ---------------------------------------------------------------------------
log "Starting container $CONTAINER_NAME (RAM=$RAM_SIZE, CPU_CORES=$CPU_CORES, KVM)..."
"${DOCKER[@]}" rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
"${DOCKER[@]}" run -d \
    --name "$CONTAINER_NAME" \
    --platform linux/amd64 \
    --entrypoint /bin/bash \
    -w / \
    --device=/dev/kvm \
    --cap-add NET_ADMIN \
    --stop-timeout 120 \
    -p 127.0.0.1:8006:8006 \
    -p 127.0.0.1:3390:3389 \
    -v "$STORAGE_DIR:/storage" \
    -v "$CLIENT_DIR:/client" \
    -v "$RESULTS_HOST_DIR:/results" \
    -e "RAM_SIZE=$RAM_SIZE" \
    -e "CPU_CORES=$CPU_CORES" \
    -e OPENCODE_API_KEY \
    -e WAA_LLM_API_KEY \
    -e WAA_LLM_MODEL \
    "$IMAGE" \
    -c "./entry.sh --prepare-image false --start-client false" >/dev/null
RUN_STARTED=1

"${DOCKER[@]}" cp "$HELPER_HOST_PATH" "$CONTAINER_NAME:/tmp/waa_vm_helper.py" >/dev/null

log "Waiting for Windows Arena server /probe (golden image boot)..."
probe_deadline=$((SECONDS + 1800))
until "${DOCKER[@]}" exec "$CONTAINER_NAME" python /tmp/waa_vm_helper.py probe >/dev/null 2>&1; do
    if (( SECONDS >= probe_deadline )); then
        die "timed out after 30 minutes waiting for WAA VM server /probe"
    fi
    sleep 5
done
log "WAA VM server is ready."

# ---------------------------------------------------------------------------
# Sync CompMaster into Windows VM at C:\CompMaster via WAA /setup/upload
# and start the CompMaster MCP HTTP server inside the Windows VM.
# ---------------------------------------------------------------------------
export REDACT_TOKEN="${CM_WAA_MCP_TOKEN:-}"

vm_exec_ps() {
    local quiet="$1"
    local ps_script="$2"
    local helper_args=(exec_cmd)
    if [[ "$quiet" == "1" ]]; then
        helper_args+=(--quiet)
    fi
    PS_SCRIPT="$ps_script" python3 -c \
        'import json, os; print(json.dumps({"command": ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", os.environ["PS_SCRIPT"]], "shell": False}))' \
        | "${DOCKER[@]}" exec -i -e REDACT_TOKEN "$CONTAINER_NAME" python /tmp/waa_vm_helper.py "${helper_args[@]}"
}

log "Uploading packaged CompMaster bundle into Windows VM..."
"${DOCKER[@]}" cp "$COMPMASTER_TAR" "$CONTAINER_NAME:/tmp/CompMaster_bundle.tar.gz" >/dev/null
"${DOCKER[@]}" exec "$CONTAINER_NAME" python /tmp/waa_vm_helper.py upload \
    /tmp/CompMaster_bundle.tar.gz 'C:\CompMaster_payload.tgz' \
    || die "upload of CompMaster bundle to Windows VM failed"

EXTRACT_PS='$ErrorActionPreference = "Stop"; foreach ($n in @("CmEngine","CmGuard","CmTray")) { Stop-Process -Name $n -Force -ErrorAction SilentlyContinue }; Get-CimInstance Win32_Process -Filter "Name=''python.exe''" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*cm_mcp*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 500; $tgz = "C:\CompMaster_payload.tgz"; $root = "C:\CompMaster"; if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }; & "$env:SystemRoot\System32\tar.exe" -xzf $tgz -C "C:\"; if (-not (Test-Path -LiteralPath "$root\benchmarks\waa_official\vm_start_compmaster.ps1")) { throw "CompMaster extraction failed" }; Remove-Item -LiteralPath $tgz -Force; Write-Output "CompMaster extracted to C:\CompMaster"'
log "Extracting C:\CompMaster inside Windows VM..."
vm_exec_ps 1 "$EXTRACT_PS" || die "failed to extract CompMaster inside Windows VM"
log "C:\CompMaster synced."

CM_WAA_MCP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export CM_WAA_MCP_TOKEN
export REDACT_TOKEN="$CM_WAA_MCP_TOKEN"

START_PS='$ErrorActionPreference = "Stop"; $env:CM_HTTP_TOKEN = "'"$CM_WAA_MCP_TOKEN"'"; & "C:\CompMaster\benchmarks\waa_official\vm_start_compmaster.ps1" -CompMasterRoot "C:\CompMaster"; Write-Output "CompMaster MCP start script completed"'
log "Starting CompMaster MCP HTTP server inside Windows VM..."
vm_exec_ps 1 "$START_PS" || die "failed to start CompMaster MCP inside Windows VM"

log "Checking CompMaster MCP health from winarena container..."
health_ok=0
for _ in $(seq 1 20); do
    if "${DOCKER[@]}" exec -e CM_WAA_MCP_TOKEN "$CONTAINER_NAME" \
        python /tmp/waa_vm_helper.py health 20.20.20.21 38451 >/dev/null 2>&1; then
        health_ok=1
        break
    fi
    sleep 2
done
[[ "$health_ok" == "1" ]] || die "CompMaster MCP health check failed on VM port 38451"
log "CompMaster MCP is healthy on 20.20.20.21:38451 -> 127.0.0.1:38452."

# ---------------------------------------------------------------------------
# Run official WAA run.py inside the winarena container
# ---------------------------------------------------------------------------
log "Running official WAA run.py (shard=$SHARD_INDEX, model=$MODEL, max_steps=$MAX_STEPS)..."
run_rc=0
"${DOCKER[@]}" exec \
    -e CM_WAA_MCP_TOKEN \
    -e OPENCODE_API_KEY \
    -e WAA_LLM_API_KEY \
    -e WAA_LLM_MODEL \
    -w /client \
    "$CONTAINER_NAME" \
    python run.py \
        --emulator_ip 20.20.20.21 \
        --observation_type screenshot \
        --action_space pyautogui \
        --test_all_meta_path "/client/shard_${SHARD_INDEX}.json" \
        --agent_name compmaster \
        --model "$MODEL" \
        --max_steps "$MAX_STEPS" \
        --result_dir /results || run_rc=$?

if [[ "$run_rc" -eq 0 ]]; then
    log "WAA run.py completed successfully."
else
    log "WAA run.py exited with code $run_rc; partial results will still be pulled."
fi

# Container writes results as root; make them readable by the SSH user for tar pull.
run_root chown -R "$(id -u):$(id -g)" "$RESULTS_HOST_DIR" >/dev/null 2>&1 || true
result_count="$(find "$RESULTS_HOST_DIR" -type f -name 'result.txt' 2>/dev/null | wc -l | tr -d '[:space:]')"
log "Result files (result.txt): ${result_count:-0} under $RESULTS_HOST_DIR"

exit "$run_rc"
