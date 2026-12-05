#!/usr/bin/env bash
set -euo pipefail

# Sequential Multi-Baseline 5G NR Raspberry Pi 3 HIL Evaluation Suite.
#
# Designed so additional baselines (e.g., baseline3 naive backhaul flooding) can be appended to
# the BASELINES list and executed sequentially under identical conditions.
#
# Default sequence:
#   1. baseline1  -> HIL_RPi3_QuadRsu_Baseline1  (Full Re-Bootstrap, no Secrecy Forwarding, no CTRA)
#   2. baseline2  -> HIL_RPi3_QuadRsu_Baseline2  (Reactive Secrecy Forwarding, no CTRA pre-fetch)
#   3. baseline3  -> HIL_RPi3_QuadRsu_Baseline3  (Naive Backhaul Flooding to all N-1 RSUs, no CTRA)
#   4. full       -> HIL_RPi3_QuadRsu            (Full Protocol: CTRA Pre-Fetch + Secrecy Forwarding)
#
# Each run produces the full 6-file output set (.sca, .vec, .vci, -summary.csv, -handovers.csv,
# -packets.csv) under artery-sim/scenario/results/, plus a combined side-by-side comparison CSV
# (<suite-prefix>-comparison.csv) and console comparison table.

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
SCENARIO_DIR="$SCRIPT_DIR/scenario"

IFACE="${HIL_IFACE:-}"
PI_IP="${PI_IP:-}"
RSU_IFACE="${RSU_IFACE:-eth0}"
REMOTE_APP="${REMOTE_APP:-/root/app}"
OTP_ALGO="${OTP_ALGO:-${OTP:-ascon}}"
BASELINES_CSV="${BASELINES:-baseline1,baseline2,baseline3,full}"
RUNS="${RUNS:-1}"
SESSION_TIMEOUT="${SESSION_TIMEOUT:-180}"
VERBOSE="${V2X_VERBOSE:-0}"
USE_GUI=0
REBUILD=0
MANAGE_PI=1
SUITE_PREFIX=""

usage() {
    cat <<EOF
Usage: $(basename "$0") --iface <host-nic> --pi-ip <pi-ip> [options]

Sequential multi-baseline 5G NR HIL evaluation runner (default: baseline1 -> baseline2 -> baseline3 -> full).

Options:
  --iface <nic>             Host Ethernet NIC connected to the Raspberry Pi 3 (or HIL_IFACE=<nic>)
  --pi-ip <ip>              Raspberry Pi 3 SSH IP to auto-restart 4 OP-TEE RSUs per run (or PI_IP=<ip>)
  --rsu-iface <nic>         Raspberry Pi Ethernet NIC (default: eth0)
  --remote-app <path>       Remote gateway binary on the Pi (default: /root/app)
  --otp ascon|poly1305      OTP/MAC primitive for the whole suite (default: ascon)
  --baselines <list>        Comma-separated baseline order (default: baseline1,baseline2,baseline3,full)
                            Supported: baseline1, baseline2, baseline3, full, baseline2_poornet, poornet
  --runs <N>                Repetitions per baseline (default: 1)
  --suite-prefix <path>     Custom result stem prefix (default: results/HIL_RPi3_Suite-<otp>-<timestamp>)
  --no-ssh                  Do not manage RPi3 over SSH (assumes RSUs are managed externally)
  --gui                     Run *_GUI configs with host sumo-gui
  --rebuild                 Rebuild libtee_v2x.so once before starting the suite
  --verbose                 Enable verbose crypto traces
  -h, --help                Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --iface)
            [ $# -ge 2 ] || { echo "error: --iface requires an argument" >&2; exit 2; }
            IFACE="$2"
            shift 2
            ;;
        --pi-ip)
            [ $# -ge 2 ] || { echo "error: --pi-ip requires an argument" >&2; exit 2; }
            PI_IP="$2"
            shift 2
            ;;
        --rsu-iface)
            [ $# -ge 2 ] || { echo "error: --rsu-iface requires an argument" >&2; exit 2; }
            RSU_IFACE="$2"
            shift 2
            ;;
        --remote-app)
            [ $# -ge 2 ] || { echo "error: --remote-app requires an argument" >&2; exit 2; }
            REMOTE_APP="$2"
            shift 2
            ;;
        --otp)
            [ $# -ge 2 ] || { echo "error: --otp requires an argument" >&2; exit 2; }
            OTP_ALGO="$2"
            shift 2
            ;;
        --baselines)
            [ $# -ge 2 ] || { echo "error: --baselines requires an argument" >&2; exit 2; }
            BASELINES_CSV="$2"
            shift 2
            ;;
        --runs)
            [ $# -ge 2 ] || { echo "error: --runs requires an argument" >&2; exit 2; }
            RUNS="$2"
            shift 2
            ;;
        --suite-prefix)
            [ $# -ge 2 ] || { echo "error: --suite-prefix requires an argument" >&2; exit 2; }
            SUITE_PREFIX="$2"
            shift 2
            ;;
        --no-ssh)
            MANAGE_PI=0
            shift
            ;;
        --gui)
            USE_GUI=1
            shift
            ;;
        --rebuild)
            REBUILD=1
            shift
            ;;
        --verbose)
            VERBOSE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$IFACE" ]; then
    echo "error: host Ethernet interface is required (--iface <nic> or HIL_IFACE=<nic>)" >&2
    exit 2
fi
if [ "$MANAGE_PI" -eq 1 ] && [ -z "$PI_IP" ]; then
    echo "error: Raspberry Pi IP is required (--pi-ip <ip> or PI_IP=<ip>, or pass --no-ssh)" >&2
    exit 2
fi
if [ "$OTP_ALGO" != "ascon" ] && [ "$OTP_ALGO" != "poly1305" ]; then
    echo "error: invalid --otp '$OTP_ALGO' (expected 'ascon' or 'poly1305')" >&2
    exit 2
fi

IFS=',' read -r -a BASELINES <<< "$BASELINES_CSV"

config_for_baseline() {
    local b="$1"
    local suffix=""
    [ "$USE_GUI" -eq 1 ] && suffix="_GUI"
    case "$b" in
        baseline1)         echo "HIL_RPi3_QuadRsu_Baseline1${suffix}" ;;
        baseline2)         echo "HIL_RPi3_QuadRsu_Baseline2${suffix}" ;;
        baseline3)         echo "HIL_RPi3_QuadRsu_Baseline3${suffix}" ;;
        full)              echo "HIL_RPi3_QuadRsu${suffix}" ;;
        baseline2_poornet) echo "HIL_RPi3_QuadRsu_Baseline2_PoorNet${suffix}" ;;
        poornet)           echo "HIL_RPi3_QuadRsu_PoorNet${suffix}" ;;
        *)
            echo "error: unknown baseline '$b' (supported: baseline1, baseline2, baseline3, full, baseline2_poornet, poornet)" >&2
            exit 2
            ;;
    esac
}

# Validate all requested baselines up front
for b in "${BASELINES[@]}"; do
    config_for_baseline "$b" >/dev/null
done

SUITE_TS="$(date +%Y%m%d-%H%M%S)"
if [ -z "$SUITE_PREFIX" ]; then
    SUITE_PREFIX="results/HIL_RPi3_Suite-${OTP_ALGO}-${SUITE_TS}"
fi

stop_pi_rsus() {
    [ "$MANAGE_PI" -eq 1 ] || return 0
    ssh -n -o ConnectTimeout=5 -o BatchMode=yes "root@$PI_IP" \
        "killall -TERM app 2>/dev/null || true; sleep 1; killall -KILL app 2>/dev/null || true" \
        >/dev/null 2>&1 || true
}

start_pi_rsus() {
    [ "$MANAGE_PI" -eq 1 ] || return 0
    local host_time
    host_time="$(date -u +'%Y-%m-%d %H:%M:%S')"
    ssh -n -o ConnectTimeout=5 -o BatchMode=yes "root@$PI_IP" "
        date -u -s '$host_time' >/dev/null 2>&1 || true
        killall -KILL app 2>/dev/null || true
        rm -f /tmp/rsu0.log /tmp/rsu1.log /tmp/rsu2.log /tmp/rsu3.log
        nohup '$REMOTE_APP' rsu --name rsu[0] --iface '$RSU_IFACE' --sealed rsu0.sealed --fresh --otp '$OTP_ALGO' --session-timeout '$SESSION_TIMEOUT' >/tmp/rsu0.log 2>&1 </dev/null &
        nohup '$REMOTE_APP' rsu --name rsu[1] --iface '$RSU_IFACE' --sealed rsu1.sealed --fresh --otp '$OTP_ALGO' --session-timeout '$SESSION_TIMEOUT' >/tmp/rsu1.log 2>&1 </dev/null &
        nohup '$REMOTE_APP' rsu --name rsu[2] --iface '$RSU_IFACE' --sealed rsu2.sealed --fresh --otp '$OTP_ALGO' --session-timeout '$SESSION_TIMEOUT' >/tmp/rsu2.log 2>&1 </dev/null &
        nohup '$REMOTE_APP' rsu --name rsu[3] --iface '$RSU_IFACE' --sealed rsu3.sealed --fresh --otp '$OTP_ALGO' --session-timeout '$SESSION_TIMEOUT' >/tmp/rsu3.log 2>&1 </dev/null &
    "
}

trap stop_pi_rsus EXIT INT TERM

echo "=============================================================================="
echo "  5G NR RPi3 HIL SEQUENTIAL BASELINE SUITE"
echo "  Baselines : ${BASELINES[*]}  |  Runs/baseline : $RUNS  |  OTP : $OTP_ALGO"
echo "  Host NIC  : $IFACE${PI_IP:+  |  Pi IP : $PI_IP ($RSU_IFACE)}"
echo "  Prefix    : $SCENARIO_DIR/$SUITE_PREFIX"
echo "=============================================================================="

SUMMARY_ENTRIES=()
DID_BUILD=0

for b in "${BASELINES[@]}"; do
    CFG="$(config_for_baseline "$b")"
    for r in $(seq 1 "$RUNS"); do
        RUN_NUM="$(printf '%02d' "$r")"
        RUN_STEM="${SUITE_PREFIX}-${b}-run${RUN_NUM}"
        echo ""
        echo ">>> [SUITE] baseline=$b config=$CFG run=$r/$RUNS stem=$RUN_STEM"

        stop_pi_rsus
        start_pi_rsus
        [ "$MANAGE_PI" -eq 1 ] && sleep 2

        SIM_ARGS=(
            --config "$CFG"
            --iface "$IFACE"
            --otp "$OTP_ALGO"
            --csv-prefix "$RUN_STEM"
        )
        if [ "$REBUILD" -eq 1 ] && [ "$DID_BUILD" -eq 0 ]; then
            SIM_ARGS+=(--rebuild)
            DID_BUILD=1
        fi
        if [ "$USE_GUI" -eq 1 ]; then
            SIM_ARGS+=(--gui)
        fi
        if [ "$VERBOSE" = "1" ]; then
            SIM_ARGS+=(--verbose)
        fi

        "$SCRIPT_DIR/run-sim.sh" "${SIM_ARGS[@]}"
        stop_pi_rsus
        sleep 2

        SUMMARY_ENTRIES+=("${b}:${RUN_NUM}:${SCENARIO_DIR}/${RUN_STEM}-summary.csv")
    done
done

COMPARISON_CSV="${SCENARIO_DIR}/${SUITE_PREFIX}-comparison.csv"

python3 - "$COMPARISON_CSV" "${SUMMARY_ENTRIES[@]}" <<'PY'
import csv
import os
import sys

out_path = sys.argv[1]
entries = sys.argv[2:]

runs = []
all_metrics = []
seen = set()

for item in entries:
    baseline, run_num, path = item.split(":", 2)
    label = f"{baseline}_run{run_num}"
    data = {}
    meta = {}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            m = row["metric"]
            data[m] = row["value"]
            if m not in seen:
                seen.add(m)
                all_metrics.append((row["category"], m, row["unit"], row["description"]))
    runs.append((label, baseline, run_num, path, data))

os.makedirs(os.path.dirname(out_path), exist_ok=True)
with open(out_path, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["category", "metric", "unit"] + [r[0] for r in runs] + ["description"])
    for cat, m, unit, desc in all_metrics:
        writer.writerow([cat, m, unit] + [r[4].get(m, "") for r in runs] + [desc])

key_metrics = [
    ("handover_mode", "Handover Mode", ""),
    ("handovers_completed", "Handovers Completed", "count"),
    ("e2e_cloud_pdr_pct", "E2E Cloud PDR", "%"),
    ("marshal_refused", "TA Refused", "pkts"),
    ("cloud_refused", "Cloud Refused", "pkts"),
    ("secure_data_sent", "Secure_Data Sent", "pkts"),
    ("cloud_stored", "Cloud Stored", "pkts"),
    ("protocol_control_overhead_pct", "Control Overhead", "%"),
    ("backhaul_messages_delivered", "Backhaul Msgs", "msgs"),
    ("operator_confirmations", "Operator Active_03", "count"),
    ("e2e_latency_mean_ms", "E2E Latency Mean", "ms"),
    ("e2e_latency_p95_ms", "E2E Latency p95", "ms"),
    ("rsu_ta_turnaround_mean_ms", "RSU TA Mean", "ms"),
    ("prefetch_lead_time_mean_ms", "CTRA Lead Time Mean", "ms"),
    ("handover_latency_mean_ms", "Handover Delay Mean", "ms"),
    ("handover_latency_max_ms", "Handover Delay Max", "ms"),
    ("handover_interruption_time_mean_ms", "HIT Mean", "ms"),
    ("handover_interruption_time_max_ms", "HIT Max", "ms"),
    ("ctra_prediction_accuracy_pct", "CTRA Accuracy", "%"),
    ("backhaul_signaling_reduction_pct", "Backhaul Reduction", "%"),
    ("v2v_pdr_pct", "V2V Group PDR", "%"),
    ("v2v_latency_mean_ms", "V2V Latency Mean", "ms"),
    ("auth_latency_mean_ms", "Auth Latency Mean", "ms"),
    ("group_key_latency_mean_ms", "Group Key Mean", "ms"),
    ("ecdh_latency_mean_us", "ECDH Prim Mean", "us"),
    ("otp_latency_mean_us", "OTP Prim Mean", "us"),
    ("aes_encrypt_latency_mean_us", "AES Enc Mean", "us"),
    ("aes_decrypt_latency_mean_us", "AES Dec Mean", "us"),
    ("impostor_bootstrap_granted", "Impostor Boot OK", "count"),
    ("impostor_cloud_accepted", "Impostor Cloud OK", "pkts"),
    ("impostor_v2v_accepted", "Impostor V2V OK", "pkts"),
    ("impostor_eavesdrop_succeeded", "Impostor Eavesdrop", "pkts"),
]

print("\n==============================================================================")
print("  SEQUENTIAL BASELINE COMPARISON SUMMARY")
print("==============================================================================")
col_w = max(
    22,
    max((len(r[0]) for r in runs), default=20) + 2,
    max((len(str(d.get(k, "-"))) for k, _, _ in key_metrics for _, _, _, _, d in runs), default=20) + 2,
)
header = f"  {'Metric':<24}" + "".join(f"{r[0]:>{col_w}}" for r in runs)
print(header)
print("  " + "-" * (24 + col_w * len(runs)))
for key, label, unit in key_metrics:
    suffix = f" ({unit})" if unit else ""
    line = f"  {label + suffix:<24}"
    for _, _, _, _, d in runs:
        line += f"{d.get(key, '-'):>{col_w}}"
    print(line)
print("==============================================================================")
print(f"  Comparison CSV : {out_path}")
for label, _, _, path, _ in runs:
    print(f"  [{label:<16}] : {path}")
print("==============================================================================\n")
PY

