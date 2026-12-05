#!/usr/bin/env bash
set -euo pipefail

# Automated ProVerif 2.05 formal security verification suite for
# Secure-Handover-Protocol-For-V2X-Networks.
#
# Executes all 5 formal models under security/proverif/ and asserts every
# expected security property (secrecy, authentication, compromise isolation,
# PFS) is TRUE and every reachability sanity check is FALSE (non-vacuous).

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

find_proverif() {
    if command -v proverif >/dev/null 2>&1; then
        command -v proverif
        return 0
    fi
    local cached
    cached="$(ls -1d /nix/store/*-proverif-*/bin/proverif 2>/dev/null | tail -n 1 || true)"
    if [ -n "$cached" ] && [ -x "$cached" ]; then
        echo "$cached"
        return 0
    fi
    return 1
}

PROVERIF_BIN=""
if PROVERIF_BIN="$(find_proverif)"; then
    RUN_PV=("$PROVERIF_BIN")
elif command -v nix-shell >/dev/null 2>&1; then
    RUN_PV=(nix-shell -p proverif --run)
else
    echo "error: proverif not found in PATH (install proverif or nix-shell)" >&2
    exit 1
fi

MODELS=(
    "01_full_protocol.pv"
    "02_compromised_source_rsu.pv"
    "03_compromised_target_rsu.pv"
    "04_pfs_longterm_compromise.pv"
    "05_secrecy_forwarding_injective.pv"
    "06_v2v_impostor.pv"
)

# Optional filter: pass specific model filenames as arguments
if [ $# -gt 0 ]; then
    MODELS=("$@")
fi

echo "=============================================================================="
echo "  PROVERIF FORMAL SECURITY VERIFICATION SUITE"
echo "=============================================================================="

TOTAL_TRUE=0
TOTAL_REACH=0
FAILED=0

for model in "${MODELS[@]}"; do
    path="$SCRIPT_DIR/$model"
    if [ ! -f "$path" ]; then
        echo "error: model not found: $path" >&2
        exit 2
    fi

    echo ""
    echo ">>> Verifying $model ..."
    start_ts="$(date +%s)"

    if [ "${RUN_PV[0]}" = "nix-shell" ]; then
        raw_out="$(nix-shell -p proverif --run "proverif '$path'" 2>&1)"
    else
        raw_out="$("${RUN_PV[@]}" "$path" 2>&1)"
    fi

    end_ts="$(date +%s)"
    elapsed="$((end_ts - start_ts))"

    results="$(printf '%s\n' "$raw_out" | tr '\r' '\n' | grep -E '^RESULT ' || true)"
    if [ -z "$results" ]; then
        echo "  [FAIL] No RESULT lines produced for $model"
        printf '%s\n' "$raw_out" | tail -n 20
        FAILED=1
        continue
    fi

    model_true=0
    model_reach=0
    model_fail=0

    while IFS= read -r line; do
        # Reachability sanity queries have the form "RESULT not event(<Milestone>) is false."
        # (excluding KeyLeaked, which MUST be true).
        if [[ "$line" == "RESULT not event("* && "$line" != *"KeyLeaked"* ]]; then
            if [[ "$line" == *" is false." ]]; then
                echo "  [PASS][REACHABLE] $line"
                model_reach=$((model_reach + 1))
            else
                echo "  [FAIL][UNREACHABLE!] $line"
                model_fail=$((model_fail + 1))
            fi
        else
            if [[ "$line" == *" is true." ]]; then
                echo "  [PASS][PROVEN]    $line"
                model_true=$((model_true + 1))
            else
                echo "  [FAIL][FAILED!]   $line"
                model_fail=$((model_fail + 1))
            fi
        fi
    done <<< "$results"

    TOTAL_TRUE=$((TOTAL_TRUE + model_true))
    TOTAL_REACH=$((TOTAL_REACH + model_reach))
    echo "  Summary ($model): $model_true security properties PROVEN, $model_reach reachability checks confirmed (${elapsed}s)"
    if [ "$model_fail" -gt 0 ]; then
        FAILED=1
    fi
done

echo ""
echo "=============================================================================="
if [ "$FAILED" -eq 0 ]; then
    echo "  PROVERIF SUITE PASSED: $TOTAL_TRUE security properties PROVEN, $TOTAL_REACH reachability checks confirmed"
    echo "=============================================================================="
    exit 0
else
    echo "  PROVERIF SUITE FAILED: one or more queries did not match expected results"
    echo "=============================================================================="
    exit 1
fi

