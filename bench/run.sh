#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${OUT:-${ROOT}/bench/results}"
MODE="all"
BASELINES=()

while [ $# -gt 0 ]; do
    case "$1" in
        --agent-only) MODE="agent"; shift ;;
        --server-only) MODE="server"; shift ;;
        --baseline) BASELINES+=("${2:?--baseline requires a path}"); shift 2 ;;
        --out) OUT="${2:?--out requires a directory}"; shift 2 ;;
        --generate-fixtures)
            go run "${ROOT}/bench/fixtures/generate.go" -profiles "${ROOT}/bench/fixtures/profiles.json" -out "${ROOT}/bench/fixtures/generated"
            shift
            ;;
        -h|--help)
            echo "usage: $0 [--baseline FILE|DIR ...] [--out DIR] [--agent-only|--server-only] [--generate-fixtures]"
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

mkdir -p "${OUT}"
if [ "${MODE}" = "all" ] || [ "${MODE}" = "agent" ]; then
    OUT="${OUT}" "${ROOT}/bench/agent.sh"
fi
if [ "${MODE}" = "all" ] || [ "${MODE}" = "server" ]; then
    OUT="${OUT}" "${ROOT}/bench/server.sh"
fi

baseline_workload() {
    python3 - "$1" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    doc = json.load(f)
print(doc.get("workload", {}).get("name", ""))
PY
}

compare_result() {
    local baseline="$1" candidate="$2"
    python3 "${ROOT}/bench/compare.py" "${baseline}" "${candidate}"
}

if [ "${#BASELINES[@]}" -gt 0 ]; then
    if [ "${MODE}" = "agent" ] || [ "${MODE}" = "server" ]; then
        baseline="${BASELINES[0]}"
        if [ -d "${baseline}" ]; then
            baseline="${baseline}/${MODE}-result.json"
        fi
        if [ ! -f "${baseline}" ]; then
            echo "ERROR: baseline not found: ${baseline}" >&2
            exit 2
        fi
        compare_result "${baseline}" "${OUT}/${MODE}-result.json"
    else
        agent_base=""
        server_base=""
        for baseline in "${BASELINES[@]}"; do
            if [ -d "${baseline}" ]; then
                [ -f "${baseline}/agent-result.json" ] && agent_base="${baseline}/agent-result.json"
                [ -f "${baseline}/server-result.json" ] && server_base="${baseline}/server-result.json"
                continue
            fi
            if [ ! -f "${baseline}" ]; then
                echo "ERROR: baseline not found: ${baseline}" >&2
                exit 2
            fi
            case "$(baseline_workload "${baseline}")" in
                agent-bench) agent_base="${baseline}" ;;
                server-bench) server_base="${baseline}" ;;
                *)
                    echo "ERROR: baseline ${baseline} is neither an agent-bench nor server-bench result" >&2
                    exit 2
                    ;;
            esac
        done
        if [ -z "${agent_base}" ] || [ -z "${server_base}" ]; then
            for baseline in "${BASELINES[@]}"; do
                dir="$(dirname "${baseline}")"
                if [ -z "${agent_base}" ] && [ -f "${dir}/agent-result.json" ]; then
                    agent_base="${dir}/agent-result.json"
                fi
                if [ -z "${server_base}" ] && [ -f "${dir}/server-result.json" ]; then
                    server_base="${dir}/server-result.json"
                fi
            done
        fi
        if [ -z "${agent_base}" ] || [ -z "${server_base}" ]; then
            echo "ERROR: default (all) mode requires baselines for both agent and server results; pass --baseline for each or a directory containing agent-result.json and server-result.json" >&2
            exit 2
        fi
        compare_result "${agent_base}" "${OUT}/agent-result.json"
        compare_result "${server_base}" "${OUT}/server-result.json"
    fi
fi
