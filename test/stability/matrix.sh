#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if (( $# != 2 )) || [[ ! -d $1 || ! $2 =~ ^[1-9][0-9]{0,4}$ ]] || (( $2 > 86400 )); then
    echo "usage: matrix.sh <bin-directory> <1-86400>" >&2
    exit 1
fi

bin=$1
seconds=$2
limit=$((seconds + 30))

complete_progress() {
    local pattern='^elapsed_ms=([0-9]{1,10}) messages=[1-9][0-9]*$'
    if [[ $1 == churn || $1 == reap ]]; then
        pattern='^elapsed_ms=([0-9]{1,10}) pairs=[1-9][0-9]* published_bytes=[0-9]+$'
    fi
    [[ $2 =~ $pattern ]] && (( 10#${BASH_REMATCH[1]} >= seconds * 1000 ))
}

run_case() {
    local mode=$1
    shift
    echo "scenario=$mode seconds=$seconds"
    timeout --kill-after=10 "$limit" "$@" | {
        last='' progress=''
        while IFS= read -r line; do
            printf '%s\n' "$line"
            progress=$last
            last=$line
        done
        if [[ $last != "mode=$mode result=passed" ]]; then
            echo "scenario=$mode error=missing-success" >&2
            exit 1
        fi
        if ! complete_progress "$mode" "$progress"; then
            echo "scenario=$mode error=incomplete-progress" >&2
            exit 1
        fi
    }
}

for mode in sole broadcast process tight; do
    run_case "$mode" "$bin/ufifo_matrix" "$seconds" "$mode"
done
run_case churn "$bin/ufifo_churn" "$seconds"
run_case reap "$bin/ufifo_churn" "$seconds" reap
