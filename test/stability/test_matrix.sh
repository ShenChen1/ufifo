#!/usr/bin/env bash
set -euo pipefail

runner=$(dirname "$0")/matrix.sh
bin=$(mktemp -d "$PWD/ufifo-matrix.XXXXXXXX")
trap 'rm -rf -- "$bin"' EXIT

cat > "$bin/ufifo_matrix" <<'CLIENT'
#!/usr/bin/env bash
set -eu
mode=${2:-churn}
echo "${0##*/} $1 $mode" >> "${0%/*}/calls"
if [[ $mode == broadcast && ${FAULT:-} == missing ]]; then exit 0; fi
ms=$(($1 * 1000))
count=1
if [[ $mode == process ]]; then
    case ${FAULT:-} in
        short) ms=100 ;;
        empty) count=0 ;;
        no-progress) echo "mode=$mode result=passed"; exit 0 ;;
    esac
fi
if [[ $mode == churn || $mode == reap ]]; then
    echo "elapsed_ms=$ms pairs=$count published_bytes=48"
else
    echo "elapsed_ms=$ms messages=$count"
fi
echo "mode=$mode result=passed"
if [[ $mode == process && ${FAULT:-} == status ]]; then exit 1; fi
CLIENT
chmod +x "$bin/ufifo_matrix"
cp "$bin/ufifo_matrix" "$bin/ufifo_churn"

for seconds in 0 -1 86401 1a; do
    if bash "$runner" "$bin" "$seconds"; then exit 1; fi
done
[[ ! -e $bin/calls ]]

bash "$runner" "$bin" 86400
diff - "$bin/calls" <<'EXPECTED'
ufifo_matrix 86400 sole
ufifo_matrix 86400 broadcast
ufifo_matrix 86400 process
ufifo_matrix 86400 tight
ufifo_churn 86400 churn
ufifo_churn 86400 reap
EXPECTED

for fault in missing status short empty no-progress; do
    : > "$bin/calls"
    if FAULT=$fault bash "$runner" "$bin" 1; then exit 1; fi
    if grep -q 'tight' "$bin/calls"; then exit 1; fi
done
