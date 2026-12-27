#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd -- "$(dirname -- "$0")" && pwd -P)
source_dir=$(cd -- "$scripts/../.." && pwd -P)
tmp=$(mktemp -d "$PWD/arm64.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
build=$tmp/build
system=$build/CMakeFiles/3.30/CMakeSystem.cmake
mkdir -p "$tmp/tools" "$build/bin" "$build/lib" "$(dirname -- "$system")"
cat > "$system" <<'SYSTEM'
set(CMAKE_HOST_SYSTEM_PROCESSOR "aarch64")
set(CMAKE_SYSTEM_PROCESSOR "aarch64")
set(CMAKE_CROSSCOMPILING "FALSE")
SYSTEM
cat > "$build/CMakeCache.txt" <<CACHE
CMAKE_HOME_DIRECTORY:INTERNAL=$source_dir
CMAKE_BUILD_TYPE:STRING=Release
BUILD_TESTING:BOOL=ON
CACHE
echo v2.0.0+g0123456789ab > "$build/lib/libufifo.so"

cat > "$tmp/tools/stub" <<'STUB'
#!/usr/bin/env bash
set -eu
case ${0##*/} in
    git)
        if [[ $FAULT == stale ]]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        else echo 0123456789abcdef0123456789abcdef01234567; fi ;;
    uname)
        if [[ $FAULT == host ]]; then echo x86_64; else echo aarch64; fi ;;
    grep)
        if [[ ${!#} == /proc/cpuinfo ]]; then [[ $FAULT != cpu ]]; else exec "$REAL_GREP" "$@"; fi ;;
    readelf)
        machine=AArch64
        if [[ $FAULT == elf && $2 == */ufifo_matrix ]]; then machine=X86-64; fi
        printf '  Class: ELF64\n  Machine: %s\n' "$machine" ;;
    ldd)
        library=$LD_LIBRARY_PATH/libufifo.so
        if [[ $FAULT == link ]]; then library=/wrong/libufifo.so; fi
        echo "libufifo.so.2 => $library (0x0)" ;;
    ctest)
        [[ $* == "--test-dir $CANDIDATE --output-on-failure --no-tests=error --timeout 300" ]]
        [[ $FAULT != ctest ]]
        for name in UfifoApiTest.GetVersion UfifoSoakTest.Broadcast UfifoChurnTest.{DynamicReader,ReaderDeath} \
                    UfifoMatrixTest.{sole,broadcast,process,tight}; do
            if [[ $FAULT != "$name" ]]; then echo "1/8 Test #1: $name ... Passed 1.00 sec"; fi
        done
        if [[ $FAULT == skip ]]; then echo "Test #9: Example ... ***Skipped"; fi
        if [[ $FAULT == notrun ]]; then echo "Test #9: Example ... ***Not Run (Disabled)"; fi ;;
    ufifo_soak)
        [[ $FAULT != soak ]]
        elapsed=$((1000 * $1))
        if [[ $FAULT == short ]]; then elapsed=0; fi
        count=1024
        if [[ $FAULT == count ]]; then count=2048; fi
        echo "elapsed_ms=$elapsed messages=$count rejoins=1"
        if [[ $FAULT == tail ]]; then echo "partial progress"; fi
        echo 'mode=broadcast result=passed' ;;
    ufifo_matrix)
        [[ $FAULT != matrix ]]
        echo "elapsed_ms=$((1000 * $1)) messages=1024"
        echo "mode=$2 result=passed" ;;
    ufifo_churn)
        if [[ $FAULT == changed ]]; then echo changed >> "$LD_LIBRARY_PATH/libufifo.so"; fi
        echo "elapsed_ms=$((1000 * $1)) pairs=1 published_bytes=256"
        echo "mode=${2:-churn} result=passed" ;;
    *) exit 1 ;;
esac
STUB
chmod +x "$tmp/tools/stub"
for tool in git uname grep readelf ldd ctest; do
    ln -s stub "$tmp/tools/$tool"
done
for tool in ufifo_test ufifo_soak ufifo_matrix ufifo_churn; do
    cp "$tmp/tools/stub" "$build/bin/$tool"
done

real_grep=$(command -v grep)
run_arm64() {
    PATH="$tmp/tools:$PATH" REAL_GREP="$real_grep" CANDIDATE="$build" FAULT=$1 \
        bash "$scripts/arm64.sh" "$build" "$tmp/$1" "$2" > "$tmp/$1.log" 2>&1
}

for seconds in 0 -1 86401 '1s'; do
    if run_arm64 "invalid$seconds" "$seconds"; then exit 1; fi
done
run_arm64 ok 1 || { cat "$tmp/ok.log"; exit 1; }
grep -qx 'stage=complete exit=0' "$tmp/ok/status"
grep -qx 'mode=reap result=passed' "$tmp/ok/matrix.log"
grep -qx 'head=0123456789abcdef0123456789abcdef01234567' "$tmp/ok/run"
grep -Fxq 'v2.0.0+g0123456789ab' "$tmp/ok/version"
if run_arm64 ok 1; then exit 1; fi
for fault in host cpu elf link ctest skip notrun soak short count tail matrix stale \
             UfifoApiTest.GetVersion UfifoChurnTest.ReaderDeath UfifoMatrixTest.tight changed; do
    if run_arm64 "$fault" 1; then exit 1; fi
    grep -Eq '^stage=[a-z]+ exit=[1-9][0-9]*$' "$tmp/$fault/status"
done
echo 'CMAKE_CROSSCOMPILING_EMULATOR:STRING=qemu-aarch64' >> "$build/CMakeCache.txt"
if run_arm64 emulator 1; then exit 1; fi
sed -i '/EMULATOR/d' "$build/CMakeCache.txt"
sed -i 's/FALSE/TRUE/' "$system"
if run_arm64 cross 1; then exit 1; fi
[[ ! -e $tmp/cross/ctest.log ]]
