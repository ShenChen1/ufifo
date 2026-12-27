#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if (( $# != 3 )) || [[ ! -d $1 || ! $3 =~ ^[1-9][0-9]{0,4}$ ]] || (( $3 > 86400 )); then
    echo "usage: arm64.sh <build-directory> <new-evidence-directory> <seconds-per-case:1-86400>" >&2
    exit 1
fi

source_dir=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
build=$(cd -- "$1" && pwd -P)
seconds=$3
umask 077
mkdir -- "$2"
out=$(cd -- "$2" && pwd -P)
stage=host
trap 'printf "stage=%s exit=%s\n" "$stage" "$?" > "$out/status"' EXIT

reject() {
    echo "stage=$stage error=$1" >&2
    exit 1
}

check_build() {
    local cache=$build/CMakeCache.txt
    local files=("$build"/CMakeFiles/*/CMakeSystem.cmake)
    [[ ${#files[@]} == 1 && -f ${files[0]} ]] || reject missing-or-ambiguous-system
    grep -Fxq "CMAKE_HOME_DIRECTORY:INTERNAL=$source_dir" "$cache" || reject wrong-source
    grep -Fxq 'CMAKE_BUILD_TYPE:STRING=Release' "$cache" || reject expected-release
    grep -Fxq 'BUILD_TESTING:BOOL=ON' "$cache" || reject missing-tests
    if grep -Eq '^CMAKE_CROSSCOMPILING_EMULATOR:[^=]+=.' "$cache"; then reject emulator; fi
    grep -Fxq 'set(CMAKE_HOST_SYSTEM_PROCESSOR "aarch64")' "${files[0]}" || reject wrong-build-host
    grep -Fxq 'set(CMAKE_SYSTEM_PROCESSOR "aarch64")' "${files[0]}" || reject wrong-build-target
    grep -Fxq 'set(CMAKE_CROSSCOMPILING "FALSE")' "${files[0]}" || reject cross-build
    grep -E '^set\(CMAKE_((HOST_)?SYSTEM_PROCESSOR|CROSSCOMPILING) ' "${files[0]}" > "$out/system"
}

check_elf() {
    local header
    header=$(readelf -h "$1") || reject invalid-elf
    grep -Eq '^[[:space:]]*Class:[[:space:]]+ELF64$' <<< "$header" || reject wrong-class
    grep -Eq '^[[:space:]]*Machine:[[:space:]]+AArch64$' <<< "$header" || reject wrong-machine
}

record_version() {
    local revision version
    revision=$(git -C "$source_dir" rev-parse --verify HEAD 2>/dev/null) || revision=unknown
    printf 'head=%s\n' "$revision" >> "$out/run"
    version=$(strings "$1" | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+(\+g[0-9a-f]+(\.dirty)?)?$' | sort -u)
    printf '%s\n' "$version" > "$out/version"
    if [[ $revision != unknown ]]; then
        [[ $version =~ \+g([0-9a-f]{12,64})(\.dirty)?$ ]] || reject missing-build-revision
        [[ $revision == "${BASH_REMATCH[1]}"* ]] || reject stale-build
    fi
}

check_candidate() {
    local binary loaded
    local library=$build/lib/libufifo.so
    local targets=(ufifo_test ufifo_soak ufifo_matrix ufifo_churn)
    check_elf "$library"
    for binary in "${targets[@]}"; do
        check_elf "$build/bin/$binary"
        if [[ $binary != ufifo_test ]]; then
            loaded=$(ldd "$build/bin/$binary" | sed -nE 's/^[[:space:]]*libufifo\.so[^ ]* => (.*) \(0x[0-9a-f]+\)$/\1/p')
            [[ $loaded -ef $library ]] || reject wrong-library
        fi
    done
    record_version "$library"
    sha256sum "$library" "$build"/bin/{ufifo_test,ufifo_soak,ufifo_matrix,ufifo_churn} > "$out/SHA256SUMS"
}

check_ctest() {
    local name
    if grep -Eq 'Skipped|Not Run' "$out/ctest.log"; then reject incomplete-ctest; fi
    for name in UfifoApiTest.GetVersion UfifoSoakTest.Broadcast UfifoChurnTest.{DynamicReader,ReaderDeath} \
                UfifoMatrixTest.{sole,broadcast,process,tight}; do
        grep -Eq "Test +#[0-9]+: ${name//./[.]} .* Passed " "$out/ctest.log" || reject "missing-$name"
    done
}

check_soak() {
    local lines
    local pattern='^elapsed_ms=([0-9]{1,10}) messages=([1-9][0-9]{0,17}) rejoins=([1-9][0-9]{0,14})$'
    mapfile -t lines < <(tail -n 2 "$out/soak.log")
    [[ ${lines[1]:-} == 'mode=broadcast result=passed' ]] || reject missing-success
    [[ ${lines[0]} =~ $pattern ]] || reject missing-progress
    (( 10#${BASH_REMATCH[1]} >= 1000 * seconds )) || reject incomplete-soak
    (( BASH_REMATCH[2] == 1024 * BASH_REMATCH[3] )) || reject wrong-message-count
}

host=$(uname -m)
printf 'arch=%s seconds=%s started=%s\n' "$host" "$seconds" "$(date -u +%FT%TZ)" > "$out/run"
[[ $host == aarch64 ]] || reject expected-aarch64
grep -Eq '^CPU architecture[[:space:]]*:[[:space:]]*8$' /proc/cpuinfo || reject expected-arm-kernel

stage=build
check_build
unset LD_PRELOAD LD_AUDIT
export LD_LIBRARY_PATH="$build/lib"
check_candidate

stage=ctest
ctest --test-dir "$build" --output-on-failure --no-tests=error --timeout 300 2>&1 | tee "$out/ctest.log"
check_ctest

stage=soak
timeout --kill-after=10 "$((seconds + 30))" "$build/bin/ufifo_soak" "$seconds" 2>&1 | tee "$out/soak.log"
check_soak

stage=matrix
bash "$source_dir/test/stability/matrix.sh" "$build/bin" "$seconds" 2>&1 | tee "$out/matrix.log"
[[ $(tail -n 1 "$out/matrix.log") == 'mode=reap result=passed' ]] || reject incomplete-matrix
stage=verify
sha256sum --check "$out/SHA256SUMS"
printf 'finished=%s\n' "$(date -u +%FT%TZ)" >> "$out/run"
stage=complete
