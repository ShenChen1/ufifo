#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "mode=release line=$LINENO result=failed" >&2' ERR
if (( $# != 0 )); then
    echo "usage: test/release/check.sh" >&2
    exit 2
fi

export LC_ALL=C GIT_NO_LAZY_FETCH=1
cd -- "$(dirname -- "$0")/../.."
baseline=cc7c6c0be9e6a80a252e1831b69d0d4ff44de784
tmp=$(mktemp -d /tmp/ufifo-release.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
prefix="$tmp/install"
lib="$prefix/lib"
build="$tmp/build"
old="$tmp/baseline"

build_packages() {
    mkdir "$old" "$tmp/package"
    git archive "$baseline" inc src | tar -x -C "$old"
    cmake -S . -B "$build" -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Release \
        -DUFIFO_SEPARATE_DBGINFO=ON -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
    cmake --build "$build" --target ufifo_shared ufifo_static -j1
    cmake --install "$build"
    (cd "$build" && cpack -G TGZ)
    tar -xzf "$build"/ufifo-*-release.tar.gz -C "$tmp/package"
    diff -r --no-dereference --exclude='*.debug' "$prefix" "$tmp/package"
    test -z "$(find "$tmp/package" -name '*.debug' -print -quit)"
    tar -xzf "$build"/ufifo-*-dbgsym.tar.gz -C "$tmp/package"
    diff -r --no-dereference "$prefix" "$tmp/package"
}

verify_exports() {
    local header="$prefix/include/ufifo/ufifo.h"
    cmp inc/ufifo.h "$header"
    cc -E -P -dD "$old/inc/ufifo.h" > "$tmp/api.before"
    cc -E -P -dD "$header" > "$tmp/api.after"
    diff -u -w "$tmp/api.before" "$tmp/api.after"
    sed -nE 's/^UFIFO_API [^(]*(ufifo_[[:alnum:]_]+)\(.*/\1/p' "$header" | sort > "$tmp/api"
    test "$(wc -l < "$tmp/api")" -eq 23
    nm -D --defined-only --format=posix "$lib/libufifo.so" | awk '{print $1}' | sort > "$tmp/exports"
    diff -u "$tmp/api" "$tmp/exports"
    nm -g --defined-only --format=posix "$lib/libufifo.a" |
        awk '$1 ~ /^ufifo_/ && $2 == "T" {print $1}' | sort > "$tmp/static-api"
    diff -u "$tmp/api" "$tmp/static-api"
    readelf -d "$lib/libufifo.so" | grep -F '(SONAME)' | grep -F '[libufifo.so.2]'
    test -L "$lib/libufifo.so.2"
    test "$lib/libufifo.so.2" -ef "$lib/libufifo.so"
    test -s "$(readlink -f "$lib/libufifo.so").debug"
}

build_clients() {
    local source=test/release/compat.c
    local flags=(-D_GNU_SOURCE -Wall -Werror -std=gnu11)
    cc "${flags[@]}" -DEXPECT_LAYOUT=4 -DUFIFO_VERSION_MAJOR=2 -I"$old/inc" \
        "$source" "$old"/src/*.c -pthread -lrt -o "$tmp/old"
    export PKG_CONFIG_LIBDIR="$lib/pkgconfig"
    unset PKG_CONFIG_PATH PKG_CONFIG_SYSROOT_DIR
    local version
    version=$(pkg-config --modversion ufifo)
    [[ "$version" =~ ^2\.[0-9]+\.[0-9]+$ ]]
    test "$lib/libufifo.so.$version" -ef "$lib/libufifo.so"
    test "$(pkg-config --variable=libdir ufifo)" = "$lib"
    test "$(pkg-config --variable=includedir ufifo)" = "$prefix/include"
    test "$(pkg-config --cflags-only-I ufifo | awk '{print $1}')" = "-I$prefix/include/ufifo"
    test "$(pkg-config --libs-only-L ufifo | awk '{print $1}')" = "-L$lib"
    pkg-config --cflags --libs ufifo > "$tmp/flags"
    cc "${flags[@]}" -DEXPECT_LAYOUT=25 "$source" @"$tmp/flags" -o "$tmp/shared"
    cc "${flags[@]}" -DEXPECT_LAYOUT=25 -I"$prefix/include/ufifo" "$source" \
        "$lib/libufifo.a" -pthread -lrt -o "$tmp/static"
    readelf -d "$tmp/shared" | grep -F '(NEEDED)' | grep -F '[libufifo.so.2]'
}

check_rejection_probe() {
    local status=0
    timeout -k 5 20 "$tmp/shared" "$tmp/static" "$tmp/shared" > "$tmp/control" 2>&1 || status=$?
    test "$status" -eq 1
    grep -Fxq 'layout=25 step=expected-EPROTO result=0' "$tmp/control"
}

build_packages
verify_exports
build_clients
export LD_LIBRARY_PATH="$lib"
check_rejection_probe
timeout -k 5 20 "$tmp/old" "$tmp/shared" "$tmp/old"
timeout -k 5 20 "$tmp/shared" "$tmp/old" "$tmp/static"
timeout -k 5 20 "$tmp/static" "$tmp/old" "$tmp/shared"
echo 'mode=release result=passed'
