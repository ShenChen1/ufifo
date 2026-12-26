#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(git -C "$here" rev-parse --show-toplevel)
master=e9e489b526aea75f1f01b5b67d18921a385e3a7f
mkdir -- "${1:?provide a fresh build directory}"
out=$(realpath "$1")
cd "$repo"
mkdir "$out"/{master,dev}
git archive "$master" inc src | tar -x -C "$out/master"
cp -r inc src "$out/dev/"
cp "$here"/{broadcast.c,build.sh,run.py,matrix.py,test_spmc.py} "$out"
git rev-parse HEAD > "$out/dev.commit"
echo "$master" > "$out/master.commit"
gcc --version > "$out/compiler.txt"
cd "$out"
flags=(-D_GNU_SOURCE -O3 -g -Wall -Wextra -Werror -DNDEBUG)
for lib in dev master; do
    legacy=0
    std=gnu11
    version=2
    if [[ $lib == master ]]; then
        legacy=1
        std=gnu99
        version=0
        gcc "${flags[@]}" -std=gnu99 master/src/ufifo_broker_main.c -lrt -o master/ufifo-broker
    fi
    sources=()
    for file in "$lib"/src/*.c; do
        if [[ $file != */ufifo_broker_main.c ]]; then sources+=("$file"); fi
    done
    gcc "${flags[@]}" -std="$std" -I"$lib/inc" -fPIC -flto -fvisibility=hidden \
        -DUFIFO_VERSION_MAJOR="$version" -DUFIFO_VERSION="\"$lib-$(cut -c1-12 "$lib.commit")\"" \
        -shared "${sources[@]}" -pthread -lrt -o "$lib/libufifo.so"
    gcc "${flags[@]}" -std=gnu11 -I"$lib/inc" -DLEGACY="$legacy" broadcast.c \
        -L"$lib" -Wl,-rpath,\$ORIGIN -lufifo -o "$lib/broadcast"
    env -i PATH=/usr/bin:/bin ldd "$lib/broadcast" | grep -F "libufifo.so => $out/$lib/libufifo.so "
done
sha256sum -- *.commit *.py *.sh *.c compiler.txt */inc/*.h */src/*.c */broadcast */libufifo.so master/ufifo-broker > inputs.sha256
