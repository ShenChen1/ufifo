#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export TRACE="$tmp/trace"
assets="$tmp/assets"
mkdir "$assets"
cat >"$tmp/gh" <<'FAKE'
#!/usr/bin/env bash
set -eu
[[ $1 == release && $3 == v2.0.0 ]] || exit 1
echo "$2" >>"$TRACE"
case $2 in
    create)
        [[ $4 == --draft && $5 == --verify-tag && $6 == --generate-notes && $# == 13 ]]
        [[ ${FAIL_UPLOAD:-0} == 0 ]] ;;
    edit) [[ $4 == --draft=false ]] ;;
    *) exit 1 ;;
esac
FAKE
chmod +x "$tmp/gh"
export PATH="$tmp:$PATH"
[[ $(command -v gh) == "$tmp/gh" ]]

reject() {
    : >"$TRACE"
    if bash publish.sh "$assets" "$1" >"$tmp/result" 2>&1; then
        echo "unexpected publish success" >&2
        exit 1
    fi
    test ! -s "$TRACE"
}

for file in libufifo.a libufifo.so.2.0.0.debug index.html; do
    echo payload >"$tmp/$file"
done
for arch in x86_64 arm64 arm; do
    base="$assets/ufifo-v2.0.0-linux-$arch"
    tar -czf "$base.tar.gz" -C "$tmp" libufifo.a
    tar -czf "$base-dbgsym.tar.gz" -C "$tmp" libufifo.so.2.0.0.debug
done
docs="$assets/ufifo-v2.0.0-api-docs.tar.gz"
tar -czf "$docs" -C "$tmp" ./index.html
bash publish.sh "$assets" v2.0.0
diff -u <(printf 'create\nedit\n') "$TRACE"
: >"$TRACE"
if FAIL_UPLOAD=1 bash publish.sh "$assets" v2.0.0; then exit 1; fi
diff -u <(printf 'create\n') "$TRACE"
reject 'v2/other'
touch "$assets/extra.tar.gz"
reject v2.0.0
rm "$assets/extra.tar.gz" "$docs"
reject v2.0.0
printf 'invalid' >"$docs"
reject v2.0.0
cp "$base.tar.gz" "$docs"
reject v2.0.0
echo 'mode=publish result=passed'
