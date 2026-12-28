#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
if (( $# != 2 )) || [[ ! -d $1 || ! $2 =~ ^v[[:alnum:]_.+-]+$ ]]; then
    echo "usage: publish.sh ASSET_DIRECTORY VERSION_TAG" >&2
    exit 2
fi
dir=$1
tag=$2
shopt -s nullglob dotglob
files=("$dir"/*)
if (( ${#files[@]} != 7 )); then
    echo "expected seven release files" >&2
    exit 1
fi

check_archive() {
    if [[ ! -s $1 || ! -f $1 || -L $1 ]] || ! tar -tzf "$1" | grep -E "$2" >/dev/null; then
        echo "invalid release archive: $1" >&2
        exit 1
    fi
}

for arch in x86_64 arm64 arm; do
    base="$dir/ufifo-$tag-linux-$arch"
    check_archive "$base.tar.gz" '(^|/)libufifo\.a$'
    check_archive "$base-dbgsym.tar.gz" '(^|/)libufifo\.so\.[0-9.]+\.debug$'
done
check_archive "$dir/ufifo-$tag-api-docs.tar.gz" '^(\./)?index\.html$'

gh release create "$tag" --draft --verify-tag --generate-notes "${files[@]}"
gh release edit "$tag" --draft=false
