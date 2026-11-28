#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."

version=4.4.1
archive="libressl-$version.tar.gz"
sha256=290cdf1b53c086255dc302f118b98602a444e9ae6d11e9bfdd8c9b1b60aa3a22
prefix="$PWD/local/libressl"
cache="$PWD/target/libressl-downloads"

if [[ -e "$prefix" || -L "$prefix" ]]; then
    if grep -Eq '^[[:blank:]]*#[[:blank:]]*define[[:blank:]]+LIBRESSL_VERSION_NUMBER[[:blank:]]' \
        "$prefix/include/openssl/opensslv.h" 2>/dev/null; then
        printf 'LibreSSL is already installed at %s\n' "$prefix"
        exit 0
    fi
    printf 'Move the existing path before installing LibreSSL: %s\n' "$prefix" >&2
    exit 1
fi

mkdir -p local "$cache"
work_dir=$(mktemp -d "$PWD/local/.libressl-build.XXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT
if ! mkdir "$prefix.lock"; then
    printf 'Could not acquire the LibreSSL installer lock at %s.lock\n' "$prefix" >&2
    exit 1
fi
trap 'rm -rf -- "$work_dir"; rmdir -- "$prefix.lock"' EXIT
if [[ -e "$prefix" || -L "$prefix" ]]; then
    printf 'LibreSSL installation path appeared during setup: %s\n' "$prefix" >&2
    exit 1
fi

check_archive() {
    local file=$1
    if command -v sha256sum >/dev/null; then
        printf '%s  %s\n' "$sha256" "$file" | sha256sum --check --status
    else
        printf '%s  %s\n' "$sha256" "$file" | shasum -a 256 --check --status
    fi
}

cd -- "$work_dir"
if [[ ! -f "$cache/$archive" ]] || ! check_archive "$cache/$archive"; then
    curl --fail --silent --show-error --location --retry 3 \
        "https://cdn.openbsd.org/pub/OpenBSD/LibreSSL/$archive" --output "$archive"
    if ! check_archive "$archive"; then
        printf 'LibreSSL archive failed SHA-256 verification: %s\n' "$archive" >&2
        exit 1
    fi
    mv -- "$archive" "$cache/$archive"
fi

tar -xzf "$cache/$archive"
cd -- "libressl-$version"
./configure --prefix="$prefix" --disable-shared --disable-tests
make -j "$(getconf _NPROCESSORS_ONLN)"
make install DESTDIR="$work_dir/install"
mv -- "$work_dir/install$prefix" "$prefix"
printf 'Installed LibreSSL %s at %s\n' "$version" "$prefix"
