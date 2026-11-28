#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."

pure_rust_features=aes-cbc-hmac-rustcrypto,aes-gcm-rustcrypto,aes-kw-rustcrypto,ec-rustcrypto
pure_rust_features+=,ed25519-dalek,ed448-goldilocks-plus,hmac-rustcrypto,pbkdf2-rustcrypto
pure_rust_features+=,rsa-rustcrypto,x25519-dalek,x448-goldilocks-plus

has_libressl_header() {
    grep -Eq '^[[:blank:]]*#[[:blank:]]*define[[:blank:]]+LIBRESSL_VERSION_NUMBER[[:blank:]]' \
        "$1/include/openssl/opensslv.h" 2>/dev/null
}

find_libressl_prefix() {
    local prefix
    for prefix in "$PWD/local/libressl" /opt/homebrew/opt/libressl /usr/local/opt/libressl \
        /opt/libressl /usr/local /usr; do
        if has_libressl_header "$prefix"; then
            printf '%s\n' "$prefix"
            return
        fi
    done
    return 1
}

test_backend() {
    local backend=$1
    shift
    local target_dir="${CARGO_TARGET_DIR:-target}/backend-tests/$backend"

    printf '\nTesting %s\n' "$backend"
    case "$backend" in
        pure-rust)
            cargo test --target-dir "$target_dir" --no-default-features --features "$pure_rust_features" "$@"
            ;;
        wasm-wasi)
            CARGO_TARGET_WASM32_WASIP1_RUNNER="${CARGO_TARGET_WASM32_WASIP1_RUNNER:-node scripts/run-wasi-tests.mjs}" \
                cargo test --target-dir "$target_dir" --target wasm32-wasip1 --no-default-features \
                    --features "$pure_rust_features" "$@"
            ;;
        aws-lc)
            cargo test --target-dir "$target_dir" --no-default-features --features aws-lc-rs "$@"
            ;;
        openssl)
            cargo test --target-dir "$target_dir" "$@"
            ;;
        libressl)
            local prefix=${LIBRESSL_DIR:-}
            if [[ -z $prefix ]] && ! prefix=$(find_libressl_prefix); then
                printf 'LibreSSL was not found. Install it under local/libressl or set LIBRESSL_DIR.\n' >&2
                return 2
            fi
            if ! has_libressl_header "$prefix"; then
                printf 'LIBRESSL_DIR does not point to a LibreSSL installation: %s\n' "$prefix" >&2
                return 2
            fi
            printf 'Using LibreSSL from %s\n' "$prefix"
            (
                unset OPENSSL_INCLUDE_DIR OPENSSL_LIB_DIR
                export OPENSSL_DIR="$prefix"
                library_path="$prefix/lib64:$prefix/lib"
                export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
                export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
                cargo test --target-dir "$target_dir" --no-default-features \
                    --features openssl,ed448-goldilocks-plus,x448-goldilocks-plus "$@"
            )
            ;;
    esac
}

selection=${1:-all}
if (( $# > 0 )); then
    shift
fi

case "$selection" in
    all)
        failed_backends=()
        for backend in pure-rust openssl libressl aws-lc wasm-wasi; do
            test_backend "$backend" "$@" || failed_backends+=("$backend (exit $?)")
        done
        if [[ -n ${failed_backends[0]:-} ]]; then
            printf '\nBackend failures\n' >&2
            printf '  %s\n' "${failed_backends[@]}" >&2
            exit 1
        fi
        ;;
    pure-rust|openssl|libressl|aws-lc|wasm-wasi)
        test_backend "$selection" "$@"
        ;;
    aws-lc-rs)
        test_backend aws-lc "$@"
        ;;
    *)
        printf 'Usage: %s [all|pure-rust|openssl|libressl|aws-lc|wasm-wasi] [cargo test arguments...]\n' "$0" >&2
        exit 2
        ;;
esac
