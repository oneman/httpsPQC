#!/bin/sh
# Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
# SPDX-License-Identifier: Apache-2.0
# Build an OpenSSL release into a prefix, for CI.
# usage: build-openssl.sh VERSION SHA256 PREFIX
set -eu
version=$1 sha256=$2 prefix=$3
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
curl -fsSL --retry 3 -o openssl.tar.gz \
    "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz"
echo "$sha256  openssl.tar.gz" | sha256sum -c -
tar xzf openssl.tar.gz
cd "openssl-$version"
./Configure --prefix="$prefix" --libdir=lib no-docs no-tests
make -j"$(nproc)" >/dev/null
make install_sw install_ssldirs >/dev/null
LD_LIBRARY_PATH=$prefix/lib "$prefix/bin/openssl" version
