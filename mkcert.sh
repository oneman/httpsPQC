#!/bin/sh
# Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
# SPDX-License-Identifier: Apache-2.0
# Create a test PKI for PQChttpd, everything ML-DSA-87 (CNSA 2.0):
#   ca.pem / ca.key       self-signed test CA (give ca.pem to clients)
#   cert.pem / key.pem    server certificate signed by the CA, and its key
# Keys are written seed-only (RFC 9881). OpenSSL's default, seed plus expanded
# key, is refused by Go and BoringSSL.
#
# usage: ./mkcert.sh [hostname]        (default: localhost)
# With CRL_URL=http://... the server certificate names that URL as its CRL
# distribution point, and ca.crl (DER, nothing revoked, valid DAYS days) is
# written for you to publish there.
# Needs OpenSSL >= 3.5; set OPENSSL=/path/to/openssl to pick a binary.
# For production use a certificate from your organisation's CNSA 2.0 PKI.
set -eu

OPENSSL=${OPENSSL:-openssl}
HOST=${1:-localhost}
DAYS=${DAYS:-365}
CRL_URL=${CRL_URL:-}

case "$HOST" in
    *[!A-Za-z0-9.-]*|"") echo "mkcert.sh: invalid hostname: $HOST" >&2; exit 2 ;;
esac
case "$CRL_URL" in
    *[!A-Za-z0-9._~:/%?=+-]*) echo "mkcert.sh: invalid CRL_URL: $CRL_URL" >&2; exit 2 ;;
    ""|http://?*|https://?*) ;;
    *) echo "mkcert.sh: CRL_URL must be an http:// or https:// URL" >&2; exit 2 ;;
esac

if ! "$OPENSSL" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-87'; then
    echo "mkcert.sh: $OPENSSL does not support ML-DSA-87 (OpenSSL >= 3.5 needed)" >&2
    exit 1
fi

umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/ca.ext" <<EOF
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

SAN="DNS:$HOST"
[ "$HOST" = localhost ] || SAN="$SAN, DNS:localhost"
SAN="$SAN, IP:127.0.0.1, IP:::1"

cat > "$tmp/srv.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $SAN
EOF
[ -z "$CRL_URL" ] || echo "crlDistributionPoints = URI:$CRL_URL" >> "$tmp/srv.ext"

genkey() {
    "$OPENSSL" genpkey -algorithm ML-DSA-87 \
        -provparam ml-dsa.output_formats=seed-only -out "$1"
}

genkey ca.key
"$OPENSSL" req -new -key ca.key -subj "/CN=PQChttpd test CA" -out "$tmp/ca.csr"
"$OPENSSL" x509 -req -in "$tmp/ca.csr" -key ca.key -days "$DAYS" \
    -extfile "$tmp/ca.ext" -out ca.pem 2>/dev/null

genkey key.pem
"$OPENSSL" req -new -key key.pem -subj "/CN=$HOST" -out "$tmp/srv.csr"
"$OPENSSL" x509 -req -in "$tmp/srv.csr" -CA ca.pem -CAkey ca.key \
    -CAcreateserial -CAserial "$tmp/ca.srl" -days "$DAYS" \
    -extfile "$tmp/srv.ext" -out cert.pem 2>/dev/null

if [ -n "$CRL_URL" ]; then
    : > "$tmp/index.txt"
    echo 01 > "$tmp/crlnumber"
    cat > "$tmp/ca.cnf" <<EOF
[ca]
default_ca = test
[test]
database = $tmp/index.txt
crlnumber = $tmp/crlnumber
default_md = default
crl_extensions = crl
[crl]
authorityKeyIdentifier = keyid
EOF
    "$OPENSSL" ca -config "$tmp/ca.cnf" -gencrl -cert ca.pem -keyfile ca.key \
        -crldays "$DAYS" -out "$tmp/ca.crl" 2>/dev/null
    "$OPENSSL" crl -in "$tmp/ca.crl" -outform DER -out ca.crl
    chmod 644 ca.crl
fi

chmod 600 ca.key key.pem
chmod 644 ca.pem cert.pem
"$OPENSSL" verify -CAfile ca.pem cert.pem
echo "created ca.pem (trust anchor for clients), cert.pem and key.pem for $HOST"
[ -z "$CRL_URL" ] || echo "created ca.crl (publish it at $CRL_URL)"
