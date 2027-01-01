#!/bin/sh
# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
# Create a classical test PKI for wwChttpd, which any TLS client can verify:
#   ca.pem / ca.key              self-signed RSA-3072 test CA (give ca.pem to clients)
#   ec-cert.pem / ec-key.pem     ECDSA P-256 server certificate and key
#   rsa-cert.pem / rsa-key.pem   RSA-2048 server certificate and key
#
# usage: ./wwCcert.sh [hostname]        (default: localhost)
# Set OPENSSL=/path/to/openssl to pick a binary, DAYS for the validity.
set -eu

OPENSSL=${OPENSSL:-openssl}
HOST=${1:-localhost}
DAYS=${DAYS:-365}

case "$HOST" in
    *[!A-Za-z0-9.-]*|"") echo "wwCcert.sh: invalid hostname: $HOST" >&2; exit 2 ;;
esac

umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cat > "$tmp/ca.ext" <<EOT
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOT

SAN="DNS:$HOST"
[ "$HOST" = localhost ] || SAN="$SAN, DNS:localhost"
SAN="$SAN, IP:127.0.0.1, IP:::1"

"$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out ca.key
"$OPENSSL" req -new -key ca.key -subj "/CN=wwChttpd test CA" -out "$tmp/ca.csr"
"$OPENSSL" x509 -req -in "$tmp/ca.csr" -key ca.key -sha256 -days "$DAYS" \
    -extfile "$tmp/ca.ext" -out ca.pem 2>/dev/null

leaf() {    # leaf NAME KEYUSAGE
    cat > "$tmp/srv.ext" <<EOT
basicConstraints = critical, CA:FALSE
keyUsage = critical, $2
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $SAN
EOT
    "$OPENSSL" req -new -key "$1-key.pem" -subj "/CN=$HOST" -out "$tmp/srv.csr"
    "$OPENSSL" x509 -req -in "$tmp/srv.csr" -CA ca.pem -CAkey ca.key -sha256 \
        -CAcreateserial -CAserial "$tmp/ca.srl" -days "$DAYS" \
        -extfile "$tmp/srv.ext" -out "$1-cert.pem" 2>/dev/null
}

"$OPENSSL" genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec-key.pem
leaf ec digitalSignature
"$OPENSSL" genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-key.pem
leaf rsa "digitalSignature, keyEncipherment"

chmod 600 ca.key ec-key.pem rsa-key.pem
chmod 644 ca.pem ec-cert.pem rsa-cert.pem
"$OPENSSL" verify -CAfile ca.pem ec-cert.pem rsa-cert.pem
echo "created ca.pem (trust anchor for clients), and ec- and rsa- cert.pem and key.pem for $HOST"
