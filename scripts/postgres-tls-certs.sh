#!/usr/bin/env bash
# Makes the throwaway certificates the TLS tests of the server run against, in
# the directory given. Nothing it makes is kept: `just test-postgres-tls-docker`
# calls it with a temporary directory, at test time.
#
#   postgres-tls-certs.sh <directory>
#
# It writes, into the directory:
#
#   ca.crt, ca.key             a test CA
#   server.crt, server.key     a certificate of that CA for the name `localhost`
#                              alone: it holds no IP address, so the host
#                              `127.0.0.1` does not match it
#   expired.crt, expired.key   a certificate of the same CA, for `localhost`, whose
#                              validity ended in the past
#
# It needs `openssl` (any 1.1.1 or later).
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "postgres-tls-certs: usage: postgres-tls-certs.sh <directory>" >&2
    exit 2
fi
dir="$1"
mkdir -p "$dir"
cd "$dir"

# What `openssl ca` and `openssl req` read: one CA, one profile for a server.
cat >ca.cnf <<'EOF'
[req]
distinguished_name = req_dn
prompt = no

[req_dn]
CN = sesslog test CA

[ca]
default_ca = test_ca

[test_ca]
dir = .
database = index.txt
new_certs_dir = .
serial = serial
default_md = sha256
default_days = 2
policy = any_name
unique_subject = no
x509_extensions = server

[any_name]
commonName = supplied

[ca_profile]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[server]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
EOF
: >index.txt
echo 01 >serial

# The CA.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out ca.key
openssl req -new -x509 -config ca.cnf -extensions ca_profile -key ca.key \
    -days 2 -subj "/CN=sesslog test CA" -out ca.crt

# A certificate of the CA for `localhost`: valid from a fixed past date to a
# fixed far one, so that no clock decides whether it is valid, and `expired.crt`
# the same but ended long ago.
issue() {
    name="$1"
    start="$2"
    end="$3"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$name.key"
    openssl req -new -config ca.cnf -key "$name.key" -subj "/CN=localhost" -out "$name.csr"
    openssl ca -batch -notext -config ca.cnf -cert ca.crt -keyfile ca.key \
        -startdate "$start" -enddate "$end" -in "$name.csr" -out "$name.crt"
}
issue server 20200101000000Z 20990101000000Z
issue expired 20200101000000Z 20200102000000Z

chmod 600 ./*.key
