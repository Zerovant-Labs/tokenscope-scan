#!/usr/bin/env bash
# Regenerates the SYNTHETIC test certificates in this directory. TEST ONLY: the keys are checked in
# and have no authority anywhere. The CA is trusted only by tests that pass it explicitly.
#   ca.pem               test CA the client is given
#   server.pem/.key      valid for localhost and 127.0.0.1, signed by ca.pem
#   wrongname.pem/.key   signed by ca.pem but valid only for other.example (hostname mismatch)
#   rogue-server.pem/.key  valid for localhost, signed by a different CA that is never trusted
set -euo pipefail
cd "$(dirname "$0")"
days=36500
ca() { # name subject
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.key"
  printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' >"$1.ext"
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -signkey "$1.key" -days $days -extfile "$1.ext" -out "$1.pem"
}
leaf() { # name ca san
  openssl ecparam -name prime256v1 -genkey -noout -out "$1.sec1"
  openssl pkcs8 -topk8 -nocrypt -in "$1.sec1" -out "$1.key"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$3" >"$1.ext"
  openssl req -new -key "$1.key" -subj "/CN=synthetic-test-server" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial -days $days -extfile "$1.ext" -out "$1.pem"
}
ca ca "Synthetic Test CA (not trusted anywhere)"
ca rogue-ca "Synthetic Rogue CA (never trusted)"
leaf server ca "DNS:localhost,IP:127.0.0.1"
leaf wrongname ca "DNS:other.example"
leaf rogue-server rogue-ca "DNS:localhost,IP:127.0.0.1"
rm -f *.csr *.ext *.sec1 *.srl ca.key rogue-ca.key rogue-ca.pem
