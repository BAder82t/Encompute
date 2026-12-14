#!/usr/bin/env bash
# A TLS-enabled PostgreSQL for the database-TLS tests (crates/encompute-control
# tests/database_tls.rs). It requires TLS and a client certificate, like the
# production database should.
#
#   scripts/tls-test-db.sh up   [DIR]   write a throwaway PKI to DIR and start the server
#   scripts/tls-test-db.sh env  [DIR]   print the variables the tests read
#   scripts/tls-test-db.sh down [DIR]   remove the container and DIR
#
# DIR defaults to ${TMPDIR:-/tmp}/encompute-tls-test-db. The PKI is
# throwaway (made here with openssl, valid 2 days); nothing in it is committed.
# The server's certificate is for the name `postgres` only, so the tests
# reach it as host=postgres hostaddr=127.0.0.1 (the right name) and as
# 127.0.0.1 (the wrong one).
#
# PORT (default 55445) and NAME (default enc-pg-tls) choose the container.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cmd="${1:-}"
DIR="${2:-${TMPDIR:-/tmp}/encompute-tls-test-db}"
PORT="${PORT:-55445}"
NAME="${NAME:-enc-pg-tls}"
IMAGE="${PG_IMAGE:-postgres:16-alpine}"
pki() { # a throwaway PKI in DIR: three CAs and the leaf certificates the tests read
  ( cd "$DIR"; umask 077
    ca() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.ca.key" 2>/dev/null
      openssl req -x509 -new -key "$1.ca.key" -sha256 -days 2 -subj "/O=Encompute test/CN=$1 (throwaway)" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$1.crt"; }
    leaf() { # leaf CA NAME CN USAGE [SAN]
      openssl ecparam -name prime256v1 -genkey -noout -out "$2.key" 2>/dev/null
      openssl req -new -key "$2.key" -subj "/CN=$3" -out "$2.csr"
      { echo "basicConstraints=CA:FALSE"; echo "keyUsage=critical,digitalSignature"; echo "extendedKeyUsage=$4"
        [ -n "${5:-}" ] && echo "subjectAltName=$5"; true; } > "$2.ext"
      openssl x509 -req -in "$2.csr" -CA "$1.crt" -CAkey "$1.ca.key" -CAcreateserial -sha256 -days 2 \
        -extfile "$2.ext" -out "$2.crt" 2>/dev/null; rm -f "$2.csr" "$2.ext"; }
    ca edge-ca; ca client-ca; ca internal-ca
    leaf internal-ca pg-server postgres serverAuth "DNS:postgres"
    leaf internal-ca pg-client encompute clientAuth   # the CN must equal the role (clientcert=verify-full)
    leaf client-ca ops-client ops-client clientAuth   # a certificate from a CA the database does not trust
    # The server key stays readable: the container copies it at start. The
    # client keys do not: libpq clients (psql, pg_dump) refuse a client key
    # that others can read.
    rm -f ./*.srl; chmod 644 ./*.crt ./*.key; chmod 600 ./*.ca.key ./pg-client.key ./ops-client.key )
}
dk() { perl -e 'alarm 120; exec @ARGV' docker "$@"; }

case "$cmd" in
up)
  mkdir -p "$DIR"
  pki
  # TLS and a client certificate for every network connection; the local
  # socket (docker exec) is trusted.
  printf '%s\n' 'local all all trust' \
    'hostssl all all 0.0.0.0/0 scram-sha-256 clientcert=verify-full' \
    'hostssl all all ::/0 scram-sha-256 clientcert=verify-full' \
    'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject' > "$DIR/pg_hba.conf"
  dk rm -f "$NAME" >/dev/null 2>&1 || true
  dk run -d --name "$NAME" -p "127.0.0.1:$PORT:5432" \
    -e POSTGRES_USER=encompute -e POSTGRES_DB=encompute -e POSTGRES_PASSWORD=encompute-tls-test \
    --tmpfs /run/pgtls:mode=0700,uid=70,gid=70 \
    -v "$DIR:/pki:ro" --entrypoint sh "$IMAGE" -c '
      install -m 0600 -o postgres -g postgres /pki/pg-server.key /run/pgtls/server.key &&
      install -m 0644 -o postgres -g postgres /pki/pg-server.crt /run/pgtls/server.crt &&
      install -m 0644 -o postgres -g postgres /pki/internal-ca.crt /run/pgtls/ca.crt &&
      install -m 0644 -o postgres -g postgres /pki/pg_hba.conf /run/pgtls/pg_hba.conf &&
      exec docker-entrypoint.sh postgres -c listen_addresses=* -c ssl=on \
        -c ssl_cert_file=/run/pgtls/server.crt -c ssl_key_file=/run/pgtls/server.key \
        -c ssl_ca_file=/run/pgtls/ca.crt -c ssl_min_protocol_version=TLSv1.2 \
        -c password_encryption=scram-sha-256 -c hba_file=/run/pgtls/pg_hba.conf' >/dev/null
  for _ in $(seq 1 60); do
    if dk exec "$NAME" psql -U encompute -d encompute -tAc 'select 1' 2>/dev/null | grep -q 1 \
       && dk exec "$NAME" pg_isready -q -h 127.0.0.1 -U encompute -d encompute; then
      echo "TLS PostgreSQL up on 127.0.0.1:$PORT (PKI in $DIR)"; exit 0
    fi
    sleep 1
  done
  echo "TLS PostgreSQL did not become ready" >&2; dk logs "$NAME" | tail -20 >&2; exit 1 ;;
env)
  echo "export ENCOMPUTE_TEST_TLS_DATABASE=127.0.0.1:$PORT"
  echo "export ENCOMPUTE_TEST_TLS_DATABASE_PASSWORD=encompute-tls-test"
  echo "export ENCOMPUTE_TEST_TLS_PKI=$DIR" ;;
down)
  dk rm -f -v "$NAME" >/dev/null 2>&1 || true
  rm -rf "$DIR" ;;
*) echo "usage: $0 up|env|down [DIR]" >&2; exit 2 ;;
esac
