#!/bin/bash
#
# Entry point of the sql container of the dev stack
# (docker-compose.trustyca.yml) and of the integration test stack
# (tests/integration/docker-compose.tester.yml): starts PostgreSQL with TLS
# 1.3 as the only way in.
#
# The server certificate is trustyca_store (.project/gen_certs.sh --store),
# mounted with the root CA on PG_TLS_SOURCE. PostgreSQL refuses a private key
# that its user does not own or that others can read, and a bind-mounted file
# keeps the owner it has on the host, so the files are copied first.
#
# The roles authenticate with their passwords (scram-sha-256, pg_hba.conf).
# The superuser of the image has none, and /start_postgres.sh sets a password
# only on a role it creates, so POSTGRES_PASSWORD is set on POSTGRES_USER
# here. A client certificate is verified against the root CA when the client
# presents one (the service presents its ML-DSA trustyca_client); pg_hba.conf
# does not require it, so psql works with the password alone.
#
# Environment:
#   POSTGRES_USER, POSTGRES_PASSWORD
#                   the superuser and its password, required
#   PG_TLS_SOURCE   folder with trustyca_store.pem, trustyca_store.key and
#                   trusty_infra_root.pem, default /trustyca
#   PG_EXTRA_OPTS   more options of the postgres command line, appended
set -euo pipefail

TLS_SOURCE="${PG_TLS_SOURCE:-/trustyca}"
TLS_DIR=/var/lib/pgsql/tls
HBA_FILE="$(dirname "$(readlink -f "$0")")/pg_hba.conf"

install -d -o postgres -g postgres -m 0700 "$TLS_DIR"
install -o postgres -g postgres -m 0600 \
    "${TLS_SOURCE}/trustyca_store.pem" \
    "${TLS_SOURCE}/trustyca_store.key" \
    "${TLS_SOURCE}/trusty_infra_root.pem" \
    "$TLS_DIR/"

# pg_hba.conf admits no role without a password. The statement fails for a
# role that does not exist yet: /start_postgres.sh creates that one with the
# password. The output is dropped, because the server logs a failed statement
# with the password in it.
: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
echo "ALTER ROLE \"${POSTGRES_USER//\"/\"\"}\" PASSWORD '${POSTGRES_PASSWORD//\'/\'\'}';" |
    su postgres -c 'postgres --single -c config_file=$PG_CONFDIR/postgresql.conf -D $PGDATA' >/dev/null 2>&1 || {
    # the image ships an initialized cluster, which /start_postgres.sh also
    # relies on; say so instead of exiting silently
    echo "*** unable to set the password of ${POSTGRES_USER}: postgres --single failed on ${PGDATA:-PGDATA}" >&2
    exit 1
}

# X25519MLKEM768 is the hybrid post-quantum key exchange the Go clients
# offer first; the classical groups are for psql and other tools
PG_EXTRA_OPTS="-c ssl=on \
-c ssl_cert_file=${TLS_DIR}/trustyca_store.pem \
-c ssl_key_file=${TLS_DIR}/trustyca_store.key \
-c ssl_ca_file=${TLS_DIR}/trusty_infra_root.pem \
-c ssl_min_protocol_version=TLSv1.3 \
-c ssl_groups=X25519MLKEM768:X25519:prime256v1 \
-c hba_file=${HBA_FILE} \
${PG_EXTRA_OPTS:-}"
export PG_EXTRA_OPTS

exec /start_postgres.sh
