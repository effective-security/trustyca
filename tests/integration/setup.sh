#!/bin/bash
#
# Brings up the integration test environment and runs the suite in it.
# Invoked by `make docker-citest`, and safe to run on its own once the images
# exist (`make docker docker-tester`).
#
# Environment:
#   ITEST_IMAGE         service image,     default effective-security/trustyca
#   ITEST_TESTER_IMAGE  test runner image, default effective-security/trustyca-tester
#   ITEST_IMAGE_TAG     tag of both,       default main
#   ITEST_PROJECT       compose project,   default trustyca-ci
#   ITEST_KEEP_UP       leave the stack running after the suite, for debugging
#
# It installs SoftHSM and a token for the offline instance in a folder of the
# user, ~/.<project>/softhsm (install_softhsm below). It runs for no project
# and for no folder that are not its own (check_owner below).

set -euo pipefail

cd "$(dirname "$0")"

export ITEST_IMAGE="${ITEST_IMAGE:-effective-security/trustyca}"
export ITEST_TESTER_IMAGE="${ITEST_TESTER_IMAGE:-effective-security/trustyca-tester}"
export ITEST_IMAGE_TAG="${ITEST_IMAGE_TAG:-main}"

PROJECT="${ITEST_PROJECT:-trustyca-ci}"
# the compose project of the development stack (`make start-localstack`),
# whose folder ~/.trustyca has the token of `make hsmconfig`
DEV_PROJECT="trustyca"
PROJ_ROOT="$(cd ../.. && pwd)"
CITEST_DIR="$(pwd)/.citest"
CERT_DIR="${CITEST_DIR}/certs"
# the SoftHSM of the offline instance, which its pod mounts at this path
# (docker-compose.tester.yml). It is under the home directory and not in
# .citest: hsm-tool refuses a folder that other users can replace, and a
# checkout is writable by its group under the usual umask of 002.
SOFTHSM_DIR="${HOME}/.${PROJECT}/softhsm"
SOFTHSM_TOKEN="trustyca-citest"
export ITEST_SOFTHSM_DIR="$SOFTHSM_DIR"
# the compose network aliases the clients verify the pods of the service,
# Redis and PostgreSQL by, on top of localhost and the host name that
# gen_certs.sh always adds
TEST_CERTS_SAN="127.0.0.1,api.local.trustyca.io,ca.local.trustyca.io,offline.local.trustyca.io,redis.local.trustyca.io,sql.local.trustyca.io,sql-offline.local.trustyca.io"
# the pods of the service: the web and the signing pod of the online
# instance, and the offline instance
PODS=(trustyca-ca trustyca trustyca-offline)

compose() {
    docker compose -f docker-compose.tester.yml -p "$PROJECT" "$@"
}

# ---------------------------------------------------------------------------
# what the suite replaces
#
# The suite takes its compose project down with its volumes and its orphans,
# and installs its token with `--force`, which erases the keys of the folder.
# Neither is done to what the suite did not make: the project of the
# development stack, whose containers have the database of the developer and
# whose folder has the root keys of that stack, and a folder that has
# anything but the token of an earlier run. This runs before anything else.
# ---------------------------------------------------------------------------
check_owner() {
    if [[ "$PROJECT" == "$DEV_PROJECT" ]]; then
        echo "*** ITEST_PROJECT=${PROJECT} is the compose project of the development stack: the suite would remove its containers and erase the keys of ${SOFTHSM_DIR}" >&2
        exit 1
    fi
    if [[ -n "$(ls -A "$SOFTHSM_DIR" 2>/dev/null)" ]] &&
        ! grep -Eqs "\"TokenLabel\"[[:space:]]*:[[:space:]]*\"${SOFTHSM_TOKEN}\"" "${SOFTHSM_DIR}/token.json"; then
        echo "*** ${SOFTHSM_DIR} does not have the token ${SOFTHSM_TOKEN} of this suite: its keys are kept. Run with another ITEST_PROJECT, or remove the folder when nothing needs it" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# certificates
#
# The stack has a PKI of its own, issued on every run under the checked-in
# root of the infrastructure PKI (etc/dev/infra): the developer's
# ~/.trustyca/certs is never read or rewritten. The files are made world
# readable, since the service runs as nonroot and Redis as its own user;
# they are throw-away test certificates. `--ec-ca --store` add the ECDSA
# certificate Redis and PostgreSQL serve TLS with.
# ---------------------------------------------------------------------------
gen_certs() {
    # hsm-tool is installed by `make tools`
    export PATH="${PROJ_ROOT}/bin:${PATH}"
    if ! command -v hsm-tool >/dev/null 2>&1; then
        echo "*** hsm-tool not found: run 'make tools'" >&2
        exit 1
    fi

    rm -rf "$CITEST_DIR"
    mkdir -p "$CERT_DIR" "${CITEST_DIR}/root"
    tar -xzf "${PROJ_ROOT}/etc/dev/infra/root/trusty_infra_root.key.tar.gz" -C "${CITEST_DIR}/root"
    cp "${PROJ_ROOT}/etc/dev/infra/root/trusty_infra_root.pem" "${CITEST_DIR}/root/"
    cp "${PROJ_ROOT}/etc/dev/infra/root/trusty_infra_root.pem" "${CERT_DIR}/"

    "${PROJ_ROOT}/.project/gen_certs.sh" \
        --hsm-config inmem \
        --root-ca-config "${PROJ_ROOT}/etc/dev/infra/ca-config.infra_root.yaml" \
        --ca-config "${PROJ_ROOT}/etc/dev/infra/ca-config.infra_ca.yaml" \
        --output-dir "$CERT_DIR" \
        --csr-dir "${PROJ_ROOT}/etc/dev/infra/csr" \
        --csr-prefix trustyca_ \
        --out-prefix trustyca_ \
        --key-label citest_ \
        --san "$TEST_CERTS_SAN" \
        --root-ca "${CITEST_DIR}/root/trusty_infra_root.pem" \
        --root-ca-key "${CITEST_DIR}/root/trusty_infra_root.key" \
        --ca --ec-ca --bundle --server --peer --client --ra --aia --store \
        >"${CITEST_DIR}/gen_certs.log" 2>&1 || {
        echo "*** gen_certs.sh failed:" >&2
        cat "${CITEST_DIR}/gen_certs.log" >&2
        exit 1
    }
    rm -rf "${CITEST_DIR}/root"

    chmod 0755 "$CITEST_DIR" "$CERT_DIR"
    chmod 0644 "$CERT_DIR"/*
    echo "*** issued $(ls "$CERT_DIR" | wc -l) certificate files in ${CERT_DIR}"
}

# ---------------------------------------------------------------------------
# SoftHSM
#
# The offline instance keeps the root and the L1 CA in a PKCS#11 token (the
# key provider `hsm` of trustyca-config.citest-offline.yaml). A PKCS#11
# module is loaded into the process that uses it, so the module and a token
# are installed here, on the host, out of the image of the `softhsm` service
# of the dev stack, and the pod mounts the folder at the same path: the
# configuration of the token has absolute paths. `--force` replaces the token
# of an earlier run and erases its keys.
#
# The tool makes the files for this user only, and the service runs as
# nonroot: this throw-away token, its PIN and its module are opened to every
# user, and the token directory for writing too, since a key is a file there.
# ---------------------------------------------------------------------------
install_softhsm() {
    local image
    image="$(awk '/^  softhsm:/ {found=1} found && $1 == "image:" {print $2; exit}' "${PROJ_ROOT}/docker-compose.trustyca.yml")"

    hsm-tool softhsm install --force \
        --dir "$SOFTHSM_DIR" \
        --token "$SOFTHSM_TOKEN" \
        --image "$image" \
        >"${CITEST_DIR}/softhsm.log" 2>&1 || {
        echo "*** hsm-tool softhsm install failed; it needs Docker, x86-64 Linux, glibc 2.38 and the hsm-tool of 'make tools':" >&2
        cat "${CITEST_DIR}/softhsm.log" >&2
        exit 1
    }
    chmod -R a+rX "$SOFTHSM_DIR"
    chmod -R a+rwX "${SOFTHSM_DIR}/tokens"
    echo "*** installed SoftHSM from ${image} and the token ${SOFTHSM_TOKEN} in ${SOFTHSM_DIR}"
}

dump_logs() {
    local pod
    for pod in "${PODS[@]}"; do
        echo "*** trustyca: logs of ${pod}"
        compose logs --no-color --tail=400 "$pod" || true
    done
}

teardown() {
    if [[ -n "${ITEST_KEEP_UP:-}" ]]; then
        echo "*** ITEST_KEEP_UP set, leaving the '${PROJECT}' stack running"
        echo "*** tear it down with: docker compose -f $(pwd)/docker-compose.tester.yml -p ${PROJECT} down -v"
        return
    fi
    echo "*** trustyca: stopping the test environment"
    compose down -v --remove-orphans >/dev/null 2>&1 || true
}

check_owner

echo "*** trustyca: integration tests"
echo "***   project: ${PROJECT}"
echo "***   service: ${ITEST_IMAGE}:${ITEST_IMAGE_TAG}"
echo "***   tester : ${ITEST_TESTER_IMAGE}:${ITEST_IMAGE_TAG}"

# a leftover stack from an aborted run would silently reuse its old database
compose down -v --remove-orphans >/dev/null 2>&1 || true

gen_certs
install_softhsm

trap teardown EXIT

echo "*** trustyca: starting sql, redis and kms of the two instances"
compose up -d --wait sql sql-offline redis kms kms-offline

echo "*** trustyca: creating the trustycadb database of each instance"
compose run --rm --no-deps sql-init >/dev/null
compose run --rm --no-deps sql-offline-init >/dev/null

echo "*** trustyca: starting the service: ${PODS[*]}"
compose up -d "${PODS[@]}"

echo "*** trustyca: running the test suite"
set +e
compose run --rm --no-deps -T test-runner
EXIT_CODE=$?
set -e

if [[ $EXIT_CODE -ne 0 ]]; then
    dump_logs
fi

echo "*** trustyca: test exit code: ${EXIT_CODE}"
exit $EXIT_CODE
