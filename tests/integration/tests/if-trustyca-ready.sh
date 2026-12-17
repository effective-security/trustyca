#!/bin/bash
#
# Waits for the pods of the service to answer, then execs the command given
# as arguments. The service image is distroless and can not run a health
# check of its own, so the wait happens here, in the test runner.

set -euo pipefail

TRUSTYCA_URL="${TRUSTYCA_URL:-https://api.local.trustyca.io:8880}"
TRUSTYCA_BACKEND_URL="${TRUSTYCA_BACKEND_URL:-https://ca.local.trustyca.io:8881}"
TRUSTYCA_OFFLINE_URL="${TRUSTYCA_OFFLINE_URL:-https://offline.local.trustyca.io:8880}"
TRUSTYCA_OFFLINE_BACKEND_URL="${TRUSTYCA_OFFLINE_BACKEND_URL:-https://offline.local.trustyca.io:8881}"
TRUSTYCA_TRUSTED_CA="${TRUSTYCA_TRUSTED_CA:-/opt/trustyca/certs/trusty_infra_root.pem}"
READY_TIMEOUT="${READY_TIMEOUT:-120}"

curl_opts=(--silent --show-error --fail --max-time 5 --cacert "$TRUSTYCA_TRUSTED_CA")
deadline=$(($(date +%s) + READY_TIMEOUT))

# wait_for <what> <command...> runs the command until it succeeds
wait_for() {
    local what="$1"
    shift
    echo "*** trustyca: waiting for ${what} (up to ${READY_TIMEOUT}s in all)"
    until "$@" >/dev/null 2>&1; do
        if [[ $(date +%s) -ge $deadline ]]; then
            echo "*** trustyca: ${what} did not become ready in ${READY_TIMEOUT}s" >&2
            exit 1
        fi
        echo "    not ready yet, retrying"
        sleep 3
    done
}

# the status routes of a listener are open to a probe
rest_ready() { curl "${curl_opts[@]}" "$1/v1/status/server"; }
# The REST probe says the listener answers; the CLI also dials the same
# port over gRPC. Wait for it here rather than letting the first test hit a
# dial timeout.
grpc_ready() { trustyca -s "$1" -r "$TRUSTYCA_TRUSTED_CA" --timeout 10 version; }

# the signing pod first: the web pod forwards to it
wait_for "the signing pod ${TRUSTYCA_BACKEND_URL}" rest_ready "$TRUSTYCA_BACKEND_URL"
wait_for "the web pod ${TRUSTYCA_URL}" rest_ready "$TRUSTYCA_URL"
wait_for "the gRPC end-point of the web pod" grpc_ready "$TRUSTYCA_URL"
wait_for "the offline instance ${TRUSTYCA_OFFLINE_URL}" rest_ready "$TRUSTYCA_OFFLINE_URL"
wait_for "the gRPC end-point of the offline instance" grpc_ready "$TRUSTYCA_OFFLINE_URL"
wait_for "the backend of the offline instance ${TRUSTYCA_OFFLINE_BACKEND_URL}" rest_ready "$TRUSTYCA_OFFLINE_BACKEND_URL"

echo "*** trustyca: ready"
exec "$@"
