#!/bin/bash
# Exercise the real command substitutions with two local CLI doubles.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export DEV_CA_DIR="$work/out"
mkdir "$work/bin"
cp "$(dirname "$0")/dev_ca.sh" "$work/bin/dev_ca.sh"
cat >"$work/bin/trustyca" <<'CLI'
#!/bin/bash
case "$*" in
    *"org list"*) echo '{"Orgs":[{"OrgName":"dev-root","OrgID":"1"},{"OrgName":"dev","OrgID":"2"}]}' ;;
    *"project list"*) echo '{"Projects":[{"Name":"root-certs","ID":"3"},{"Name":"l1-certs","ID":"4"}]}' ;;
    *"auth org "*) ;;
    *) echo "unknown tenant command $*" >&2; exit 90 ;;
esac
CLI
cat >"$work/bin/trustycactl" <<'CLI'
#!/bin/bash
set -eu
case "$*" in
    *"issuer list --limit 1") ;;
    *"issuer list "*"--label root "*) echo '{"Issuers":[{"ID":"5","ProjectID":"3","Status":2,"Certificate":"ROOT"}]}' ;;
    *"issuer list "*"--label l1 "*) echo '{"Issuers":[{"ID":"6","ProjectID":"4","Status":1,"CsrSha256":"request"}]}' ;;
    *"issuer list "*"--label issuing "*) echo '{"Issuers":[{"ID":"7","Status":2}]}' ;;
    *"profile list "*) echo '{}' ;;
    *"profile register "*) ;;
    *"issuer request "*) echo CSR >"$DEV_CA_DIR/l1.csr" ;;
    *"issuer sign "*)
        echo signed >>"$DEV_CA_DIR/signatures"
        echo LEAF >"$DEV_CA_DIR/l1.pem"
        : >"$DEV_CA_DIR/l1.chain.pem"
        echo ROOT >"$DEV_CA_DIR/l1.root.pem"
        echo '{"RequestSha256":"request","Certificate":{"Sha256":"digest"}}' ;;
    *"issuer activate "*)
        case "$ACTIVATION" in
            fail) exit 17 ;;
            pending) echo '{"ID":"6","Status":1}' ;;
            wrong) echo '{"ID":"8","Status":2}' ;;
            ok) echo '{"ID":"6","Status":2}' ;;
        esac ;;
    *) echo "unknown operator command $*" >&2; exit 91 ;;
esac
CLI
chmod +x "$work/bin/trustyca" "$work/bin/trustycactl"
for outcome in fail pending wrong ok; do
    status=0
    ACTIVATION="$outcome" bash "$work/bin/dev_ca.sh" >"$work/log" 2>&1 || status=$?
    [[ $status -lt 90 ]] || { cat "$work/log"; exit "$status"; }
    case "$outcome" in
        fail) [[ $status == 17 ]] ;;
        pending|wrong) [[ $status != 0 ]] ;;
        ok) [[ $status == 0 ]] ;;
    esac
    if [[ $outcome != ok ]] && grep -q 'issuer l1: activated' "$work/log"; then
        exit 1
    fi
    [[ $(cat "$DEV_CA_DIR/signatures") == signed ]]
    [[ $(cat "$DEV_CA_DIR/l1.pem") == LEAF ]]
done
# a folder with the root of another authority is refused, and keeps its file
echo OTHER >"$DEV_CA_DIR/root.pem"
status=0
ACTIVATION=ok bash "$work/bin/dev_ca.sh" >"$work/log" 2>&1 || status=$?
[[ $status == 1 ]] || { cat "$work/log"; exit 1; }
grep -q 'root of another authority' "$work/log"
[[ $(cat "$DEV_CA_DIR/root.pem") == OTHER ]]
