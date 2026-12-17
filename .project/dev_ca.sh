#!/bin/bash
#
# dev_ca.sh makes the authority of a development instance in the service
# itself (`make dev-ca`). It is the playbook of a hierarchy of three tiers
# that share no key: the request of a CA goes to the tier that signs it as a
# file, and its certificate comes back as a file, as between two orgs or two
# instances (Documentation/design/authorities.md, sections 4 and 13.2).
#
#   org dev-root, project root-certs   the root                (provider root)
#   org dev-root, project l1-certs     the L1 CA               (provider root)
#   org dev, org-wide                  the issuing CA and the
#                                      profiles it signs with  (provider issuing)
#
# The files are written to DEV_CA_DIR, and stay there: the request, the
# certificate, the chain and the root of each signed tier, and root.pem, the
# trust anchor of the authority. A run continues where an earlier one
# stopped. Active issuers are kept. A Pending tier reuses its signed files
# when activation is retried.
#
# The caller is an operator: a DPoP login whose email the configuration
# lists under trustyca-admin (README.md, Certification Authority):
#
#   bin/trustycactl --storage ~/.trustyca dpop-key gen operator
#   bin/trustyca -s https://localhost:8880 auth login local+<email> --dpop-key default
#
# The run leaves the org `dev` selected in the stored login.
#
# Environment:
#   TRUSTYCA_URL          the wfe listener           (https://localhost:8880)
#   TRUSTYCA_BACKEND_URL  the backend listener       (https://localhost:8881)
#   TRUSTYCA_AIA_URL      the AIA listener, in the certificates
#                                                    (http://localhost:8888)
#   TRUSTYCA_STORAGE      the storage of the login   (~/.trustyca)
#   TRUSTYCA_TRUSTED_CA   the root of the listeners  (~/.trustyca/certs/trusty_infra_root.pem)
#   DEV_CA_DIR            the folder of the files    (~/.trustyca/dev-ca)
#   DEV_CA_ROOT_ORG       the org of the root and the L1 CA   (dev-root)
#   DEV_CA_ORG            the org of the issuing CA           (dev)
#   DEV_CA_SUBJECT        the organization of the subjects    (Trusty Dev)
#
set -euo pipefail

PROJ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." >/dev/null 2>&1 && pwd)"

WFE_URL="${TRUSTYCA_URL:-https://localhost:8880}"
BACKEND_URL="${TRUSTYCA_BACKEND_URL:-https://localhost:8881}"
AIA_URL="${TRUSTYCA_AIA_URL:-http://localhost:8888}"
STORAGE="${TRUSTYCA_STORAGE:-${HOME}/.trustyca}"
TRUSTED_CA="${TRUSTYCA_TRUSTED_CA:-${HOME}/.trustyca/certs/trusty_infra_root.pem}"
OUT_DIR="${DEV_CA_DIR:-${HOME}/.trustyca/dev-ca}"
ROOT_ORG_NAME="${DEV_CA_ROOT_ORG:-dev-root}"
ORG_NAME="${DEV_CA_ORG:-dev}"
SUBJECT_ORG="${DEV_CA_SUBJECT:-Trusty Dev}"

# the projects of the offline tiers, and the labels of the issuers
ROOT_PROJECT_NAME="root-certs"
L1_PROJECT_NAME="l1-certs"
ROOT_LABEL="root"
L1_LABEL="l1"
ISSUING_LABEL="issuing"
# the templates of the profile catalog: the three tiers, the responder of
# the issuing CA, and what the issuing CA signs
ROOT_PROFILE="root_ca"
L1_PROFILE="l1_ca"
ISSUING_PROFILE="issuing_ca"
OCSP_PROFILE="ocsp"
LEAF_PROFILES="server client peer data_encryption code_sign timestamp"

TRUSTYCA="${PROJ_ROOT}/bin/trustyca"
TRUSTYCACTL="${PROJ_ROOT}/bin/trustycactl"

log() { echo "*** $*"; }
die() {
    echo "dev-ca: $*" >&2
    exit 1
}

# cli runs the tenant CLI on the wfe listener, ctl the operator CLI on the
# backend listener, both with the stored login
cli() { "$TRUSTYCA" -s "$WFE_URL" -r "$TRUSTED_CA" --storage "$STORAGE" "$@"; }
ctl() { "$TRUSTYCACTL" -s "$BACKEND_URL" -r "$TRUSTED_CA" --storage "$STORAGE" "$@"; }

# scope <org> <project> prints the scope flags of a CA command
scope() {
    echo "--org $1"
    if [ -n "$2" ]; then
        echo "--project $2"
    fi
}

# ensure_org <name> <description> prints the ID of the org of the login with
# the name, created when there is none
ensure_org() {
    set -e
    local id
    id=$(cli --o json org list | jq -r --arg name "$1" '[.Orgs[]? | select(.OrgName == $name)][0].OrgID // empty')
    if [ -z "$id" ]; then
        id=$(cli --o json org create "$1" --description "$2" | jq -er '.ID | strings | select(length > 0)')
        log "org $1 created: ${id}" >&2
    fi
    echo "$id"
}

# ensure_project <org> <name> <description> prints the ID of the project of
# the org with the name, created when there is none. It selects the org.
ensure_project() {
    set -e
    local id
    cli auth org "$1" >/dev/null
    id=$(cli --o json project list --limit 500 | jq -r --arg name "$2" '[.Projects[]? | select(.Name == $name)][0].ID // empty')
    if [ -z "$id" ]; then
        id=$(cli --o json project create "$2" --description "$3" | jq -er '.ID | strings | select(length > 0)')
        log "project $2 created: ${id}" >&2
    fi
    echo "$id"
}

# ensure_profile <org> <project> <template> <issuer> copies a template of
# the catalog into the scope, bound to the issuer; an empty issuer keeps the
# one of the template
ensure_profile() {
    local org="$1" project="$2" template="$3" issuer="$4" found
    # shellcheck disable=SC2046
    found=$(ctl --o json ca profile list $(scope "$org" "$project") --limit 500 |
        jq -r --arg label "$template" --arg project "$project" \
            '[.Profiles[]? | select(.Label == $label and (.ProjectID // "") == $project)][0].ID // empty')
    if [ -n "$found" ]; then
        return 0
    fi
    # shellcheck disable=SC2046
    ctl ca profile register $(scope "$org" "$project") --template "$template" ${issuer:+--issuer "$issuer"} >/dev/null
    log "profile ${template} copied into org ${org}${project:+, project ${project}}"
}

# issuer_of <org> <project> <label> prints the issuer of the scope with the
# label as JSON, or nothing
issuer_of() {
    # shellcheck disable=SC2046
    ctl --o json ca issuer list --org "$1" ${2:+--project "$2"} --label "$3" --limit 10 |
        jq -c --arg project "$2" '[.Issuers[]? | select((.ProjectID // "") == $project)][0] // empty'
}

# urls prints the flags of the addresses the certificates an issuer signs
# carry: they are set before its first signing step
urls() {
    echo "--aia-url ${AIA_URL}/v1/cert/:ISSUER_ID"
    echo "--crl-url ${AIA_URL}/v1/crl/:ISSUER_ID"
}

# signed_tier <label> <type> <cn> <org> <project> <signer org> <signer project>
#   <signer label> <profile> [issuer flags...]
# makes an issuer whose certificate another scope signs, in three steps with
# files between them, and prints its JSON
signed_tier() {
    # Bash clears errexit in command substitutions by default.
    set -e
    local label="$1" typ="$2" cn="$3" org="$4" project="$5"
    local signer_org="$6" signer_project="$7" signer_label="$8" profile="$9"
    shift 9
    local issuer signer id signer_id digest signed cert_digest status activated tmp
    local base="${OUT_DIR}/${label}"
    local receipt="$base.signed.json"

    issuer=$(issuer_of "$org" "$project" "$label")
    if [ -z "$issuer" ]; then
        # the request step: a key in the provider of the tier and a request
        # shellcheck disable=SC2046
        issuer=$(ctl --o json ca issuer register $(scope "$org" "$project") \
            --label "$label" --type "$typ" --cn "$cn" --organization "$SUBJECT_ORG" "$@")
        log "issuer ${label}: key and request made" >&2
    fi
    id=$(jq -er '.ID | strings | select(length > 0)' <<<"$issuer")
    status=$(jq -er '.Status' <<<"$issuer")
    if [[ "$status" == 2 ]]; then
        echo "$issuer"
        return 0
    fi
    [[ "$status" == 1 ]] || die "issuer $label is neither pending nor active"
    digest=$(jq -er '.CsrSha256 | strings | select(length > 0)' <<<"$issuer")
    signer=$(issuer_of "$signer_org" "$signer_project" "$signer_label")
    signer_id=$(jq -er 'select(.Status == 2) | .ID | strings | select(length > 0)' <<<"$signer") ||
        die "no active issuer $signer_label in org $signer_org"

    if [[ ! -e "$receipt" ]]; then
        # Without a receipt an interrupted signing has an unknown outcome.
        # Do not discard its files or automatically ask for another signature.
        if [[ -e "$base.pem" || -e "$base.chain.pem" || -e "$base.root.pem" ]]; then
            die "check the existing signed files for $label before retrying"
        fi
        if [[ ! -s "$base.csr" ]]; then
            ctl ca issuer request --org "$org" ${project:+--project "$project"} "$id" --out "$base.csr" >/dev/null
        fi
        log "issuer $label: request $base.csr, SHA-256 $digest" >&2
        # shellcheck disable=SC2046
        signed=$(ctl --o json ca issuer sign $(scope "$signer_org" "$signer_project") \
            --issuer "$signer_id" --profile "$profile" \
            --request "$base.csr" --sha256 "$digest" --label "$cn" \
            --certificate "$base.pem" --intermediates "$base.chain.pem" --root "$base.root.pem")
        tmp=$(mktemp "$receipt.XXXXXX")
        jq -e --arg id "$id" --arg signer "$signer_id" --arg profile "$profile" \
            '{id: $id, signer: $signer, profile: $profile, csr: .RequestSha256, cert: .Certificate.Sha256}' \
            <<<"$signed" >"$tmp"
        mv "$tmp" "$receipt"
    fi

    # Activation verifies the certificate digest, chain and pending key.
    cert_digest=$(jq -er --arg id "$id" --arg signer "$signer_id" --arg profile "$profile" --arg csr "$digest" \
        'select(.id == $id and .signer == $signer and .profile == $profile and .csr == $csr) |
         .cert | strings | select(length > 0)' "$receipt") ||
        die "signed files do not match the pending issuer $label"
    [[ -s "$base.pem" && -f "$base.chain.pem" && -s "$base.root.pem" ]] ||
        die "incomplete signed files for $label"
    log "issuer $label: certificate $base.pem signed by $signer_label, SHA-256 $cert_digest" >&2
    activated=$(ctl --o json ca issuer activate --org "$org" ${project:+--project "$project"} "$id" \
        --sha256 "$cert_digest" --certificate "$base.pem" --intermediates "$base.chain.pem" --root "$base.root.pem")
    jq -e --arg id "$id" 'select(.ID == $id and .Status == 2)' <<<"$activated" ||
        die "issuer $label was not activated"
    log "issuer $label: activated" >&2
}

for tool in jq "$TRUSTYCA" "$TRUSTYCACTL"; do
    command -v "$tool" >/dev/null 2>&1 || die "${tool} not found: run 'make build', and install jq"
done
ctl ca issuer list --limit 1 >/dev/null 2>&1 ||
    die "the operator CLI is refused on ${BACKEND_URL}: start the service, and sign in as an operator with a DPoP key (README.md, Certification Authority)"
mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

log "the orgs and the projects of the tiers"
ROOT_ORG=$(ensure_org "$ROOT_ORG_NAME" "Root and L1 CA of the development authority")
DEV_ORG=$(ensure_org "$ORG_NAME" "Issuing CA of the development authority")
ROOT_PROJECT=$(ensure_project "$ROOT_ORG" "$ROOT_PROJECT_NAME" "The root CA")
L1_PROJECT=$(ensure_project "$ROOT_ORG" "$L1_PROJECT_NAME" "The L1 CA, which signs issuing CAs")

log "the root, in ${ROOT_ORG_NAME}/${ROOT_PROJECT_NAME}"
root=$(issuer_of "$ROOT_ORG" "$ROOT_PROJECT" "$ROOT_LABEL")
if [ -z "$root" ]; then
    ensure_profile "$ROOT_ORG" "$ROOT_PROJECT" "$ROOT_PROFILE" ""
    # shellcheck disable=SC2046
    root=$(ctl --o json ca issuer register --org "$ROOT_ORG" --project "$ROOT_PROJECT" \
        --label "$ROOT_LABEL" --type Root --cn "${SUBJECT_ORG} Root CA" --organization "$SUBJECT_ORG" \
        --profile "$ROOT_PROFILE" $(urls))
    log "issuer ${ROOT_LABEL}: self-signed"
fi
root_cert=$(jq -er 'select(.Status == 2 and .ID != null) | .Certificate | strings | select(length > 0)' <<<"$root")
# the folder holds the files of one authority: a root.pem of another one
# means the signed files next to it are not of this root either
if [[ -s "${OUT_DIR}/root.pem" && "$(cat "${OUT_DIR}/root.pem")" != "$root_cert" ]]; then
    die "${OUT_DIR}/root.pem is the root of another authority: use an empty DEV_CA_DIR"
fi
printf '%s\n' "$root_cert" >"${OUT_DIR}/root.pem"

log "the L1 CA, in ${ROOT_ORG_NAME}/${L1_PROJECT_NAME}: the root signs its request"
# the CA profile is a profile of the scope that signs with it
ensure_profile "$ROOT_ORG" "$ROOT_PROJECT" "$L1_PROFILE" "$ROOT_LABEL"
# shellcheck disable=SC2046
l1=$(signed_tier "$L1_LABEL" Intermediate "${SUBJECT_ORG} L1 CA" "$ROOT_ORG" "$L1_PROJECT" \
    "$ROOT_ORG" "$ROOT_PROJECT" "$ROOT_LABEL" "$L1_PROFILE" $(urls))

log "the issuing CA, in ${ORG_NAME}: the L1 CA signs its request"
ensure_profile "$ROOT_ORG" "$L1_PROJECT" "$ISSUING_PROFILE" "$L1_LABEL"
# the responder of the OCSP answers is a profile of any issuer that allows
# it: it is there before the issuer that names it
ensure_profile "$DEV_ORG" "" "$OCSP_PROFILE" ""
# shellcheck disable=SC2046
issuing=$(signed_tier "$ISSUING_LABEL" Issuing "${SUBJECT_ORG} Issuing CA" "$DEV_ORG" "" \
    "$ROOT_ORG" "$L1_PROJECT" "$L1_LABEL" "$ISSUING_PROFILE" $(urls) \
    --ocsp-url "${AIA_URL}/v1/ocspi/:ISSUER_ID" --ocsp-profile "$OCSP_PROFILE" \
    --allowed-profiles "$OCSP_PROFILE")

log "the profiles of the certificates the issuing CA signs"
for template in $LEAF_PROFILES; do
    ensure_profile "$DEV_ORG" "" "$template" "$ISSUING_LABEL"
done

cli auth org "$DEV_ORG" >/dev/null

summary() {
    jq -r '"  \(.Label)\t\(.ID)\t\(.SKID)\t\(.KeyProvider)\t\(.Subject)"' <<<"$1"
}
log "the development authority"
{
    echo "  LABEL	ID	SKID	PROVIDER	SUBJECT"
    summary "$root"
    summary "$l1"
    summary "$issuing"
} | column -t -s '	'
log "org ${ROOT_ORG_NAME}: ${ROOT_ORG} (projects ${ROOT_PROJECT_NAME}: ${ROOT_PROJECT}, ${L1_PROJECT_NAME}: ${L1_PROJECT})"
log "org ${ORG_NAME}: ${DEV_ORG}, selected in the stored login"
log "the trust anchor: ${OUT_DIR}/root.pem"
