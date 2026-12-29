# The operator drives the CA with trustycactl on the WFE. Its
# identity is a DPoP token of the wfe whose email the WFE lists under
# trustyca-admin (operator@trustyca.io, trustyca-config.citest.yaml): no
# client certificate is the operator, and neither is a bearer token or the
# DPoP token of another user. Lists span orgs unless filtered.
# Uses USER1_ORG and the bearer login of user1 from
# test_auth.sh.

dpop_login operator || return 1

info "the service starts with no issuer: an org registers the first one"
issuers=$(trustycactl_as operator --o json ca issuer list 2>&1) ||
    fail "ca issuer list failed: ${issuers}"
assert_eq "0" "$(jq -r '.Issuers // [] | length' <<<"$issuers")" "issuers of a new deployment, in every org"

info "the operator names the org without belonging to one"
operator_orgs=$(trustyca_as operator --o json org list) || fail "operator org list failed"
assert_eq "0" "$(jq -r '.Orgs // [] | length' <<<"$operator_orgs")" "operator has no org"
roots=$(trustycactl_as operator --o json ca root list --org "$USER1_ORG" 2>&1) ||
    fail "ca root list --org failed: ${roots}"
assert_eq "0" "$(jq -r '.Roots // [] | length' <<<"$roots")" "anchors of user1's org"
assert_fails_with "a profile mutation needs an explicit org" "--org" \
    trustycactl_as operator ca profile register --template server

info "the key providers and the profile catalog of the deployment"
# the one KMS of the stack takes the keys of every authority type
providers=$(trustycactl_as operator --o json ca providers 2>&1) ||
    fail "ca providers failed: ${providers}"
assert_eq "kms" "$(jq -r '.Providers[0].Name // empty' <<<"$providers")" "the key provider of the stack"
assert_eq "AWSKMS" "$(jq -r '.Providers[0].Manufacturer // empty' <<<"$providers")" "what holds the keys of the key provider"
# the catalog is the folder of ca.profile_catalog; a template is no profile
# of the org until it is copied
templates=$(trustycactl_as operator --o json ca profile templates 2>&1) ||
    fail "ca profile templates failed: ${templates}"
assert_eq "issuing_ca" "$(jq -r '[.Templates[].Label] | map(select(. == "issuing_ca")) | first // empty' <<<"$templates")" \
    "the issuing CA template"
assert_eq "0" "$(jq -r '[.Templates[] | select(.ID or .OrgID)] | length' <<<"$templates")" "a template belongs to no org"
profiles=$(trustycactl_as operator --o json ca profile list --org "$USER1_ORG" 2>&1) ||
    fail "ca profile list failed: ${profiles}"
assert_eq "0" "$(jq -r '.Profiles // [] | length' <<<"$profiles")" "profiles of user1's org before a copy"
copied=$(trustycactl_as operator --o json ca profile register --org "$USER1_ORG" \
    --template code_sign --label signer --issuer issuing --expiry 720h 2>&1) ||
    fail "ca profile register --template failed: ${copied}"
assert_eq "signer" "$(jq -r '.Label' <<<"$copied")" "the label of the copy"
assert_eq "code_sign" "$(jq -r '.Template' <<<"$copied")" "the template of the copy"
assert_eq "issuing" "$(jq -r '.IssuerLabel' <<<"$copied")" "the issuer of the copy"
assert_eq "720h" "$(jq -r '.Expiry' <<<"$copied")" "the expiry of the copy"
profile_id=$(jq -r '.ID' <<<"$copied")
all_profiles=$(trustycactl_as operator --o json ca profile list) || fail "ca profile list failed"
assert_eq "$USER1_ORG" "$(jq -r --arg id "$profile_id" '.Profiles[] | select(.ID == $id) | .OrgID' <<<"$all_profiles")" "unfiltered profiles include another org"
other_profiles=$(trustycactl_as operator --o json ca profile list --org "$USER1_SECOND_ORG") || fail "filtered profile list failed"
assert_eq "0" "$(jq -r '.Profiles // [] | length' <<<"$other_profiles")" "the org filter excludes the copy"
assert_fails_with "a template the server does not have" "profile template not found: nope" \
    trustycactl_as operator ca profile register --org "$USER1_ORG" --template nope --issuer issuing
trustycactl_as operator ca profile delete --org "$USER1_ORG" "$profile_id" >/dev/null ||
    fail "ca profile delete failed"

# Events are recorded asynchronously. Check the customer view, including
# the identity forwarded by Admin to the separate signing pod.
for event_type in ProfileRegistered ProfileDeleted; do
    actor=""
    for attempt in {1..20}; do
        events=$(trustyca_as user1 --o json event list --type "$event_type") || fail "event list failed"
        actor=$(jq -r --arg id "$profile_id" --arg org "$USER1_ORG" \
            '.Events[]? | select(.ReferenceID == $id and .OrgID == $org) | .Email' <<<"$events")
        [[ -n "$actor" ]] && break
        sleep 0.25
    done
    assert_eq "$(email_of operator)" "$actor" "operator recorded for $event_type in the customer org"
done

info "a ceremony between two orgs: the request, the certificate and the chain travel as files"
# the first org of user1 gets a root from the catalog, the second an issuing
# CA that the root signs: the two share no key and no row. Each step prints
# the SHA-256 the people of the other tier compare.
TIERS_DIR="${TRUSTYCA_WORKDIR}/tiers"
rm -rf "$TIERS_DIR" && mkdir -p "$TIERS_DIR"
NO_DIGEST="0000000000000000000000000000000000000000000000000000000000000000"
trustycactl_as operator ca profile register --org "$USER1_ORG" --template root_ca >/dev/null ||
    fail "the copy of the root_ca template failed"
root=$(trustycactl_as operator --o json ca issuer register --org "$USER1_ORG" \
    --label root --type Root --cn "CI Root CA" --profile root_ca 2>&1) ||
    fail "ca issuer register of the root failed: ${root}"
ROOT_ID=$(jq -r '.ID' <<<"$root")
ROOT_SKID=$(jq -r '.SKID' <<<"$root")
roots=$(trustycactl_as operator --o json ca root list) || fail "ca root list failed"
assert_eq "$USER1_ORG" "$(jq -r --arg skid "$ROOT_SKID" '.Roots[] | select(.SKID == $skid) | .OrgID' <<<"$roots")" "unfiltered roots include the new anchor"
assert_not_empty "$(jq -r '.Sha256 // empty' <<<"$root")" "the certificate of the root"
trustycactl_as operator ca profile register --org "$USER1_ORG" --template issuing_ca --issuer root >/dev/null ||
    fail "the copy of the issuing_ca template failed"

# the request step: a key and a request, no certificate
pending=$(trustycactl_as operator --o json ca issuer register --org "$USER1_SECOND_ORG" \
    --label issuing --type Issuing --cn "CI Issuing CA" 2>&1) ||
    fail "ca issuer register of the pending issuer failed: ${pending}"
PENDING_ID=$(jq -r '.ID' <<<"$pending")
REQUEST_SHA256=$(jq -r '.CsrSha256 // empty' <<<"$pending")
assert_eq "64" "${#REQUEST_SHA256}" "the length of the SHA-256 of the request"
assert_empty "$(jq -r '.Sha256 // empty' <<<"$pending")" "the certificate of a pending issuer"
requested=$(trustycactl_as operator ca issuer request --org "$USER1_SECOND_ORG" "$PENDING_ID" \
    --out "${TIERS_DIR}/issuing.csr" 2>&1) || fail "ca issuer request failed: ${requested}"
assert_contains "$requested" "$REQUEST_SHA256" "the digest the request step prints"
assert_contains "$(cat "${TIERS_DIR}/issuing.csr")" "BEGIN CERTIFICATE REQUEST" "the request file"
assert_fails_with "a request file that exists" "file exists and is not replaced" \
    trustycactl_as operator ca issuer request --org "$USER1_SECOND_ORG" "$PENDING_ID" --out "${TIERS_DIR}/issuing.csr"

# the signing step, in the org of the root
# sign_request <org> <profile> <digest> signs the request file with the root
sign_request() {
    trustycactl_as operator --o json ca issuer sign --org "$1" --issuer "$ROOT_ID" --profile "$2" \
        --request "${TIERS_DIR}/issuing.csr" --sha256 "$3" --label "second org issuing CA" \
        --certificate "${TIERS_DIR}/issuing.pem" --intermediates "${TIERS_DIR}/issuing.chain.pem" \
        --root "${TIERS_DIR}/issuing.root.pem"
}
assert_fails_with "a request with another digest" "the SHA-256 of the request does not match" \
    sign_request "$USER1_ORG" issuing_ca "$NO_DIGEST"
assert_fails_with "the root of another org" "issuer not found" \
    sign_request "$USER1_SECOND_ORG" issuing_ca "$REQUEST_SHA256"
# a profile of the root that signs no CA
trustycactl_as operator ca profile register --org "$USER1_ORG" --template server --issuer root >/dev/null ||
    fail "the copy of the server template failed"
assert_fails_with "a profile that is not a CA profile" "is not a CA profile" \
    sign_request "$USER1_ORG" server "$REQUEST_SHA256"
assert_fails "a refused signing step writes no file" test -e "${TIERS_DIR}/issuing.pem"
signed=$(sign_request "$USER1_ORG" issuing_ca "$REQUEST_SHA256" 2>&1) || fail "ca issuer sign failed: ${signed}"
CERT_SHA256=$(jq -r '.Certificate.Sha256 // empty' <<<"$signed")
assert_eq "$REQUEST_SHA256" "$(jq -r '.RequestSha256' <<<"$signed")" "the digest of the request that was signed"
assert_eq "64" "${#CERT_SHA256}" "the length of the SHA-256 of the certificate"
assert_eq "$USER1_ORG" "$(jq -r '.Certificate.OrgID' <<<"$signed")" "the org of the certificate record"
assert_eq "$ROOT_SKID" "$(jq -r '.Certificate.IKID' <<<"$signed")" "the issuer of the certificate"
assert_contains "$(cat "${TIERS_DIR}/issuing.pem")" "BEGIN CERTIFICATE" "the certificate file"
assert_contains "$(cat "${TIERS_DIR}/issuing.root.pem")" "BEGIN CERTIFICATE" "the root file"
assert_empty "$(cat "${TIERS_DIR}/issuing.chain.pem")" "the chain file when the root signed"
assert_fails_with "certificate files that exist" "file exists and is not replaced" \
    sign_request "$USER1_ORG" issuing_ca "$REQUEST_SHA256"
certs=$(trustycactl_as operator --o json ca cert list --org "$USER1_ORG" --ikid "$ROOT_SKID" 2>&1) ||
    fail "ca cert list failed: ${certs}"
assert_eq "1" "$(jq -r '.Certificates // [] | length' <<<"$certs")" "the certificates the root signed"

# the activation step, in the second org
activate_issuer() {
    trustycactl_as operator --o json ca issuer activate --org "$USER1_SECOND_ORG" "$PENDING_ID" --sha256 "$1" \
        --certificate "${TIERS_DIR}/issuing.pem" --intermediates "${TIERS_DIR}/issuing.chain.pem" \
        --root "${TIERS_DIR}/issuing.root.pem"
}
assert_fails_with "a certificate with another digest" "the SHA-256 of the certificate does not match" \
    activate_issuer "$NO_DIGEST"
activated=$(activate_issuer "$CERT_SHA256" 2>&1) || fail "ca issuer activate failed: ${activated}"
assert_eq "$CERT_SHA256" "$(jq -r '.Sha256' <<<"$activated")" "the certificate of the activated issuer"
assert_eq "$ROOT_SKID" "$(jq -r '.IKID' <<<"$activated")" "the issuer of the activated issuer"
assert_eq "$USER1_SECOND_ORG" "$(jq -r '.OrgID' <<<"$activated")" "the org of the activated issuer"
assert_empty "$(jq -r '.CsrSha256 // empty' <<<"$activated")" "the request of an active issuer"
assert_fails_with "the deletion of an issuer that was active" "issuer is not pending" \
    trustycactl_as operator ca issuer delete --org "$USER1_SECOND_ORG" "$PENDING_ID"

# a request that is given up: the pending issuer goes, and its label is free
given=$(trustycactl_as operator --o json ca issuer register --org "$USER1_SECOND_ORG" \
    --label given-up --type Issuing --cn "CI Given Up CA" 2>&1) ||
    fail "ca issuer register of the issuer to give up failed: ${given}"
GIVEN_ID=$(jq -r '.ID' <<<"$given")
assert_fails_with "the deletion of an issuer of another org" "issuer not found" \
    trustycactl_as operator ca issuer delete --org "$USER1_ORG" "$GIVEN_ID"
trustycactl_as operator ca issuer delete --org "$USER1_SECOND_ORG" "$GIVEN_ID" >/dev/null ||
    fail "ca issuer delete failed"
assert_fails_with "a deleted pending issuer" "issuer not found" \
    trustycactl_as operator ca issuer get --org "$USER1_SECOND_ORG" "$GIVEN_ID"
again=$(trustycactl_as operator --o json ca issuer register --org "$USER1_SECOND_ORG" \
    --label given-up --type Issuing --cn "CI Given Up CA" 2>&1) ||
    fail "the label of a deleted pending issuer is not free: ${again}"
assert_ne "$GIVEN_ID" "$(jq -r '.ID' <<<"$again")" "the issuer registered again"
trustycactl_as operator ca issuer delete --org "$USER1_SECOND_ORG" "$(jq -r '.ID' <<<"$again")" >/dev/null ||
    fail "ca issuer delete of the issuer registered again failed"

info "no other identity is the operator"
dpop_login user3 || return 1
# All three identities resolve to the ordinary user role on the WFE.
assert_fails_with "the DPoP token of a user" "user role not allowed" \
    trustycactl_as user3 ca root list --org "$USER1_ORG"
assert_fails_with "a bearer token" "user role not allowed" \
    trustycactl_as user1 ca root list --org "$USER1_ORG"
assert_fails_with "a client certificate" "user role not allowed" \
    env TRUSTYCA_STORAGE="${TRUSTYCA_USERS_DIR}/user1" TRUSTYCA_AUTH_TOKEN="" \
    trustycactl -s "$TRUSTYCA_URL" -r "$TRUSTYCA_TRUSTED_CA" \
    -c "${TRUSTYCA_TRUSTED_CA%/*}/trustyca_client.pem" -k "${TRUSTYCA_TRUSTED_CA%/*}/trustyca_client.key" \
    --timeout "$TRUSTYCA_CLI_TIMEOUT" ca root list --org "$USER1_ORG"
