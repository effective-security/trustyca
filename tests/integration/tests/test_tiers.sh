# A hierarchy over two instances of the service, as a deployment whose root
# is kept off the network runs it (Documentation/design/authorities.md).
#
# The offline instance holds the root and the L1 CA in an org of its
# operators, under a policy of two approvals: every operation on those
# authorities is a ceremony that one operator asks for, the other approves
# by its digest, and the first executes. The online instance, a web pod and
# a signing pod, holds the issuing CA of a tenant. The instances cannot
# reach each other: the request of the issuing CA goes to the offline
# instance as a file and its certificate comes back as files, carried by
# this script as a person carries them.
#
# Then a tenant signs and revokes through the wfe of the web pod, which
# forwards to the signing pod, and the AIA of the web pod answers for the
# issuing CA. The online instance has the certificates of the tiers above
# as the upstream CAs of the tenant: their CRLs are signed on the offline
# instance, carried as files and imported, and the AIA serves them where
# the certificates of the chain point. Uses the logins of user2
# (test_auth.sh) and of the operator of the online instance
# (test_operator.sh).

TIER_DIR="${TRUSTYCA_WORKDIR}/tier-files"
rm -rf "$TIER_DIR" && mkdir -p "$TIER_DIR"

# the statuses of a ceremony and of an issuer, as the JSON of the API has
# them
CEREMONY_PENDING=1
CEREMONY_APPROVED=2
CEREMONY_REJECTED=3
CEREMONY_EXECUTED=6
ISSUER_PENDING=1
ISSUER_ACTIVE=2
ISSUER_ARCHIVED=3
# pb.KeyProviderKind
KEY_PROVIDER_KMS=1
KEY_PROVIDER_PKCS11=2
ISSUER_EXTERNAL=5
# the mode of an address the server configures nothing for
TIER_URL_UNCONFIGURED=1

# ---------------------------------------------------------------------------
# the offline instance: its operators and their org
# ---------------------------------------------------------------------------

info "the offline instance requires invitations even for an operator email without DPoP"
assert_fails_with "uninvited bearer login" "you are not invited to any org" \
    on_offline trustyca_anon auth login "local+$(email_of operator)"

on_offline dpop_login operator || return 1
on_offline dpop_login operator2 || return 1

# offline_ctl <operator> <args...> is trustycactl on the WFE of the
# offline instance
offline_ctl() { on_offline trustycactl_as "$@"; }

info "the two instances share no secret: a token of one is no token of the other"
assert_fails_with "the token of the online operator on the offline instance" "unauthorized" \
    env TRUSTYCA_STORAGE="${TRUSTYCA_USERS_DIR}/operator" TRUSTYCA_AUTH_TOKEN="" \
    trustycactl -s "$TRUSTYCA_OFFLINE_URL" -r "$TRUSTYCA_TRUSTED_CA" \
    --timeout "$TRUSTYCA_CLI_TIMEOUT" ca issuer list

info "the offline instance starts with no issuer"
issuers=$(offline_ctl operator --o json ca issuer list 2>&1) ||
    fail "ca issuer list on the offline instance failed: ${issuers}"
assert_eq "0" "$(jq -r '.Issuers // [] | length' <<<"$issuers")" "issuers of the offline instance"

# the org of the authorities is the org of the first operator, and the
# second is a member who approves
created=$(on_offline trustyca_as operator --o json org create "Offline authorities") ||
    fail "creating the offline org failed"
ROOT_ORG=$(jq -r '.ID // empty' <<<"$created")
on_offline trustyca_as operator auth org "$ROOT_ORG" >/dev/null || fail "selecting the offline org failed"
assert_not_empty "$ROOT_ORG" "the org of the authorities"
member=$(on_offline trustyca_as operator --o json member add "$(email_of operator2)" Security 2>&1) ||
    fail "member add of the second operator failed: ${member}"

info "a pending invitation admits a viewer, then membership permits the next login"
invite=$(on_offline trustyca_as operator --o json member add "$(email_of viewer)" Viewer) ||
    fail "inviting the offline viewer failed"
assert_eq "$(email_of viewer)" "$(jq -r '.Invite.Email' <<<"$invite")" "pending invitation"
on_offline login viewer || return 1
assert_eq "$ROOT_ORG" "$(on_offline org_of viewer)" "org after accepting the invitation"
on_offline login viewer || return 1
assert_eq "$ROOT_ORG" "$(on_offline org_of viewer)" "org of a returning member"

info "the key providers of the offline instance take the keys of the tiers that sign CAs: a PKCS#11 token, then its KMS"
providers=$(offline_ctl operator --o json ca providers --org "$ROOT_ORG" 2>&1) ||
    fail "ca providers on the offline instance failed: ${providers}"
assert_eq "hsm,offline" "$(jq -r '[.Providers[].Name] | join(",")' <<<"$providers")" "the key providers of the offline instance"
assert_eq "SoftHSM,AWSKMS" "$(jq -r '[.Providers[].Manufacturer] | join(",")' <<<"$providers")" "what holds the keys of the key providers"
assert_eq "$KEY_PROVIDER_PKCS11,$KEY_PROVIDER_KMS" "$(jq -r '[.Providers[].Kind] | map(tostring) | join(",")' <<<"$providers")" "the kinds of the key providers"
assert_fails_with "the key of an issuing CA on the offline instance" "key provider" \
    offline_ctl operator ca issuer register --org "$ROOT_ORG" --label issuing --type Issuing --cn "CI Misplaced CA"

# ---------------------------------------------------------------------------
# the policy: two people for every operation on the authorities
# ---------------------------------------------------------------------------

info "a policy of two approvals"
policy=$(offline_ctl operator --o json ca policy get --org "$ROOT_ORG" 2>&1) ||
    fail "ca policy get failed: ${policy}"
assert_eq "1" "$(jq -r '.Approvals' <<<"$policy")" "the approvals of the default policy"
# the org has two members who can approve
assert_fails_with "a policy of more approvals than approvers" "members can approve" \
    offline_ctl operator ca policy set --org "$ROOT_ORG" --approvals 3
policy=$(offline_ctl operator --o json ca policy set --org "$ROOT_ORG" --approvals 2 2>&1) ||
    fail "ca policy set failed: ${policy}"
assert_eq "2" "$(jq -r '.Approvals' <<<"$policy")" "the approvals of the policy"

offline_ctl operator ca profile register --org "$ROOT_ORG" --template root_ca >/dev/null ||
    fail "the copy of the root_ca template failed"
# the URLs the certificates of the tiers below carry are those of the AIA
# that is on the network: the online one
upstream_urls=(
    --aia-url "${TRUSTYCA_AIA_URL}/v1/cert/:ISSUER_ID"
    --crl-url "${TRUSTYCA_AIA_URL}/v1/crl/:ISSUER_ID"
)
# the offline instance says so itself: its metadata is its configuration,
# not the address it is reached by, and it has no OCSP responder to name
metadata=$(offline_ctl operator --o json ca metadata 2>&1) ||
    fail "ca metadata on the offline instance failed: ${metadata}"
assert_eq "${TRUSTYCA_AIA_URL}/v1/cert/:ISSUER_ID" "$(jq -r '.IssuerURLs.AiaURL.Default' <<<"$metadata")" \
    "the AIA address the offline instance offers"
assert_eq "$TIER_URL_UNCONFIGURED" "$(jq -r '.IssuerURLs.OcspURL.Mode' <<<"$metadata")" \
    "the mode of the OCSP address of the offline instance"
assert_fails_with "an address of the offline instance itself" "CrlURL: the URL is not one of the URL templates the server allows" \
    offline_ctl operator ca issuer register --org "$ROOT_ORG" \
    --label root --type Root --cn "CI Offline Root CA" --organization "CI" --profile root_ca \
    --crl-url "http://offline.local.trustyca.io:8888/v1/crl/:ISSUER_ID" --ceremony
register_root() {
    offline_ctl operator --o json ca issuer register --org "$ROOT_ORG" \
        --label root --type Root --cn "CI Offline Root CA" --organization "CI" \
        --key-algo ECDSA --key-size 384 --profile root_ca "${upstream_urls[@]}" "$@"
}
assert_fails_with "a direct call under a policy of two" "a ceremony with 2 approvals is required" \
    register_root
assert_fails_with "lowering the policy alone" "a ceremony with 2 approvals is required" \
    offline_ctl operator ca policy set --org "$ROOT_ORG" --approvals 1

# ---------------------------------------------------------------------------
# the ceremonies of the offline instance
# ---------------------------------------------------------------------------

# approve_and_execute <ceremony JSON> [execute flags...] has the second
# operator approve the ceremony the first one asked for, by the digest of
# the answer, and the first one execute it; it prints the answer of the
# execution
approve_and_execute() {
    local ceremony="$1" id digest approved
    shift
    id=$(jq -r '.ID' <<<"$ceremony")
    digest=$(jq -r '.Digest' <<<"$ceremony")
    approved=$(offline_ctl operator2 --o json ca ceremony approve --org "$ROOT_ORG" "$id" --digest "$digest") ||
        return 1
    [[ "$(jq -r '.Status' <<<"$approved")" == "$CEREMONY_APPROVED" ]] || {
        echo "ceremony ${id} is not approved: ${approved}" >&2
        return 1
    }
    offline_ctl operator --o json ca ceremony execute --org "$ROOT_ORG" "$id" "$@"
}

info "the key ceremony of the root: asked, approved by another person, executed"
ceremony=$(register_root --ceremony --description "the root of the CI hierarchy" 2>&1) ||
    fail "the ceremony of the root was not created: ${ceremony}"
ROOT_CEREMONY=$(jq -r '.ID' <<<"$ceremony")
across=$(offline_ctl operator --o json ca ceremony list) || fail "ca ceremony list failed"
assert_eq "$(email_of operator)" "$(jq -r --arg id "$ROOT_CEREMONY" --arg org "$ROOT_ORG" \
    '.Ceremonies[] | select(.ID == $id and .OrgID == $org) | .Approvals[0].Email' <<<"$across")" "an unfiltered list includes approvals"
ROOT_DIGEST=$(jq -r '.Digest // empty' <<<"$ceremony")
assert_eq "$CEREMONY_PENDING" "$(jq -r '.Status' <<<"$ceremony")" "the status of a ceremony that waits"
assert_eq "64" "${#ROOT_DIGEST}" "the length of the digest of the frozen request"
assert_eq "2" "$(jq -r '.Required' <<<"$ceremony")" "the approvals the ceremony requires"
# the one who asks is the first approval
assert_eq "1" "$(jq -r '.Approvals | length' <<<"$ceremony")" "the approvals of a new ceremony"
assert_eq "$(email_of operator)" "$(jq -r '.Approvals[0].Email' <<<"$ceremony")" "the first approver"
# what a reviewer compares: the certificate that would be signed
assert_contains "$(jq -r '.Preview.Subject' <<<"$ceremony")" "CN=CI Offline Root CA" "the subject of the preview"
assert_eq "true" "$(jq -r '.Preview.IsCA' <<<"$ceremony")" "the preview of a CA"
assert_eq "hsm" "$(jq -r '.Preview.KeyProvider' <<<"$ceremony")" "the key provider of the preview"
# nothing was made
issuers=$(offline_ctl operator --o json ca issuer list --org "$ROOT_ORG")
assert_eq "0" "$(jq -r '.Issuers // [] | length' <<<"$issuers")" "issuers before the ceremony is executed"

assert_fails_with "an execution before the approvals" "the ceremony is Pending: 2 approvals are required" \
    offline_ctl operator ca ceremony execute --org "$ROOT_ORG" "$ROOT_CEREMONY"
assert_fails_with "a second approval of the same person" "already" \
    offline_ctl operator ca ceremony approve --org "$ROOT_ORG" "$ROOT_CEREMONY" --digest "$ROOT_DIGEST"
assert_fails_with "an approval of another digest" "digest" \
    offline_ctl operator2 ca ceremony approve --org "$ROOT_ORG" "$ROOT_CEREMONY" \
    --digest "0000000000000000000000000000000000000000000000000000000000000000"
# the record the second operator reads has the frozen request
shown=$(offline_ctl operator2 --o json ca ceremony get --org "$ROOT_ORG" "$ROOT_CEREMONY" 2>&1) ||
    fail "ca ceremony get failed: ${shown}"
assert_eq "$ROOT_DIGEST" "$(jq -r '.Digest' <<<"$shown")" "the digest the approver is shown"
assert_eq "root" "$(jq -r '.Request | fromjson | .Label' <<<"$shown")" "the label of the frozen request"

executed=$(approve_and_execute "$ceremony" 2>&1) || fail "the ceremony of the root failed: ${executed}"
assert_eq "$CEREMONY_EXECUTED" "$(jq -r '.Ceremony.Status' <<<"$executed")" "the status of the executed ceremony"
assert_eq "2" "$(jq -r '[.Ceremony.Approvals[] | .Principal] | unique | length' <<<"$executed")" "the people who approved"
ROOT_ID=$(jq -r '.Issuer.ID' <<<"$executed")
ROOT_SKID=$(jq -r '.Issuer.SKID' <<<"$executed")
ROOT_SHA256=$(jq -r '.Issuer.Sha256' <<<"$executed")
assert_eq "$ROOT_ID" "$(jq -r '.Ceremony.RefID' <<<"$executed")" "what the ceremony made"
assert_eq "$ISSUER_ACTIVE" "$(jq -r '.Issuer.Status' <<<"$executed")" "the status of the root"
assert_eq "hsm" "$(jq -r '.Issuer.KeyProvider' <<<"$executed")" "the key provider of the root"
assert_fails_with "a second execution" "the ceremony is Executed" \
    offline_ctl operator ca ceremony execute --org "$ROOT_ORG" "$ROOT_CEREMONY"

info "a ceremony that is rejected makes nothing"
ceremony=$(offline_ctl operator --o json ca issuer register --org "$ROOT_ORG" \
    --label rejected --type Root --cn "CI Rejected Root CA" --profile root_ca --ceremony 2>&1) ||
    fail "the ceremony to reject was not created: ${ceremony}"
rejected=$(offline_ctl operator2 --o json ca ceremony reject --org "$ROOT_ORG" "$(jq -r '.ID' <<<"$ceremony")" \
    --comment "one root is enough" 2>&1) || fail "ca ceremony reject failed: ${rejected}"
assert_eq "$CEREMONY_REJECTED" "$(jq -r '.Status' <<<"$rejected")" "the status of a rejected ceremony"
assert_fails_with "the execution of a rejected ceremony" "the ceremony is Rejected" \
    offline_ctl operator ca ceremony execute --org "$ROOT_ORG" "$(jq -r '.ID' <<<"$ceremony")"

info "the L1 CA: a key of the same instance, signed by the root in one ceremony"
offline_ctl operator ca profile register --org "$ROOT_ORG" --template l1_ca --issuer root >/dev/null ||
    fail "the copy of the l1_ca template failed"
ceremony=$(offline_ctl operator --o json ca issuer register --org "$ROOT_ORG" \
    --label l1 --type Intermediate --cn "CI Offline L1 CA" --organization "CI" \
    --parent "$ROOT_ID" --profile l1_ca "${upstream_urls[@]}" \
    --ceremony --description "the L1 CA, which signs the issuing CAs" 2>&1) ||
    fail "the ceremony of the L1 CA was not created: ${ceremony}"
assert_contains "$(jq -r '.Preview.Issuer' <<<"$ceremony")" "CN=CI Offline Root CA" "the issuer of the preview"
assert_eq "root" "$(jq -r '.Preview.SignerLabel' <<<"$ceremony")" "the signer of the preview"
executed=$(approve_and_execute "$ceremony" 2>&1) || fail "the ceremony of the L1 CA failed: ${executed}"
L1_ID=$(jq -r '.Issuer.ID' <<<"$executed")
L1_SKID=$(jq -r '.Issuer.SKID' <<<"$executed")
assert_eq "$ISSUER_ACTIVE" "$(jq -r '.Issuer.Status' <<<"$executed")" "the status of the L1 CA"
assert_eq "hsm" "$(jq -r '.Issuer.KeyProvider' <<<"$executed")" "the key provider of the L1 CA"

# ---------------------------------------------------------------------------
# the online instance: the issuing CA of a tenant asks for its certificate
# ---------------------------------------------------------------------------

TENANT_ORG=$(org_of user2)
assert_not_empty "$TENANT_ORG" "the org of the tenant"

info "the request step, on the online instance: a key in its KMS and a request file"
trustycactl_as operator ca profile register --org "$TENANT_ORG" --template ocsp >/dev/null ||
    fail "the copy of the ocsp template failed"
pending=$(trustycactl_as operator --o json ca issuer register --org "$TENANT_ORG" \
    --label issuing --type Issuing --cn "CI Tenant Issuing CA" --organization "CI" \
    --aia-url "${TRUSTYCA_AIA_URL}/v1/cert/:ISSUER_ID" --crl-url "${TRUSTYCA_AIA_URL}/v1/crl/:ISSUER_ID" \
    --ocsp-url "${TRUSTYCA_AIA_URL}/v1/ocspi/:ISSUER_ID" --ocsp-profile ocsp --allowed-profiles ocsp 2>&1) ||
    fail "ca issuer register of the issuing CA failed: ${pending}"
ISSUING_ID=$(jq -r '.ID' <<<"$pending")
REQUEST_SHA256=$(jq -r '.CsrSha256 // empty' <<<"$pending")
assert_eq "$ISSUER_PENDING" "$(jq -r '.Status' <<<"$pending")" "the status of the issuing CA before its certificate"
assert_eq "kms" "$(jq -r '.KeyProvider' <<<"$pending")" "the key provider of the issuing CA"
trustycactl_as operator ca issuer request --org "$TENANT_ORG" "$ISSUING_ID" --out "${TIER_DIR}/issuing.csr" >/dev/null ||
    fail "ca issuer request failed"

info "the signing step, on the offline instance: a ceremony of the L1 CA signs the request file"
# the offline instance knows nothing of the issuing CA but its request
assert_fails_with "the issuing CA on the offline instance" "not found" \
    offline_ctl operator ca issuer get --org "$ROOT_ORG" "$ISSUING_ID"
offline_ctl operator ca profile register --org "$ROOT_ORG" --template issuing_ca --issuer l1 >/dev/null ||
    fail "the copy of the issuing_ca template failed"
ceremony=$(offline_ctl operator --o json ca issuer sign --org "$ROOT_ORG" --issuer "$L1_ID" --profile issuing_ca \
    --request "${TIER_DIR}/issuing.csr" --sha256 "$REQUEST_SHA256" --label "the issuing CA of the tenant" \
    --ceremony --description "the certificate of the issuing CA of the tenant" 2>&1) ||
    fail "the ceremony of the signing step was not created: ${ceremony}"
# the approver compares the request the other tier read out and what would
# be signed for it
assert_eq "$REQUEST_SHA256" "$(jq -r '.Preview.RequestSha256' <<<"$ceremony")" "the digest of the request in the preview"
assert_contains "$(jq -r '.Preview.Subject' <<<"$ceremony")" "CN=CI Tenant Issuing CA" "the subject of the preview"
assert_contains "$(jq -r '.Preview.Issuer' <<<"$ceremony")" "CN=CI Offline L1 CA" "the issuer of the preview"
assert_eq "l1" "$(jq -r '.Preview.SignerLabel' <<<"$ceremony")" "the signer of the preview"
# nothing is signed before the execution
certs=$(offline_ctl operator --o json ca cert list --org "$ROOT_ORG" --ikid "$L1_SKID")
assert_eq "0" "$(jq -r '.Certificates // [] | length' <<<"$certs")" "certificates of the L1 CA before the execution"
signed=$(approve_and_execute "$ceremony" --certificate "${TIER_DIR}/issuing.pem" \
    --intermediates "${TIER_DIR}/issuing.chain.pem" --root "${TIER_DIR}/issuing.root.pem" 2>&1) ||
    fail "the ceremony of the signing step failed: ${signed}"
CERT_SHA256=$(jq -r '.IssuerCertificate.Certificate.Sha256 // empty' <<<"$signed")
ISSUING_CERT_ID=$(jq -r '.IssuerCertificate.Certificate.ID // empty' <<<"$signed")
assert_eq "64" "${#CERT_SHA256}" "the length of the SHA-256 of the signed certificate"
assert_eq "$REQUEST_SHA256" "$(jq -r '.IssuerCertificate.RequestSha256' <<<"$signed")" "the digest of the request that was signed"
assert_eq "$L1_SKID" "$(jq -r '.IssuerCertificate.Certificate.IKID' <<<"$signed")" "the issuer of the signed certificate"
assert_contains "$(cat "${TIER_DIR}/issuing.pem")" "BEGIN CERTIFICATE" "the certificate file"
assert_contains "$(cat "${TIER_DIR}/issuing.chain.pem")" "BEGIN CERTIFICATE" "the chain file: the L1 CA"
assert_contains "$(cat "${TIER_DIR}/issuing.root.pem")" "BEGIN CERTIFICATE" "the root file"
# the files are the chain of the offline tiers, to the root of its ceremony
fingerprint=$(openssl x509 -in "${TIER_DIR}/issuing.root.pem" -noout -fingerprint -sha256 |
    cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
assert_eq "$ROOT_SHA256" "$fingerprint" "the root of the files is the root of the offline instance"

info "the activation step, on the online instance: the files activate the issuing CA"
activated=$(trustycactl_as operator --o json ca issuer activate --org "$TENANT_ORG" "$ISSUING_ID" --sha256 "$CERT_SHA256" \
    --certificate "${TIER_DIR}/issuing.pem" --intermediates "${TIER_DIR}/issuing.chain.pem" \
    --root "${TIER_DIR}/issuing.root.pem" 2>&1) || fail "ca issuer activate failed: ${activated}"
assert_eq "$ISSUER_ACTIVE" "$(jq -r '.Status' <<<"$activated")" "the status of the issuing CA"
assert_eq "$L1_SKID" "$(jq -r '.IKID' <<<"$activated")" "the issuer of the issuing CA"
ISSUING_SKID=$(jq -r '.SKID' <<<"$activated")
# the online instance has no key of the tiers above: it has their
# certificates, as the upstream CAs of the tenant
issuers=$(trustycactl_as operator --o json ca issuer list --org "$TENANT_ORG")
assert_eq "issuing" "$(jq -r --argjson external "$ISSUER_EXTERNAL" \
    '[.Issuers[] | select(.Status != $external) | .Label] | join(",")' <<<"$issuers")" "the issuers of the tenant"
upstream=$(trustycactl_as operator --o json ca issuer list --org "$TENANT_ORG" --status External 2>&1) ||
    fail "ca issuer list of the upstream CAs failed: ${upstream}"
assert_eq "$(printf '%s\n' "$L1_SKID" "$ROOT_SKID" | sort | paste -sd, -)" \
    "$(jq -r '[.Issuers[].SKID] | sort | join(",")' <<<"$upstream")" "the upstream CAs of the tenant"
UPSTREAM_L1_ID=$(jq -r --arg skid "$L1_SKID" '.Issuers[] | select(.SKID == $skid) | .ID' <<<"$upstream")
assert_eq "upstream-${L1_SKID:0:16}" \
    "$(jq -r --arg skid "$L1_SKID" '.Issuers[] | select(.SKID == $skid) | .Label' <<<"$upstream")" "the label of an upstream CA"
assert_eq "" "$(jq -r '[.Issuers[] | .KeyProvider // empty] | join(",")' <<<"$upstream")" "the key providers of the upstream CAs"
# the certificate of the issuing CA points at the AIA of the online
# instance for the certificate of the CA that signed it, which serves it
L1_AIA_URL=$(openssl x509 -in "${TIER_DIR}/issuing.pem" -noout -text | grep -o 'CA Issuers - URI:[^ ]*' | cut -d: -f2-)
assert_eq "${TRUSTYCA_AIA_URL}/v1/cert/${L1_SKID}" "$L1_AIA_URL" "the AIA URL of the certificate of the issuing CA"
curl --silent --show-error --fail --max-time 30 -o "${TIER_DIR}/l1.served.der" "$L1_AIA_URL" ||
    fail "the certificate of the L1 CA was not served at ${L1_AIA_URL}"
assert_eq "$(openssl x509 -in "${TIER_DIR}/issuing.chain.pem" -noout -fingerprint -sha256)" \
    "$(openssl x509 -inform DER -in "${TIER_DIR}/l1.served.der" -noout -fingerprint -sha256)" \
    "the certificate the AIA serves for the L1 CA"
# an activation trusts the root it is given for that issuer; what the org
# publishes as its trust anchors is a decision of its own
roots=$(trustycactl_as operator --o json ca root list --org "$TENANT_ORG")
assert_eq "0" "$(jq -r '.Roots // [] | length' <<<"$roots")" "the trust anchors of the tenant before it registers one"
trustycactl_as operator ca root register --org "$TENANT_ORG" --certificate "${TIER_DIR}/issuing.root.pem" >/dev/null ||
    fail "ca root register failed"
roots=$(trustyca_as user2 --o json root list 2>&1) || fail "root list of the tenant failed: ${roots}"
assert_eq "$ROOT_SHA256" "$(jq -r '[.Roots[]?.Sha256] | join(",")' <<<"$roots")" "the trust anchors of the tenant"

# ---------------------------------------------------------------------------
# the tenant: its token signs and revokes through the web pod
# ---------------------------------------------------------------------------

info "a tenant signs server certificates through the wfe, which forwards to the signing pod"
trustycactl_as operator ca profile register --org "$TENANT_ORG" --template server --issuer issuing >/dev/null ||
    fail "the copy of the server template failed"
# new_server_request <name> makes a key and a request for <name>.ci.example.com
new_server_request() {
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "${TIER_DIR}/$1.key" -subj "/O=CI/CN=$1.ci.example.com" \
        -out "${TIER_DIR}/$1.csr" 2>/dev/null
}
for name in edge gone; do
    new_server_request "$name" || fail "the request of ${name} was not made"
done
edge=$(trustyca_as user2 --o json ca cert sign --profile server --csr "${TIER_DIR}/edge.csr" \
    --san edge.ci.example.com --label edge --out "${TIER_DIR}/edge.pem" 2>&1) ||
    fail "cert sign through the wfe failed: ${edge}"
assert_eq "$TENANT_ORG" "$(jq -r '.Certificate.OrgID' <<<"$edge")" "the org of the certificate: the org of the token"
assert_eq "$ISSUING_SKID" "$(jq -r '.Certificate.IKID' <<<"$edge")" "the issuer of the certificate"
gone=$(trustyca_as user2 --o json ca cert sign --profile server --csr "${TIER_DIR}/gone.csr" \
    --san gone.ci.example.com --label gone --out "${TIER_DIR}/gone.pem" 2>&1) ||
    fail "cert sign of the second certificate failed: ${gone}"
GONE_ID=$(jq -r '.Certificate.ID' <<<"$gone")
GONE_SERIAL=$(openssl x509 -in "${TIER_DIR}/gone.pem" -noout -serial | cut -d= -f2)
# the org of a call is the org of its token: a member of another org does
# not reach the certificates of this one
assert_fails_with "the certificate for a user of another org" "not found" \
    trustyca_as user1 ca cert revoke "$GONE_ID" --reason KeyCompromise
# the signing method of a tenant signs no CA certificate, whatever profile
# its org has
trustycactl_as operator ca profile register --org "$TENANT_ORG" --template issuing_ca --label sub_ca \
    --issuer issuing >/dev/null || fail "the copy of the issuing_ca template into the tenant failed"
assert_fails_with "a CA profile through the signing method of a tenant" "is a CA profile" \
    trustyca_as user2 ca cert sign --profile sub_ca --csr "${TIER_DIR}/issuing.csr"

info "the certificate verifies to the root of the offline instance"
cat "${TIER_DIR}/issuing.pem" "${TIER_DIR}/issuing.chain.pem" >"${TIER_DIR}/untrusted.pem"
verified=$(openssl verify -purpose sslserver -CAfile "${TIER_DIR}/issuing.root.pem" \
    -untrusted "${TIER_DIR}/untrusted.pem" "${TIER_DIR}/edge.pem" 2>&1) ||
    fail "openssl verify failed: ${verified}"
assert_contains "$verified" "edge.pem: OK" "openssl verify of the server certificate"
# the root alone is not enough, and neither is another root
assert_fails "a chain without the tiers between" \
    openssl verify -CAfile "${TIER_DIR}/issuing.root.pem" "${TIER_DIR}/edge.pem"
assert_fails "the root of the infrastructure PKI" \
    openssl verify -CAfile "$TRUSTYCA_TRUSTED_CA" -untrusted "${TIER_DIR}/untrusted.pem" "${TIER_DIR}/edge.pem"

info "the tenant revokes through the wfe, and the AIA of the web pod answers"
revoked=$(trustyca_as user2 --o json ca cert revoke "$GONE_ID" --reason KeyCompromise 2>&1) ||
    fail "cert revoke through the wfe failed: ${revoked}"
assert_not_empty "$(jq -r '.Revoked.RevokedAt // empty' <<<"$revoked")" "the time of the revocation"
status=$(trustyca_as user2 --o json cert status "$GONE_ID" 2>&1) || fail "cert status failed: ${status}"
assert_not_empty "$(jq -r '.RevokedAt // empty' <<<"$status")" "the revocation in the certificate information"

# OCSP at the URL the certificate carries: the AIA forwards the signing of
# the answer to the signing pod
OCSP_URL=$(openssl x509 -in "${TIER_DIR}/edge.pem" -noout -ocsp_uri)
assert_eq "${TRUSTYCA_AIA_URL}/v1/ocspi/${ISSUING_SKID}" "$OCSP_URL" "the OCSP URL of the certificate"
# the answer is signed by a responder certificate of the issuing CA, which
# verifies to the root through the tiers between
cat "${TIER_DIR}/untrusted.pem" "${TIER_DIR}/issuing.root.pem" >"${TIER_DIR}/hierarchy.pem"
# ocsp_status <name> [hash] [issuer] prints the answer for the certificate of
# <name>, at the URL it carries; the request names the issuer, issuing when it
# is left out, by the hash, SHA-1 when it is left out
ocsp_status() {
    openssl ocsp "-${2:-sha1}" -issuer "${TIER_DIR}/${3:-issuing}.pem" -cert "${TIER_DIR}/$1.pem" \
        -url "$(openssl x509 -in "${TIER_DIR}/$1.pem" -noout -ocsp_uri)" \
        -CAfile "${TIER_DIR}/hierarchy.pem" -no_nonce 2>&1
}
answer=$(ocsp_status edge) || fail "the OCSP request failed: ${answer}"
assert_contains "$answer" "Response verify OK" "the signature of the OCSP answer"
assert_contains "$answer" "edge.pem: good" "the OCSP status of a certificate in use"
answer=$(ocsp_status edge sha256) || fail "the OCSP request with SHA-256 failed: ${answer}"
assert_contains "$answer" "Response verify OK" "the signature of the OCSP answer to SHA-256"
assert_contains "$answer" "edge.pem: good" "the OCSP status by the SHA-256 hash of the issuer"
answer=$(ocsp_status gone) || fail "the OCSP request for the revoked certificate failed: ${answer}"
assert_contains "$answer" "gone.pem: revoked" "the OCSP status of the revoked certificate"
assert_contains "$answer" "keyCompromise" "the reason of the OCSP answer"

# the CRL at the URL the certificate carries
published=$(trustycactl_as operator --o json ca crl publish --org "$TENANT_ORG" --ikid "$ISSUING_SKID" --force 2>&1) ||
    fail "ca crl publish failed: ${published}"
CRL_URL=$(openssl x509 -in "${TIER_DIR}/edge.pem" -noout -ext crlDistributionPoints | grep -o 'http[^ ]*' | head -1)
assert_eq "${TRUSTYCA_AIA_URL}/v1/crl/${ISSUING_SKID}" "$CRL_URL" "the CRL URL of the certificate"
curl --silent --show-error --fail --max-time 30 -o "${TIER_DIR}/issuing.crl" "$CRL_URL" ||
    fail "the CRL was not served at ${CRL_URL}"
crl=$(openssl crl -inform DER -in "${TIER_DIR}/issuing.crl" -noout -text \
    -CAfile "${TIER_DIR}/issuing.pem" 2>&1) || fail "the CRL does not parse: ${crl}"
assert_contains "$crl" "verify OK" "the signature of the CRL"
assert_contains "$(tr 'a-f' 'A-F' <<<"$crl")" "$(tr 'a-f' 'A-F' <<<"$GONE_SERIAL")" "the revoked serial in the CRL"
# the certificate of the issuing CA, at the AIA URL the certificate carries
AIA_ISSUER_URL=$(openssl x509 -in "${TIER_DIR}/edge.pem" -noout -text | grep -o 'CA Issuers - URI:[^ ]*' | cut -d: -f2-)
assert_eq "URI:${TRUSTYCA_AIA_URL}/v1/cert/${ISSUING_SKID}" "URI:${AIA_ISSUER_URL#URI:}" "the AIA URL of the certificate"

# ---------------------------------------------------------------------------
# the CRLs of the offline tiers: signed there, carried as files, served by
# the online instance
# ---------------------------------------------------------------------------

info "an upstream CA signs nothing on the online instance, and stays while an issuer is under it"
L1_CRL_URL=$(openssl x509 -in "${TIER_DIR}/issuing.pem" -noout -ext crlDistributionPoints | grep -o 'http[^ ]*' | head -1)
assert_eq "${TRUSTYCA_AIA_URL}/v1/crl/${L1_SKID}" "$L1_CRL_URL" "the CRL URL of the certificate of the issuing CA"
ROOT_CRL_URL=$(openssl x509 -in "${TIER_DIR}/issuing.chain.pem" -noout -ext crlDistributionPoints | grep -o 'http[^ ]*' | head -1)
assert_eq "${TRUSTYCA_AIA_URL}/v1/crl/${ROOT_SKID}" "$ROOT_CRL_URL" "the CRL URL of the certificate of the L1 CA"
assert_fails "the CRL of the L1 CA before its import" \
    curl --silent --fail --max-time 30 -o /dev/null "$L1_CRL_URL"
assert_fails_with "publishing the CRL of an upstream CA" "issuer is external" \
    trustycactl_as operator ca crl publish --org "$TENANT_ORG" --ikid "$L1_SKID" --force
assert_fails_with "removing an upstream CA with an issuer under it" "an issuer of the org is under the upstream CA" \
    trustycactl_as operator ca issuer delete --org "$TENANT_ORG" "$UPSTREAM_L1_ID"
summary=$(trustycactl_as operator --o json ca summary --org "$TENANT_ORG" 2>&1) ||
    fail "ca summary of the tenant failed: ${summary}"
assert_eq "2" "$(jq -r --argjson external "$ISSUER_EXTERNAL" \
    '[.Issuers[] | select(.Status == $external) | .Count] | add' <<<"$summary")" "the upstream CAs in the summary"

# offline_crl <ikid> <file> publishes the CRL of an authority of the
# offline instance and writes it to a file, to carry to the tiers under it
offline_crl() {
    offline_ctl operator ca crl publish --org "$ROOT_ORG" --ikid "$1" --force >/dev/null &&
        offline_ctl operator ca crl get --org "$ROOT_ORG" --ikid "$1" --out "$2" >/dev/null
}
# served_crl <url> <name> fetches a CRL the online instance serves to
# <name>.crl, and prints it after its signature is checked with <name>.ca.pem
served_crl() {
    curl --silent --show-error --fail --max-time 30 -o "${TIER_DIR}/$2.crl" "$1" || return 1
    openssl crl -inform DER -in "${TIER_DIR}/$2.crl" -noout -text -CAfile "${TIER_DIR}/$2.ca.pem" 2>&1
}
openssl x509 -in "${TIER_DIR}/issuing.chain.pem" -out "${TIER_DIR}/l1.served.ca.pem"
cp "${TIER_DIR}/issuing.root.pem" "${TIER_DIR}/root.served.ca.pem"

info "the CRLs of the L1 CA and of the root: published offline, imported online"
offline_crl "$L1_SKID" "${TIER_DIR}/l1.crl.pem" || fail "the CRL of the L1 CA was not written"
offline_crl "$ROOT_SKID" "${TIER_DIR}/root.crl.pem" || fail "the CRL of the root was not written"
assert_fails_with "a CRL file that exists" "file exists and is not replaced" \
    offline_ctl operator ca crl get --org "$ROOT_ORG" --ikid "$L1_SKID" --out "${TIER_DIR}/l1.crl.pem"
# an org brings the CRLs of the CAs above its own issuers only
assert_fails_with "the CRL of a tier of another org" "no upstream CA of the org signed the CRL" \
    trustyca_as user1 ca crl import "${TIER_DIR}/l1.crl.pem"
# the tenant imports through the wfe, with its own login
imported=$(trustyca_as user2 --o json ca crl import "${TIER_DIR}/l1.crl.pem" 2>&1) ||
    fail "crl import of the tenant failed: ${imported}"
L1_CRL_NUMBER=$(jq -r '.Crl.Number // empty' <<<"$imported")
assert_not_empty "$L1_CRL_NUMBER" "the number of the imported CRL"
assert_eq "$L1_SKID" "$(jq -r '.Crl.IKID' <<<"$imported")" "the issuer of the imported CRL"
assert_eq "$TENANT_ORG" "$(jq -r '.Crl.OrgID' <<<"$imported")" "the org of the imported CRL"
assert_eq "$UPSTREAM_L1_ID" "$(jq -r '.Crl.IssuerID' <<<"$imported")" "the upstream CA of the imported CRL"
assert_fails_with "the same CRL again" "not newer than the stored one" \
    trustycactl_as operator ca crl import --org "$TENANT_ORG" "${TIER_DIR}/l1.crl.pem"
# the operator imports the CRL of the root, in DER as a distribution point
# serves it
openssl crl -in "${TIER_DIR}/root.crl.pem" -outform DER -out "${TIER_DIR}/root.crl.der" ||
    fail "the CRL of the root was not converted"
imported=$(trustycactl_as operator --o json ca crl import --org "$TENANT_ORG" "${TIER_DIR}/root.crl.der" 2>&1) ||
    fail "ca crl import of the root CRL failed: ${imported}"
assert_eq "$ROOT_SKID" "$(jq -r '.Crl.IKID' <<<"$imported")" "the issuer of the CRL of the root"
# a CRL of the issuing CA is not imported: the instance that has the key
# publishes it
openssl crl -inform DER -in "${TIER_DIR}/issuing.crl" -out "${TIER_DIR}/issuing.crl.pem"
assert_fails_with "the CRL of an issuer of the instance" "its CRL is published, not imported" \
    trustyca_as user2 ca crl import "${TIER_DIR}/issuing.crl.pem"

info "the online instance serves the CRLs where the certificates of the chain point"
crl=$(served_crl "$L1_CRL_URL" l1.served) || fail "the CRL of the L1 CA was not served: ${crl}"
assert_contains "$crl" "verify OK" "the signature of the CRL of the L1 CA"
assert_contains "$crl" "No Revoked Certificates" "the CRL of the L1 CA before a revocation"
crl=$(served_crl "$ROOT_CRL_URL" root.served) || fail "the CRL of the root was not served: ${crl}"
assert_contains "$crl" "verify OK" "the signature of the CRL of the root"
shown=$(trustyca_as user2 --o json crl get "$L1_SKID" 2>&1) || fail "crl get of the upstream CA failed: ${shown}"
assert_eq "$L1_CRL_NUMBER" "$(jq -r '.Crl.Number' <<<"$shown")" "the number of the CRL in the certificate information"

# verify_revocation <name> verifies the certificate of <name> as a relying
# party that checks every tier of the chain against the CRLs it fetched
chain_crls=(issuing l1.served root.served)
verify_revocation() {
    local crl
    for crl in "${chain_crls[@]}"; do
        openssl crl -inform DER -in "${TIER_DIR}/${crl}.crl"
    done >"${TIER_DIR}/crls.pem"
    openssl verify -crl_check_all -CAfile "${TIER_DIR}/issuing.root.pem" -untrusted "${TIER_DIR}/untrusted.pem" \
        -CRLfile "${TIER_DIR}/crls.pem" "${TIER_DIR}/$1.pem" 2>&1
}
verified=$(verify_revocation edge) || fail "the chain does not verify with the CRLs of every tier: ${verified}"
assert_contains "$verified" "edge.pem: OK" "the certificate with the CRLs of every tier"
assert_fails_with "the revoked certificate with the CRLs of every tier" "certificate revoked" \
    verify_revocation gone

# ---------------------------------------------------------------------------
# the renewal of the issuing CA: another key under its label, signed by the
# offline L1 CA, which replaces it when it is activated
# ---------------------------------------------------------------------------

info "a second issuing CA waits under the label of the first, which signs until it is replaced"
register_renewal() {
    trustycactl_as operator --o json ca issuer register --org "$TENANT_ORG" \
        --label issuing --type Issuing --cn "CI Tenant Issuing CA 2" --organization "CI" "$@"
}
assert_fails_with "a pending issuer that names the one to replace" "a Pending issuer replaces nothing" \
    register_renewal --replace "$ISSUING_ID"
pending=$(register_renewal 2>&1) || fail "ca issuer register of the renewal failed: ${pending}"
RENEWED_ID=$(jq -r '.ID' <<<"$pending")
RENEWED_REQUEST_SHA256=$(jq -r '.CsrSha256 // empty' <<<"$pending")
assert_eq "$ISSUER_PENDING" "$(jq -r '.Status' <<<"$pending")" "the status of the renewal before its certificate"
assert_ne "$ISSUING_ID" "$RENEWED_ID" "the renewal is an issuer of its own"
assert_fails_with "a second pending issuer with the label" "already" register_renewal
trustycactl_as operator ca issuer request --org "$TENANT_ORG" "$RENEWED_ID" --out "${TIER_DIR}/renewed.csr" >/dev/null ||
    fail "ca issuer request of the renewal failed"
ceremony=$(offline_ctl operator --o json ca issuer sign --org "$ROOT_ORG" --issuer "$L1_ID" --profile issuing_ca \
    --request "${TIER_DIR}/renewed.csr" --sha256 "$RENEWED_REQUEST_SHA256" --label "the renewed issuing CA of the tenant" \
    --ceremony --description "the renewal of the issuing CA of the tenant" 2>&1) ||
    fail "the ceremony of the renewal was not created: ${ceremony}"
signed=$(approve_and_execute "$ceremony" --certificate "${TIER_DIR}/renewed.pem" \
    --intermediates "${TIER_DIR}/renewed.chain.pem" --root "${TIER_DIR}/renewed.root.pem" 2>&1) ||
    fail "the ceremony of the renewal failed: ${signed}"
RENEWED_SHA256=$(jq -r '.IssuerCertificate.Certificate.Sha256 // empty' <<<"$signed")

# sign_server <name> has the tenant sign a server certificate by the label of
# the issuing CA, and prints the key identifier of the issuer that signed
sign_server() {
    local res
    new_server_request "$1" || return 1
    res=$(trustyca_as user2 --o json ca cert sign --profile server --csr "${TIER_DIR}/$1.csr" \
        --san "$1.ci.example.com" --label "$1" --out "${TIER_DIR}/$1.pem" 2>&1) || {
        echo "$res" >&2
        return 1
    }
    jq -r '.Certificate.IKID' <<<"$res"
}
signer=$(sign_server before) || fail "cert sign before the activation failed"
assert_eq "$ISSUING_SKID" "$signer" "the issuer of a certificate before the activation"

info "the activation replaces the issuing CA: it names the issuer that it archives"
activate_renewal() {
    trustycactl_as operator --o json ca issuer activate --org "$TENANT_ORG" "$RENEWED_ID" --sha256 "$RENEWED_SHA256" \
        --certificate "${TIER_DIR}/renewed.pem" --intermediates "${TIER_DIR}/renewed.chain.pem" \
        --root "${TIER_DIR}/renewed.root.pem" "$@"
}
assert_fails_with "an activation that does not name the active issuer" "issuer label is already registered" \
    activate_renewal
activated=$(activate_renewal --replace "$ISSUING_ID" 2>&1) || fail "the activation of the renewal failed: ${activated}"
assert_eq "$ISSUER_ACTIVE" "$(jq -r '.Status' <<<"$activated")" "the status of the renewed issuing CA"
RENEWED_SKID=$(jq -r '.SKID' <<<"$activated")
assert_ne "$ISSUING_SKID" "$RENEWED_SKID" "the renewed issuing CA has a key of its own"
assert_eq "ocsp" "$(jq -r '.Config.DelegatedOcspProfile' <<<"$activated")" "the settings of the replaced issuer"
shown=$(trustycactl_as operator --o json ca issuer get --org "$TENANT_ORG" "$ISSUING_ID" 2>&1) ||
    fail "ca issuer get of the replaced issuer failed: ${shown}"
assert_eq "$ISSUER_ARCHIVED" "$(jq -r '.Status' <<<"$shown")" "the status of the replaced issuer"
# the profile names the issuing CA by its label: nothing changes for the
# tenant
signer=$(sign_server after) || fail "cert sign after the activation failed"
assert_eq "$RENEWED_SKID" "$signer" "the issuer of a certificate after the activation"

info "the certificates of both issuers verify, and the replaced one answers for its own"
cat "${TIER_DIR}/renewed.pem" >>"${TIER_DIR}/untrusted.pem"
cat "${TIER_DIR}/renewed.pem" >>"${TIER_DIR}/hierarchy.pem"
for ikid in "$ISSUING_SKID" "$RENEWED_SKID"; do
    trustycactl_as operator ca crl publish --org "$TENANT_ORG" --ikid "$ikid" --force >/dev/null ||
        fail "ca crl publish of ${ikid} failed"
done
for name in issuing:before renewed:after; do
    url=$(openssl x509 -in "${TIER_DIR}/${name#*:}.pem" -noout -ext crlDistributionPoints | grep -o 'http[^ ]*' | head -1)
    curl --silent --show-error --fail --max-time 30 -o "${TIER_DIR}/${name%:*}.crl" "$url" ||
        fail "the CRL was not served at ${url}"
done
chain_crls+=(renewed)
for name in edge before after; do
    verified=$(verify_revocation "$name") || fail "${name} does not verify with the CRLs of every tier: ${verified}"
    assert_contains "$verified" "${name}.pem: OK" "the certificate ${name} with the CRLs of every tier"
done
assert_fails_with "the certificate the replaced issuer revoked" "certificate revoked" verify_revocation gone
for name in edge:issuing:good gone:issuing:revoked after:renewed:good; do
    IFS=: read -r cert issuer want <<<"$name"
    answer=$(ocsp_status "$cert" sha1 "$issuer") || fail "the OCSP request for ${cert} failed: ${answer}"
    assert_contains "$answer" "Response verify OK" "the signature of the OCSP answer for ${cert}"
    assert_contains "$answer" "${cert}.pem: ${want}" "the OCSP status of ${cert}"
done

info "the offline tier revokes the issuing CA: relying parties learn it from the CRL the tenant imports"
assert_not_empty "$ISSUING_CERT_ID" "the certificate of the issuing CA on the offline instance"
offline_ctl operator ca cert revoke --org "$ROOT_ORG" "$ISSUING_CERT_ID" --reason CessationOfOperation >/dev/null ||
    fail "ca cert revoke of the issuing CA failed"
offline_crl "$L1_SKID" "${TIER_DIR}/l1.revoked.crl.pem" || fail "the CRL with the revocation was not written"
imported=$(trustyca_as user2 --o json ca crl import "${TIER_DIR}/l1.revoked.crl.pem" 2>&1) ||
    fail "crl import of the CRL with the revocation failed: ${imported}"
[[ "$(jq -r '.Crl.Number' <<<"$imported")" -gt "$L1_CRL_NUMBER" ]] ||
    fail "the CRL number did not grow: ${imported}"
# the CRL of an upstream CA only moves forward
assert_fails_with "the CRL from before the revocation" "not newer than the stored one" \
    trustyca_as user2 ca crl import "${TIER_DIR}/l1.crl.pem"
crl=$(served_crl "$L1_CRL_URL" l1.served) || fail "the CRL with the revocation was not served: ${crl}"
assert_contains "$crl" "verify OK" "the signature of the CRL with the revocation"
ISSUING_SERIAL=$(openssl x509 -in "${TIER_DIR}/issuing.pem" -noout -serial | cut -d= -f2)
assert_contains "$(tr 'a-f' 'A-F' <<<"$crl")" "$(tr 'a-f' 'A-F' <<<"$ISSUING_SERIAL")" "the serial of the issuing CA in the CRL"
assert_fails_with "a certificate of the revoked issuing CA" "certificate revoked" \
    verify_revocation edge
verified=$(verify_revocation after) || fail "the renewed issuing CA does not outlive the replaced one: ${verified}"
assert_contains "$verified" "after.pem: OK" "a certificate of the renewed issuing CA"
