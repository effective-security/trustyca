# A customer builds its authorities with `trustyca ca`, in the org of its
# token, as Documentation/LOCAL_TESTING.md walks through it: no operator
# makes a change. Alice owns two orgs. In offline-org the root and the L1 CA
# are in projects of their own, under a policy of two approvals that Bob, a
# Security officer, gives; the L1 CA gets its certificate from the root in
# three steps with files between the projects. In acme the issuing CA is
# signed by the L1 CA of offline-org, as Alice switches between the orgs,
# and signs a server certificate that openssl verifies to the root. Then
# the operator lists what the customer made, and publishes a CRL for it.
#
# The roles of the org apply: Bob approves but makes no issuer, nobody
# approves twice, an org Bob has no grant in is refused, and no request of
# `trustyca` names an org. Runs on the online instance, after the other
# tests: it adds issuers, which test_operator.sh counts.

CUSTOMER_DIR="${TRUSTYCA_WORKDIR}/customer-files"
rm -rf "$CUSTOMER_DIR" && mkdir -p "$CUSTOMER_DIR"

# the statuses of a ceremony and of an issuer, as the JSON of the API has
# them
CUSTOMER_CEREMONY_EXECUTED=6
CUSTOMER_ISSUER_PENDING=1
CUSTOMER_ISSUER_ACTIVE=2
# the mode of an address the server lists the URL templates of
CUSTOMER_URL_RESTRICTED=3

# alice and bob are trustyca_as alice and bob; each keeps its own token
alice() { trustyca_as alice "$@"; }
bob() { trustyca_as bob "$@"; }

# approve_execute <project> <ceremony JSON> [execute flags...]: Bob
# approves the digest the ceremony was created with, and Alice executes it;
# prints the answer of the execution
approve_execute() {
    local project="$1" ceremony="$2" id digest approved
    shift 2
    id=$(jq -r '.ID' <<<"$ceremony")
    digest=$(jq -r '.Digest' <<<"$ceremony")
    approved=$(bob --o json ca ceremony approve --project "$project" "$id" --digest "$digest" \
        --comment "compared with Alice") || return 1
    alice --o json ca ceremony execute --project "$project" "$id" "$@"
}

aia_urls=(
    --aia-url "${TRUSTYCA_AIA_URL}/v1/cert/:ISSUER_ID"
    --crl-url "${TRUSTYCA_AIA_URL}/v1/crl/:ISSUER_ID"
)

# ---------------------------------------------------------------------------
# offline-org: the org, its projects and its policy
# ---------------------------------------------------------------------------

login alice || return 1
login bob || return 1

info "Alice creates offline-org with a project for the root and one for the L1 CA"
created=$(alice --o json org create offline-org --description "Offline root and L1 CA" 2>&1) ||
    fail "org create failed: ${created}"
OFFLINE_ORG=$(jq -r '.ID // empty' <<<"$created")
assert_not_empty "$OFFLINE_ORG" "offline-org"
alice auth org "$OFFLINE_ORG" >/dev/null || fail "selecting offline-org failed"
ROOT_P=$(alice --o json project create offline-root --description "The root CA" | jq -r '.ID // empty')
L1_P=$(alice --o json project create offline-l1 --description "The L1 CA" | jq -r '.ID // empty')
assert_not_empty "$ROOT_P" "the project of the root"
assert_not_empty "$L1_P" "the project of the L1 CA"

info "no command of the customer names an org: the org is the one of the token"
assert_fails_with "--org on trustyca" "unknown flag --org" \
    alice ca issuer list --org "$OFFLINE_ORG"

info "Bob is the Security officer, and every operation on the authorities takes two people"
alice member add "$(email_of bob)" Security >/dev/null || fail "member add of Bob failed"
bob auth org "$OFFLINE_ORG" >/dev/null || fail "Bob selecting offline-org failed"
assert_fails_with "a Security officer sets no policy" "insufficient role" \
    bob ca policy set --approvals 2
policy=$(alice --o json ca policy set --approvals 2 2>&1) || fail "ca policy set failed: ${policy}"
assert_eq "2" "$(jq -r '.Approvals' <<<"$policy")" "the approvals of the policy of offline-org"

# ---------------------------------------------------------------------------
# offline-root: the root CA, made by a ceremony
# ---------------------------------------------------------------------------

info "the profiles of the root project are copies of the catalog"
providers=$(alice --o json ca providers --project "$ROOT_P" --type Root 2>&1) ||
    fail "ca providers failed: ${providers}"
assert_contains "$(jq -r '[.Providers[].Name] | join(",")' <<<"$providers")" "kms" "the key providers of a root"
assert_fails_with "a Security officer registers no profile" "insufficient role" \
    bob ca profile register --project "$ROOT_P" --template root_ca
alice ca profile register --project "$ROOT_P" --template root_ca >/dev/null ||
    fail "the copy of root_ca failed"
alice ca profile register --project "$ROOT_P" --template l1_ca --issuer root >/dev/null ||
    fail "the copy of l1_ca failed"

info "the server names the public addresses of the issuers, and takes no other"
metadata=$(bob --o json ca metadata 2>&1) || fail "ca metadata failed: ${metadata}"
assert_eq "$CUSTOMER_URL_RESTRICTED" "$(jq -r '.IssuerURLs.AiaURL.Mode' <<<"$metadata")" "the mode of the AIA address"
assert_eq "${TRUSTYCA_AIA_URL}/v1/cert/:ISSUER_ID" "$(jq -r '.IssuerURLs.AiaURL.Default' <<<"$metadata")" \
    "the AIA address the server offers"
assert_eq "${TRUSTYCA_AIA_URL}/v1/crl/:ISSUER_ID" "$(jq -r '.IssuerURLs.CrlURL.Allowed | join(",")' <<<"$metadata")" \
    "the CRL addresses the server takes"
# the stack takes the key providers of orgs, of both clouds, and has no
# principal for a role: an access key (2) is the one form of the credentials
# of AWS, and the key of a service account (3) the one of Google Cloud
assert_eq "true" "$(jq -r '.OrgKeyProviders.Enabled // false' <<<"$metadata")" "the key providers of orgs"
assert_eq "AWSKMS,GCPKMS" "$(jq -r '[.OrgKeyProviders.Providers[]?.Manufacturer] | join(",")' <<<"$metadata")" \
    "the clouds of the key providers of orgs"
assert_eq "2" "$(jq -r '[.OrgKeyProviders.Providers[]? | select(.Manufacturer == "AWSKMS") | .Forms[]] | join(",")' <<<"$metadata")" \
    "the forms of the credentials of an AWS key provider"
assert_eq "3" "$(jq -r '[.OrgKeyProviders.Providers[]? | select(.Manufacturer == "GCPKMS") | .Forms[]] | join(",")' <<<"$metadata")" \
    "the forms of the credentials of a Google Cloud key provider"
assert_fails_with "an address the server does not list" "AiaURL: the URL is not one of the URL templates the server allows" \
    alice ca issuer register --project "$ROOT_P" --label root --type Root \
    --cn "CI Customer Root CA" --organization CI --profile root_ca \
    --aia-url "http://elsewhere.example/v1/cert/:ISSUER_ID" --ceremony

register_root() {
    alice --o json ca issuer register --project "$ROOT_P" --label root --type Root \
        --cn "CI Customer Root CA" --organization CI --profile root_ca "${aia_urls[@]}" "$@"
}
assert_fails_with "a direct call under a policy of two" "a ceremony with 2 approvals is required" \
    register_root

info "the key ceremony of the root: Alice asks, Bob approves the digest, Alice executes"
ceremony=$(register_root --ceremony --description "the root of offline-org" 2>&1) ||
    fail "the ceremony of the root was not created: ${ceremony}"
ROOT_CEREMONY=$(jq -r '.ID' <<<"$ceremony")
assert_eq "$(email_of alice)" "$(jq -r '.Approvals[0].Email' <<<"$ceremony")" "the first approver"
assert_fails_with "a second approval of the same person" "already" \
    alice ca ceremony approve --project "$ROOT_P" "$ROOT_CEREMONY" --digest "$(jq -r '.Digest' <<<"$ceremony")"
shown=$(bob --o json ca ceremony get --project "$ROOT_P" "$ROOT_CEREMONY" 2>&1) ||
    fail "Bob reading the ceremony failed: ${shown}"
assert_contains "$(jq -r '.Preview.Subject' <<<"$shown")" "CN=CI Customer Root CA" "the subject Bob is shown"
executed=$(approve_execute "$ROOT_P" "$ceremony" 2>&1) || fail "the ceremony of the root failed: ${executed}"
assert_eq "$CUSTOMER_CEREMONY_EXECUTED" "$(jq -r '.Ceremony.Status' <<<"$executed")" "the status of the ceremony of the root"
CUSTOMER_ROOT_ID=$(jq -r '.Issuer.ID // empty' <<<"$executed")
assert_eq "$CUSTOMER_ISSUER_ACTIVE" "$(jq -r '.Issuer.Status' <<<"$executed")" "the status of the root"
assert_eq "$OFFLINE_ORG" "$(jq -r '.Issuer.OrgID' <<<"$executed")" "the org of the root: the org of the token"
assert_eq "$ROOT_P" "$(jq -r '.Issuer.ProjectID' <<<"$executed")" "the project of the root"
# what a renewal of the root starts from
assert_eq "root_ca" "$(jq -r '.Issuer.CAProfile' <<<"$executed")" "the CA profile that signed the root"
assert_ne "null" "$(jq -r '.Issuer.KeySpec.Algo' <<<"$executed")" "the key of the root"
alice --o json ca issuer get --project "$ROOT_P" --label root | jq -r '.Certificate' >"${CUSTOMER_DIR}/root.pem"
assert_contains "$(cat "${CUSTOMER_DIR}/root.pem")" "BEGIN CERTIFICATE" "the certificate of the root"

# ---------------------------------------------------------------------------
# offline-l1: three steps between the projects, each a ceremony
# ---------------------------------------------------------------------------

info "the L1 CA: its key and request, in its own project"
alice ca profile register --project "$L1_P" --template issuing_ca --issuer l1 >/dev/null ||
    fail "the copy of issuing_ca failed"
ceremony=$(alice --o json ca issuer register --project "$L1_P" --label l1 --type Intermediate \
    --cn "CI Customer L1 CA" --organization CI "${aia_urls[@]}" --ceremony 2>&1) ||
    fail "the ceremony of the L1 key was not created: ${ceremony}"
executed=$(approve_execute "$L1_P" "$ceremony" 2>&1) || fail "the ceremony of the L1 key failed: ${executed}"
L1_ID=$(jq -r '.Issuer.ID // empty' <<<"$executed")
assert_eq "$CUSTOMER_ISSUER_PENDING" "$(jq -r '.Issuer.Status' <<<"$executed")" "the status of the L1 CA before its certificate"
requested=$(alice --o json ca issuer request --project "$L1_P" "$L1_ID" --out "${CUSTOMER_DIR}/l1.csr" 2>&1) ||
    fail "ca issuer request failed: ${requested}"
REQUEST_SHA256=$(jq -r '.CsrSha256 // empty' <<<"$requested")
assert_eq "64" "${#REQUEST_SHA256}" "the length of the SHA-256 of the L1 request"
# a label is one of the scope: the root project's label is not found in
# the project of the L1 CA (an ID is checked against the issuer's own scope)
assert_fails_with "the label of the root in the project of the L1 CA" "not found" \
    alice ca issuer get --project "$L1_P" --label root

info "the root signs the request of the L1 CA: the execution writes the files"
ceremony=$(alice --o json ca issuer sign --project "$ROOT_P" --issuer "$CUSTOMER_ROOT_ID" --profile l1_ca \
    --request "${CUSTOMER_DIR}/l1.csr" --sha256 "$REQUEST_SHA256" --ceremony 2>&1) ||
    fail "the ceremony of the signing step was not created: ${ceremony}"
assert_eq "$REQUEST_SHA256" "$(jq -r '.Preview.RequestSha256' <<<"$ceremony")" "the request in the preview"
signed=$(approve_execute "$ROOT_P" "$ceremony" --certificate "${CUSTOMER_DIR}/l1.pem" \
    --intermediates "${CUSTOMER_DIR}/l1.chain.pem" --root "${CUSTOMER_DIR}/l1.root.pem" 2>&1) ||
    fail "the ceremony of the signing step failed: ${signed}"
CERT_SHA256=$(jq -r '.IssuerCertificate.Certificate.Sha256 // empty' <<<"$signed")
assert_eq "64" "${#CERT_SHA256}" "the length of the SHA-256 of the L1 certificate"
assert_eq "$(cat "${CUSTOMER_DIR}/root.pem")" "$(cat "${CUSTOMER_DIR}/l1.root.pem")" "the root file of the signing step"

info "the certificate activates the L1 CA"
ceremony=$(alice --o json ca issuer activate --project "$L1_P" "$L1_ID" --sha256 "$CERT_SHA256" \
    --certificate "${CUSTOMER_DIR}/l1.pem" --intermediates "${CUSTOMER_DIR}/l1.chain.pem" \
    --root "${CUSTOMER_DIR}/l1.root.pem" --ceremony 2>&1) ||
    fail "the ceremony of the activation was not created: ${ceremony}"
executed=$(approve_execute "$L1_P" "$ceremony" 2>&1) || fail "the ceremony of the activation failed: ${executed}"
assert_eq "$CUSTOMER_ISSUER_ACTIVE" "$(jq -r '.Issuer.Status' <<<"$executed")" "the status of the L1 CA"
assert_eq "$CERT_SHA256" "$(jq -r '.Issuer.Sha256' <<<"$executed")" "the certificate of the L1 CA"
issuers=$(alice --o json ca issuer list 2>&1) || fail "ca issuer list failed: ${issuers}"
assert_eq "root,l1" "$(jq -r '[.Issuers[].Label] | sort_by(. != "root") | join(",")' <<<"$issuers")" \
    "the issuers of offline-org"

# ---------------------------------------------------------------------------
# acme: an issuing CA signed by the L1 CA of the other org
# ---------------------------------------------------------------------------

# Alice made CA calls in offline-org: the signing pod has the grants of Alice
# cached, and sees the new org because the web pod invalidates them in the
# cache the two pods share
info "Alice creates acme, whose policy is the default: its commands run at once"
created=$(alice --o json org create acme --description "Acme online CA" 2>&1) ||
    fail "org create of acme failed: ${created}"
ACME_ORG=$(jq -r '.ID // empty' <<<"$created")
alice auth org "$ACME_ORG" >/dev/null || fail "selecting acme failed"
L2_P=$(alice --o json project create l2 --description "The issuing CA" | jq -r '.ID // empty')
assert_not_empty "$L2_P" "the project of the issuing CA"
assert_fails_with "Bob selects an org without a grant" "no access to the requested organization" \
    bob auth org "$ACME_ORG"
# an issuer of offline-org is no issuer of acme
assert_fails_with "the L1 CA from acme" "not found" \
    alice ca issuer get "$L1_ID"

info "the L2 CA: its key and request in acme"
alice ca profile register --project "$L2_P" --template ocsp >/dev/null || fail "the copy of ocsp failed"
pending=$(alice --o json ca issuer register --project "$L2_P" --label l2 --type Issuing \
    --cn "CI Acme L2 CA" --organization Acme "${aia_urls[@]}" \
    --ocsp-url "${TRUSTYCA_AIA_URL}/v1/ocspi/:ISSUER_ID" --ocsp-profile ocsp --allowed-profiles ocsp 2>&1) ||
    fail "ca issuer register of the L2 CA failed: ${pending}"
L2_ID=$(jq -r '.ID // empty' <<<"$pending")
L2_SKID=$(jq -r '.SKID // empty' <<<"$pending")
assert_eq "$CUSTOMER_ISSUER_PENDING" "$(jq -r '.Status' <<<"$pending")" "the status of the L2 CA before its certificate"
requested=$(alice --o json ca issuer request --project "$L2_P" "$L2_ID" --out "${CUSTOMER_DIR}/l2.csr" 2>&1) ||
    fail "ca issuer request of the L2 CA failed: ${requested}"
REQUEST_SHA256=$(jq -r '.CsrSha256 // empty' <<<"$requested")

info "in offline-org, a ceremony of the L1 CA signs the request of the L2 CA"
alice auth org "$OFFLINE_ORG" >/dev/null || fail "switching to offline-org failed"
ceremony=$(alice --o json ca issuer sign --project "$L1_P" --issuer "$L1_ID" --profile issuing_ca \
    --request "${CUSTOMER_DIR}/l2.csr" --sha256 "$REQUEST_SHA256" --ceremony 2>&1) ||
    fail "the ceremony of the L2 signing step was not created: ${ceremony}"
assert_contains "$(jq -r '.Preview.Issuer' <<<"$ceremony")" "CN=CI Customer L1 CA" "the issuer of the preview"
signed=$(approve_execute "$L1_P" "$ceremony" --certificate "${CUSTOMER_DIR}/l2.pem" \
    --intermediates "${CUSTOMER_DIR}/l2.chain.pem" --root "${CUSTOMER_DIR}/l2.root.pem" 2>&1) ||
    fail "the ceremony of the L2 signing step failed: ${signed}"
CERT_SHA256=$(jq -r '.IssuerCertificate.Certificate.Sha256 // empty' <<<"$signed")
assert_eq "$OFFLINE_ORG" "$(jq -r '.IssuerCertificate.Certificate.OrgID' <<<"$signed")" "the org of the record of the L2 certificate"

info "back in acme, the certificate activates the L2 CA"
alice auth org "$ACME_ORG" >/dev/null || fail "switching to acme failed"
activated=$(alice --o json ca issuer activate --project "$L2_P" "$L2_ID" --sha256 "$CERT_SHA256" \
    --certificate "${CUSTOMER_DIR}/l2.pem" --intermediates "${CUSTOMER_DIR}/l2.chain.pem" \
    --root "${CUSTOMER_DIR}/l2.root.pem" 2>&1) || fail "ca issuer activate of the L2 CA failed: ${activated}"
assert_eq "$CUSTOMER_ISSUER_ACTIVE" "$(jq -r '.Status' <<<"$activated")" "the status of the L2 CA"

# ---------------------------------------------------------------------------
# acme signs a server certificate, and revokes it
# ---------------------------------------------------------------------------

info "the L2 CA signs a server certificate that verifies to the root"
alice ca profile register --project "$L2_P" --template server --issuer l2 >/dev/null ||
    fail "the copy of server failed"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "${CUSTOMER_DIR}/server.key" \
    -subj "/CN=www.acme.example" -addext "subjectAltName=DNS:www.acme.example" \
    -out "${CUSTOMER_DIR}/server.csr" 2>/dev/null || fail "the server request was not made"
issued=$(alice --o json ca cert sign --project "$L2_P" --profile server \
    --csr "${CUSTOMER_DIR}/server.csr" --out "${CUSTOMER_DIR}/server.pem" 2>&1) ||
    fail "ca cert sign failed: ${issued}"
SERVER_ID=$(jq -r '.Certificate.ID // empty' <<<"$issued")
assert_eq "$ACME_ORG" "$(jq -r '.Certificate.OrgID' <<<"$issued")" "the org of the server certificate"
assert_eq "$L2_SKID" "$(jq -r '.Certificate.IKID' <<<"$issued")" "the issuer of the server certificate"
verified=$(openssl verify -purpose sslserver -CAfile "${CUSTOMER_DIR}/root.pem" \
    -untrusted "${CUSTOMER_DIR}/l2.chain.pem" -untrusted "${CUSTOMER_DIR}/l2.pem" \
    "${CUSTOMER_DIR}/server.pem" 2>&1) || fail "openssl verify failed: ${verified}"
assert_contains "$verified" "server.pem: OK" "openssl verify of the server certificate"
certs=$(alice --o json ca cert list --project "$L2_P" 2>&1) || fail "ca cert list failed: ${certs}"
assert_eq "$SERVER_ID" "$(jq -r '[.Certificates[]?.ID] | join(",")' <<<"$certs")" "the certificates of the L2 project"

info "a member revokes it, and OCSP says so"
revoked=$(alice --o json ca cert revoke --project "$L2_P" "$SERVER_ID" --reason Superseded 2>&1) ||
    fail "ca cert revoke failed: ${revoked}"
assert_not_empty "$(jq -r '.Revoked.RevokedAt // empty' <<<"$revoked")" "the time of the revocation"
status=$(alice --o json cert status "$SERVER_ID" 2>&1) || fail "cert status failed: ${status}"
assert_not_empty "$(jq -r '.RevokedAt // empty' <<<"$status")" "the revocation in the certificate information"
cat "${CUSTOMER_DIR}/l2.pem" "${CUSTOMER_DIR}/l2.chain.pem" "${CUSTOMER_DIR}/root.pem" >"${CUSTOMER_DIR}/hierarchy.pem"
answer=$(openssl ocsp -issuer "${CUSTOMER_DIR}/l2.pem" -cert "${CUSTOMER_DIR}/server.pem" \
    -url "$(openssl x509 -in "${CUSTOMER_DIR}/server.pem" -noout -ocsp_uri)" \
    -CAfile "${CUSTOMER_DIR}/hierarchy.pem" -no_nonce 2>&1) || fail "the OCSP request failed: ${answer}"
assert_contains "$answer" "Response verify OK" "the signature of the OCSP answer"
assert_contains "$answer" "server.pem: revoked" "the OCSP status of the revoked certificate"
summary=$(alice --o json ca summary 2>&1) || fail "ca summary failed: ${summary}"
assert_not_empty "$summary" "the summary of acme"

# ---------------------------------------------------------------------------
# acme brings its own KMS
# ---------------------------------------------------------------------------

# the emulator of the stack stands for the AWS account of acme: it takes any
# access key, and has no STS, so the role of an account is not covered here
info "Alice registers the KMS account of acme, and a pending issuer has its key there"
(umask 077 && cat >"${CUSTOMER_DIR}/acme-key.json" <<'EOF'
{"AccessKey": {"AccessKeyId": "AKIACUSTOMERACME0000", "SecretAccessKey": "ci-only-not-a-secret"}}
EOF
)
own=$(alice --o json ca provider register --name acme-kms --cloud AWS --region us-west-2 \
    --credentials "${CUSTOMER_DIR}/acme-key.json" 2>&1) || fail "ca provider register failed: ${own}"
OWN_ID=$(jq -r '.ID // empty' <<<"$own")
assert_not_empty "$OWN_ID" "the key provider of acme"
assert_not_empty "$(jq -r '.ExternalID // empty' <<<"$own")" "the external ID of the key provider"
assert_not_contains "$own" "ci-only-not-a-secret" "the answer of ca provider register"
own_issuer() {
    alice --o json ca issuer register --project "$L2_P" --label own --type Issuing \
        --cn "CI Acme Own CA" "${aia_urls[@]}" --key-provider acme-kms
}
assert_fails_with "a key provider that is not verified" "the key provider is not verified" own_issuer
verified=$(alice --o json ca provider verify "$OWN_ID" 2>&1) || fail "ca provider verify failed: ${verified}"
assert_not_empty "$(jq -r '.VerifiedAt // empty' <<<"$verified")" "the time of the verification"
providers=$(alice --o json ca providers 2>&1) || fail "ca providers of acme failed: ${providers}"
assert_eq "acme-kms" "$(jq -r '.Providers[0].Name' <<<"$providers")" "the first key provider of acme"
issuer=$(own_issuer 2>&1) || fail "an issuer in the KMS of acme failed: ${issuer}"
assert_eq "$OWN_ID" "$(jq -r '.KeyProviderID' <<<"$issuer")" "the key provider of the issuer"
assert_fails_with "deleting a key provider that has a key" "the key provider has the key of an issuer" \
    alice ca provider delete "$OWN_ID"
listed=$(alice --o json ca provider list 2>&1) || fail "ca provider list failed: ${listed}"
assert_not_contains "$listed" "ci-only-not-a-secret" "the answer of ca provider list"

info "the key provider is of acme alone, and goes after its last key"
alice auth org "$OFFLINE_ORG" >/dev/null || fail "switching to offline-org failed"
assert_fails_with "the key provider of another org" "key provider not found" \
    alice ca provider verify "$OWN_ID"
assert_fails_with "a Security officer registers no key provider" "insufficient role" \
    bob ca provider list
alice auth org "$ACME_ORG" >/dev/null || fail "switching to acme failed"
alice ca issuer delete --project "$L2_P" "$(jq -r '.ID' <<<"$issuer")" >/dev/null || fail "ca issuer delete failed"
alice ca provider delete "$OWN_ID" >/dev/null || fail "ca provider delete failed"
listed=$(alice --o json ca provider list 2>&1) || fail "ca provider list failed: ${listed}"
assert_eq "0" "$(jq -r '.Providers // [] | length' <<<"$listed")" "the key providers of acme"

# ---------------------------------------------------------------------------
# the operator: the lists across the orgs, and support of the customer
# ---------------------------------------------------------------------------

info "the operator sees what the customer made, and names the org of a support action"
dpop_login operator || return 1
listed=$(trustycactl_as operator --o json ca issuer list --org "$OFFLINE_ORG" 2>&1) ||
    fail "ca issuer list --org failed: ${listed}"
assert_eq "2" "$(jq -r '.Issuers // [] | length' <<<"$listed")" "the issuers of offline-org"
listed=$(trustycactl_as operator --o json ca issuer list --org "$OFFLINE_ORG" --project "$L1_P" 2>&1) ||
    fail "ca issuer list --project failed: ${listed}"
assert_eq "l1" "$(jq -r '[.Issuers[].Label] | join(",")' <<<"$listed")" "the issuers of offline-l1"
ceremonies=$(trustycactl_as operator --o json ca ceremony list --org "$OFFLINE_ORG" 2>&1) ||
    fail "ca ceremony list --org failed: ${ceremonies}"
assert_eq "5" "$(jq -r "[.Ceremonies[] | select(.Status == ${CUSTOMER_CEREMONY_EXECUTED})] | length" <<<"$ceremonies")" \
    "the executed ceremonies of offline-org"
assert_eq "$(email_of bob)" "$(jq -r '[.Ceremonies[].Approvals[1].Email] | unique | join(",")' <<<"$ceremonies")" \
    "the second approver of every ceremony"
policy=$(trustycactl_as operator --o json ca policy get --org "$OFFLINE_ORG" 2>&1) ||
    fail "ca policy get --org failed: ${policy}"
assert_eq "2" "$(jq -r '.Approvals' <<<"$policy")" "the policy of offline-org for the operator"
certs=$(trustycactl_as operator --o json ca cert list --org "$ACME_ORG" 2>&1) ||
    fail "ca cert list --org failed: ${certs}"
assert_eq "$SERVER_ID" "$(jq -r '[.Certificates[]?.ID] | join(",")' <<<"$certs")" "the certificates of acme"
trustycactl_as operator ca crl publish --org "$ACME_ORG" --ikid "$L2_SKID" --force >/dev/null ||
    fail "ca crl publish --org failed"
trustycactl_as operator ca crl get --org "$ACME_ORG" --ikid "$L2_SKID" --out "${CUSTOMER_DIR}/l2.crl.pem" >/dev/null ||
    fail "ca crl get --org failed"
crl=$(openssl crl -in "${CUSTOMER_DIR}/l2.crl.pem" -noout -text -CAfile "${CUSTOMER_DIR}/hierarchy.pem" 2>&1) ||
    fail "the CRL of the L2 CA does not verify: ${crl}"
assert_contains "$crl" "verify OK" "the signature of the CRL of the L2 CA"
assert_contains "$crl" "$(openssl x509 -in "${CUSTOMER_DIR}/server.pem" -noout -serial | cut -d= -f2)" \
    "the revoked certificate in the CRL"
