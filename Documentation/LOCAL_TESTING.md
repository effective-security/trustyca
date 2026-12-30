# LOCAL TESTING

A walk through a local deployment with the two CLIs: the operator prepares
the deployment, and a customer builds an authority of three tiers in two
orgs, signs a server certificate with it, and the operator looks at the
result. Every command below was run in this order on a fresh dev database.

## Who uses which CLI

| | `trustyca` | `trustycactl` |
| --- | --- | --- |
| Who | A customer: the members of an org | The operator of the deployment |
| Sign-in | `auth login <email>`, then `auth org <ID>` selects the org | A DPoP login (`--dpop-key`) of an email listed under `identity_map.jwt_dpop.roles.trustyca-admin` |
| API | `pb.Orgs`, `pb.CA` and `pb.CIS` on the wfe | `privpb.Admin` on the wfe |
| Org of a request | The org of the token: no command takes `--org` | `--org` on every operation of one org; lists span every org without it |
| Roles | The grants of the user in the org and its projects | `trustyca-admin` |

A customer makes every change of its orgs with `trustyca`: orgs, projects,
members, profiles, issuers, ceremonies and certificates. `trustyca ca ...`
has the same commands as `trustycactl ca ...`, without `--org`; a command
that acts in a project takes `--project <ID>`. The operator installs the
deployment, and with `trustycactl` lists and supports every org; its
changes to an org name it with `--org` and are for support, with the
customer's consent.

## 1. Local stack and dev database

The dev database (`sql-dev`, port 55433) keeps its data between runs; the
unit-test database (`sql-unittest`, port 55432) is recreated and polluted by
`make test`.

```sh
make gen_test_certs start-localstack # once: the dev PKI and the local stack
make start-sql-dev                   # creates trustycadb and etc/dev/sql-conn-trustycadb.dev.txt
make drop-sql-dev start-sql-dev      # to start over with an empty database
```

## 2. Start the service

```sh
make build
bin/trustycasvc --cfg-override trustyca-config.dev.yaml
```

The service looks for both files in `etc/dev`, next to `bin/`. The override
points the service at the dev database.

To keep the keys of the root and the L1 CA in a PKCS#11 token and not in the
KMS emulator, install SoftHSM once with `make hsmconfig` and start the service
with `SOFTHSM2_CONF` and `--cfg-override trustyca-config.hsm.yaml`, which
uses the dev database too ([README.md](../README.md#softhsm)): `trustyca ca providers --type Root` then
lists `hsm` first, with the manufacturer `SoftHSM`, and the steps below are
the same. The wfe listens on
`https://localhost:8880` (`-s local`), the backend on `8881`, and the AIA
on `http://localhost:8888`.

## 3. Aliases and logins

A login stores its token for the server in a storage folder, and the next
login to the same server replaces it. Each person keeps a folder of their
own:

```sh
# the operator of the deployment
alias trustycactl='bin/trustycactl -s local --storage ~/.trustyca/operator'
# Alice, the customer who owns the orgs
alias trustyca='bin/trustyca -s local --storage ~/.trustyca/alice'
# Bob, the security officer who approves the ceremonies of Alice
alias trustyca-bob='bin/trustyca -s local --storage ~/.trustyca/bob'
```

The `local` identity provider signs `local+name@domain` in as
`name@domain`, with no external IdP, so `local+` addresses make as many
users as needed. The steps below read IDs from JSON output with `jq`
(`--o json`); the table output shows the same fields.

## 4. The operator prepares the deployment

The operator configures what every org shares (`etc/dev/trustyca-config.yaml`):

- `ca.key_providers`: where the keys of the issuers live. The dev stack has
  `root` (the KMS emulator `kms2`) for the Root and Intermediate types, and
  `issuing` (`kms1`) for the Issuing and STIR/SHAKEN types.
- `ca.org_key_providers`: whether an org may bring its own cloud KMS account
  (`trustyca ca provider`). The dev stack allows it, with the emulator `kms1`
  in the place of AWS, so any access key works there and a role does not.
- `ca.profile_catalog`: the templates an org copies its profiles from
  ([etc/dev/profiles](../etc/dev/profiles/README.md)).
- `identity_map.jwt_dpop.roles.trustyca-admin`: the emails of the operators,
  in lower case: the server does not start with another one.

Then signs in with a DPoP key and checks the deployment:

```sh
trustycactl dpop-key gen default
trustycactl auth login local+denis@tbilicode.com --dpop-key default
trustycactl caller                 # Role: trustyca-admin
trustycactl ca providers           # root, issuing
trustycactl ca profile templates   # the catalog
trustycactl ca issuer list         # empty: a deployment starts with no issuer
```

## 5. Alice creates offline-org

A user who signs in has no org yet. Alice creates one and selects it: the
new token carries the org, and every `trustyca` command acts in it.

```sh
trustyca auth login local+alice@example.com
trustyca-bob auth login local+bob@example.com

OFFLINE=$(trustyca --o json org create offline-org --description "Offline root and L1 CA" | jq -r .ID)
trustyca auth org $OFFLINE
ROOT_P=$(trustyca --o json project create offline-root --description "The root CA" | jq -r .ID)
L1_P=$(trustyca --o json project create offline-l1 --description "The L1 CA" | jq -r .ID)
trustyca project list
```

Bob is a Security officer of the org. Every operation on its authorities
then takes two people: the one who asks, counted once, and Bob, who
approves the digest of the request.

```sh
trustyca member add bob@example.com Security
trustyca-bob auth org $OFFLINE
trustyca ca policy set --approvals 2
trustyca ca policy get
```

## 6. offline-root: the root CA

The profiles are copies of templates of the catalog: `root_ca`, the root
signs itself with, and `l1_ca`, the root signs the L1 CA with.

```sh
trustyca ca providers --project $ROOT_P --type Root
trustyca ca metadata    # the AIA, OCSP and CRL URL templates the server offers (ca.issuer_urls)
trustyca ca profile register --project $ROOT_P --template root_ca
trustyca ca profile register --project $ROOT_P --template l1_ca --issuer root
```

With a policy of two approvals the direct call is refused: `--ceremony`
freezes the request instead and prints its digest and the preview of the
certificate. Bob reads it, compares the digest with Alice, and approves.
Alice runs it.

```sh
C=$(trustyca --o json ca issuer register --project $ROOT_P --label root --type Root \
    --cn "Example Offline Root CA" --organization Example --profile root_ca \
    --aia-url http://localhost:8888/v1/cert/:ISSUER_ID \
    --crl-url http://localhost:8888/v1/crl/:ISSUER_ID \
    --ceremony --description "the root of offline-org")
CEREMONY=$(jq -r .ID <<<"$C"); DIGEST=$(jq -r .Digest <<<"$C")

trustyca-bob ca ceremony get --project $ROOT_P $CEREMONY
trustyca-bob ca ceremony approve --project $ROOT_P $CEREMONY --digest $DIGEST --comment "compared"
trustyca ca ceremony execute --project $ROOT_P $CEREMONY

ROOT_ID=$(trustyca --o json ca issuer get --project $ROOT_P --label root | jq -r .ID)
trustyca --o json ca issuer get --project $ROOT_P $ROOT_ID | jq -r .Certificate > root.pem
```

## 7. offline-l1: the L1 CA

The L1 CA is in another project than the root, so it gets its certificate
in three steps with files between them, as between two instances: its key
and request, the signature of the root, and its activation. Each step is a
ceremony that Bob approves.

```sh
# issuing_ca: the profile the L1 CA signs the issuing CAs of the customers with
trustyca ca profile register --project $L1_P --template issuing_ca --issuer l1

# 1. the key, in the provider root, and the certificate request
C=$(trustyca --o json ca issuer register --project $L1_P --label l1 --type Intermediate \
    --cn "Example Offline L1 CA" --organization Example \
    --aia-url http://localhost:8888/v1/cert/:ISSUER_ID \
    --crl-url http://localhost:8888/v1/crl/:ISSUER_ID --ceremony)
trustyca-bob ca ceremony approve --project $L1_P $(jq -r .ID <<<"$C") --digest $(jq -r .Digest <<<"$C")
trustyca ca ceremony execute --project $L1_P $(jq -r .ID <<<"$C")
L1_ID=$(trustyca --o json ca issuer get --project $L1_P --label l1 | jq -r .ID)
REQUEST_SHA256=$(trustyca --o json ca issuer request --project $L1_P $L1_ID --out l1.csr | jq -r .CsrSha256)

# 2. the root signs the request; the execution writes the files
C=$(trustyca --o json ca issuer sign --project $ROOT_P --issuer $ROOT_ID --profile l1_ca \
    --request l1.csr --sha256 $REQUEST_SHA256 --ceremony)
trustyca-bob ca ceremony approve --project $ROOT_P $(jq -r .ID <<<"$C") --digest $(jq -r .Digest <<<"$C")
CERT_SHA256=$(trustyca --o json ca ceremony execute --project $ROOT_P $(jq -r .ID <<<"$C") \
    --certificate l1.pem --intermediates l1.chain.pem --root l1.root.pem |
    jq -r .IssuerCertificate.Certificate.Sha256)

# 3. the certificate activates the L1 CA
C=$(trustyca --o json ca issuer activate --project $L1_P $L1_ID --sha256 $CERT_SHA256 \
    --certificate l1.pem --intermediates l1.chain.pem --root l1.root.pem --ceremony)
trustyca-bob ca ceremony approve --project $L1_P $(jq -r .ID <<<"$C") --digest $(jq -r .Digest <<<"$C")
trustyca ca ceremony execute --project $L1_P $(jq -r .ID <<<"$C")

trustyca ca issuer list
trustyca ca ceremony list
```

## 8. acme: the issuing CA and a server certificate

Alice creates the org of the online CA. Its policy is the default, one
approval, so its commands run at once. The OCSP responder profile is there
before the issuer that names it.

```sh
ACME=$(trustyca --o json org create acme --description "Acme online CA" | jq -r .ID)
trustyca auth org $ACME
L2_P=$(trustyca --o json project create l2 --description "The issuing CA" | jq -r .ID)
trustyca ca profile register --project $L2_P --template ocsp

# 1. the key, in the provider issuing, and the certificate request
L2_ID=$(trustyca --o json ca issuer register --project $L2_P --label l2 --type Issuing \
    --cn "Acme L2 CA" --organization Acme \
    --aia-url http://localhost:8888/v1/cert/:ISSUER_ID \
    --crl-url http://localhost:8888/v1/crl/:ISSUER_ID \
    --ocsp-url http://localhost:8888/v1/ocspi/:ISSUER_ID \
    --ocsp-profile ocsp --allowed-profiles ocsp | jq -r .ID)
REQUEST_SHA256=$(trustyca --o json ca issuer request --project $L2_P $L2_ID --out l2.csr | jq -r .CsrSha256)

# 2. in offline-org, the L1 CA signs the request: a ceremony there
trustyca auth org $OFFLINE
C=$(trustyca --o json ca issuer sign --project $L1_P --issuer $L1_ID --profile issuing_ca \
    --request l2.csr --sha256 $REQUEST_SHA256 --ceremony)
trustyca-bob ca ceremony approve --project $L1_P $(jq -r .ID <<<"$C") --digest $(jq -r .Digest <<<"$C")
CERT_SHA256=$(trustyca --o json ca ceremony execute --project $L1_P $(jq -r .ID <<<"$C") \
    --certificate l2.pem --intermediates l2.chain.pem --root l2.root.pem |
    jq -r .IssuerCertificate.Certificate.Sha256)

# 3. back in acme, the certificate activates the L2 CA
trustyca auth org $ACME
trustyca ca issuer activate --project $L2_P $L2_ID --sha256 $CERT_SHA256 \
    --certificate l2.pem --intermediates l2.chain.pem --root l2.root.pem
```

The L2 CA signs server certificates with a copy of the `server` template:

```sh
trustyca ca profile register --project $L2_P --template server --issuer l2

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key \
    -subj "/CN=www.acme.example" -addext "subjectAltName=DNS:www.acme.example" -out server.csr
CERT_ID=$(trustyca --o json ca cert sign --project $L2_P --profile server \
    --csr server.csr --out server.pem | jq -r .Certificate.ID)

openssl verify -CAfile root.pem -untrusted l2.chain.pem -untrusted l2.pem server.pem
trustyca cert status $CERT_ID     # the certificate information service
trustyca ca cert list --project $L2_P
trustyca ca summary
```

A member revokes it; the status is then revoked, and OCSP and the next CRL of
the L2 CA say so:

```sh
trustyca ca cert revoke --project $L2_P $CERT_ID --reason Superseded
trustyca cert status $CERT_ID
```

## 9. The operator looks at the deployment

Lists span every org; `--org` narrows them, and `--project` needs `--org`:

```sh
trustycactl org list
trustycactl project list --org $ACME
trustycactl ca issuer list
trustycactl ca issuer list --org $OFFLINE --project $L1_P
trustycactl ca ceremony list --org $OFFLINE
trustycactl ca cert list --org $ACME
trustycactl ca summary --org $ACME
trustycactl ca policy get --org $OFFLINE
```

Support actions name the org of the customer:

```sh
L2_SKID=$(trustycactl --o json ca issuer get --org $ACME --project $L2_P $L2_ID | jq -r .SKID)
trustycactl ca crl publish --org $ACME --ikid $L2_SKID --force
trustycactl ca crl get --org $ACME --ikid $L2_SKID
```

## 10. Start over

```sh
make drop-sql-dev start-sql-dev
rm -rf ~/.trustyca/operator ~/.trustyca/alice ~/.trustyca/bob
rm -f root.pem l1.* l2.* server.*
```

The database forgets the issuers, but their keys stay in the KMS emulators
of the local stack, and in the SoftHSM token if the service ran with it:
`make hsmconfig-reset` makes a new token and erases them.
