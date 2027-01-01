# trustyca

Lightweight Certification Authority for Post Quantum Cryptography

## Requirements

1. GoLang

Install manually or using VS Code extension for `Golang Tools`

2. Postgresql Client and pg_restore 18.2+

Install posgresql client & restore, for data import locally. Needed for pg_restore to run.

## go mod

To replace a package with the latest commit:

```
go list -m -json <repo>@<commit> | jq -r .Version
```

## Build

- `make all` initializes all dependencies, builds and tests.
- `make proto` generates gRPC protobuf.
- `make build` build the executable
- `make gen_test_certs` generate test certificates
- `make test` run the tests
- `make testshort` runs the tests skipping the end-to-end tests and the code coverage reporting
- `make covtest` runs the tests with end-to-end and the code coverage reporting
- `make coverage` view the code coverage results from the last make test run.
- `make generate` runs go generate to update any code gen'd files (query_console.go in our case)
- `make fmt` runs go fmt on the project.
- `make lint` runs the go linter on the project.

run `make all` once, then run `make build` or `make test` as needed.

First run:

    make all

Subsequent builds:

    make build

Tests:

    make test

Optionally run golang race detector with test targets by setting RACE flag:

    make test RACE=true

Review coverage report:

    make coverage

## Local stack

`make start-localstack` starts two PostgreSQL servers, Redis, LocalStack
and the KMS emulators (`docker-compose.trustyca.yml`). `make start-sql`
creates the unittest database (`sql-unittest`, port 55432), which the tests
use and pollute, and writes its connection string to
`etc/dev/sql-conn-trustycadb.unittest.txt`. `make start-sql-dev` creates
the dev database (`sql-dev`, port 55433), which keeps its data, and writes
`etc/dev/sql-conn-trustycadb.dev.txt`; a server started with
`--cfg-override trustyca-config.dev.yaml` uses it
([LOCAL_TESTING.md](Documentation/LOCAL_TESTING.md)).

The dev certificates of `make gen_test_certs` are the infrastructure PKI of
the deployment ([etc/dev/infra](etc/dev/infra/README.md)). They are ML-DSA
(post-quantum), so every TLS connection of the stack is TLS 1.3:

- Redis and PostgreSQL admit TLS 1.3 only. Their server certificate is
  `trustyca_store`, ECDSA P-384, issued by the ECDSA CA of the
  infrastructure PKI (`trusty_infra_ec_ca`) under its ML-DSA root: Go 1.27
  does not yet announce ML-DSA for the certificates of a chain
  (`signature_algorithms_cert`), and OpenSSL then refuses to present a
  certificate that an ML-DSA CA issued.
- Redis requires a client certificate and the password. The service presents
  the ML-DSA `trustyca_client` (`cache.redis.client_tls`). A Redis of your
  own is version 6.2 or later, and its ACL admits `GETDEL`: every login of a
  bearer client needs it, and the start does not check for it.
- PostgreSQL authenticates every role with its password (`scram-sha-256`,
  `sql/trustycadb/pg_hba.conf`). It does not require a client certificate,
  but refuses one that the infrastructure root did not issue; the service
  presents `trustyca_client` (`sslcert` of the connection string).
- PostgreSQL refuses a connection without TLS: use `sslmode=require`, or
  `sslmode=verify-full` with
  `sslrootcert=etc/dev/infra/root/trusty_infra_root.pem`, in `psql` and
  other tools.
- The files that `sql.data_source` names (`sslrootcert`, `sslcert`, `sslkey`,
  `passfile`; also from the `PG*` variables or a service of PostgreSQL) are
  checked before the DB is opened, by the start and by `--dry-run`. A named
  root file must be there. A certificate, a key or a password file that the
  connection is made without is logged as a warning, with the reason
  `db_file_not_used`. A pipe or a device in the place of a file that the
  connection reads is refused. So is a service (`service` of the address, or
  `PGSERVICE`) that is not in its file (`PGSERVICEFILE`, or
  `~/.pg_service.conf`), or whose file cannot be read or is longer than 1 MiB
  (1048576 bytes): the error tells which of these names the service and the
  file, and not their values. The name of any of these files cannot have a
  control character, such as a tab or a line break, or be longer than 4096
  bytes. For a password file with a mode that is not taken, the driver of
  PostgreSQL also writes a line with its path to stderr.

`trustycasvc --dry-run` checks the configuration and what a start would refuse,
and starts nothing. It loads no crypto provider and logs in to none, but it
reads the files that the configuration names, such as the PIN file of a token.
On an instance that can log in to them, `--dry-run --load-providers` also
loads the providers of `crypto_provider` and `ca.key_providers`, such as a
PKCS#11 module with its PIN, asks for the key of `auth.jwt_provider` that is in
one, and closes them. It makes no other request to a KMS.

One certificate can be issued again alone, without `--force` (which
`make gen_test_certs` passes, and which makes every CA key and certificate
of the infrastructure PKI again). For the certificate of Redis and
PostgreSQL, with a restart of the stack:

```sh
rm ~/.trustyca/certs/trustyca_store.*
PATH="$PWD/bin:$PATH" .project/gen_certs.sh --hsm-config inmem \
    --ca-config etc/dev/infra/ca-config.infra_ca.yaml \
    --output-dir ~/.trustyca/certs --csr-dir etc/dev/infra/csr \
    --csr-prefix trustyca_ --out-prefix trustyca_ --key-label test_ \
    --san 127.0.0.1,api.local.trustyca.io \
    --store
make start-localstack start-sql
```

### The infrastructure PKI and the authorities

The certificates of `make gen_test_certs` are the infrastructure PKI of the
service ([etc/dev/infra](etc/dev/infra/README.md), files named
`trusty_infra_*` for its CAs): the identities of its listeners and service
clients, and the TLS of Redis and PostgreSQL. It signs nothing for a
tenant, and no CA of it is an issuer of the service.

The certificates the service issues come from authorities that orgs own. A
new deployment has none: [etc/dev/ceremony](etc/dev/ceremony/README.md)
says how a root, an L1 CA and an issuing CA are made, in the service
(`make dev-ca`, below) or offline with
[`xpkitui`](https://github.com/effective-security/xpkitui), the terminal UI
of key ceremonies, from the plans of `etc/dev/ceremony/root`, `l1` and
`shaken`.

### SoftHSM

The PKCS#11 path of the key providers has a token for development:
[softhsm2pqc](https://github.com/effective-security/softhsm2pqc), SoftHSM
with ML-DSA. A PKCS#11 module is loaded into the process that uses it, so
it is no service of the local stack:

```sh
make hsmconfig        # the module, a token and its configuration in ~/.trustyca/softhsm
make hsmconfig-reset  # the same with a new token: it erases the keys of the token
```

`make hsmconfig` copies SoftHSM out of the image of the `softhsm` service of
`docker-compose.trustyca.yml` and makes the token `trustyca-dev`, with
`hsm-tool softhsm install` (`make tools` installs the tool in the `xpki`
version of `go.mod`). It needs Docker, x86-64 Linux and glibc 2.38 or newer;
nothing else of the dev environment needs it, and the dev configuration
starts without it. An installation that is there is kept with its keys, and
`make clean` removes it with the rest of `~/.trustyca`.

The override `etc/dev/trustyca-config.hsm.yaml` adds the key provider `hsm`
over the token, for the keys of the roots and the L1 CAs, before the
provider `root`. The module reads the place of its tokens from
`SOFTHSM2_CONF` when it is loaded, so the service is started with it:

```sh
SOFTHSM2_CONF=~/.trustyca/softhsm/softhsm2.conf bin/trustycasvc \
    --cfg-override trustyca-config.hsm.yaml
```

`trustycactl ca providers` then lists `hsm` with the manufacturer `SoftHSM`,
and a root or an L1 CA that names no provider (`make dev-ca`, or the steps of
[LOCAL_TESTING.md](Documentation/LOCAL_TESTING.md)) gets its key in the
token. The override uses the dev database, as `trustyca-config.dev.yaml`
does, so run `make start-sql-dev` first; the server takes one
`--cfg-override`. Without `SOFTHSM2_CONF` SoftHSM reads the tokens of
another SoftHSM of the user, if there is one, and the start fails with a
token that is not found.

The tests of the token (`internal/ca`, `server/appcontainer`) find the
folder themselves. They are skipped without it, and fail without it when
`TRUSTYCA_INTEGRATION=required`, which CI sets.

## Compile protobuf

    make proto

## Generate mocks

    make generate

## Integration test

    make docker-citest

builds the service and test runner images (`make docker docker-tester`) and
runs [tests/integration](tests/integration/README.md) against the service in
a compose stack of its own: its own database, Redis, KMS emulator and a
throw-away PKI, so `~/.trustyca` and the dev DB are never touched. The stack
runs two instances: an online one as a web pod and a signing pod, and an
offline one with the root and the L1 CA, whose ceremonies two operators
approve; a request and a certificate travel between them as files. The
offline one keeps the keys of the root and the L1 CA in a SoftHSM token, which
the suite installs in `~/.trustyca-ci/softhsm`. It needs Docker, x86-64 Linux
with glibc 2.38 or newer, `hsm-tool` (`make tools`) and the module cache of a
`make build`.
`ITEST_KEEP_UP=1 make docker-citest` leaves the stack running for debugging.

## Web UI sessions

The console (`trustyca-ui`) signs users in through `/v1/auth/authorize` and
calls the `wfe` over gRPC-Web, in one of two modes:

- bearer (`response_type=code`): the console exchanges a one-time code for
  the token and sends `Authorization: Bearer`. It works from
  `http://localhost:4200`.
- cookie (`response_type=cookie`): the callback sets an HttpOnly auth cookie
  and a readable CSRF cookie on `identity_map.cookies.domain`
  (`.local.trustyca.io` in dev), `Secure` and `SameSite=None`, and lands on
  the console with `cookie_set=true&csrf=<CSRF cookie name>`. The console
  sends every call with `credentials: 'include'` and the CSRF cookie in the
  `X-CSRF-Token` header (every gRPC-Web call, every REST call but GET):
  without it the cookie is ignored and the caller is a guest. The org
  switch is `POST /v1/auth/org` (`{"OrgID": ..., "RememberMe": ...}`),
  which replaces both cookies; the sign-out is `DELETE /pb.Auth/RevokeToken`,
  which revokes the token and removes the cookies.

The cookie mode needs the console and the API on hosts under the cookie
domain, over https: the console reads the CSRF cookie from its own page,
and the browser stores the cookies of the callback only for a host under
the domain. In dev:

    # /etc/hosts
    127.0.0.1 app.local.trustyca.io api.local.trustyca.io

- serve the console at `https://app.local.trustyca.io:4200` (an origin of
  the wfe CORS configuration), for example
  `ng serve --host app.local.trustyca.io --ssl`;
- point it at `https://api.local.trustyca.io:8880` and start the login
  there: the callback that sets the cookies runs on the host of the
  authorize request. `auth.auth_url` stays on localhost for the CLI;
- trust `etc/dev/infra/root/trusty_infra_root.pem` in the browser. The server
  certificate of `make gen_test_certs` names `api.local.trustyca.io`
  (`TEST_CERTS_SAN`); a dev certificate issued before that has no such
  name. Issue a new server certificate alone, without `--force` (which
  `make gen_test_certs` passes), since that makes every CA of the
  infrastructure PKI again:

```sh
rm ~/.trustyca/certs/trustyca_server.*
PATH="$PWD/bin:$PATH" .project/gen_certs.sh --hsm-config inmem \
    --ca-config etc/dev/infra/ca-config.infra_ca.yaml \
    --output-dir ~/.trustyca/certs --csr-dir etc/dev/infra/csr \
    --csr-prefix trustyca_ --out-prefix trustyca_ --key-label test_ \
    --san 127.0.0.1,api.local.trustyca.io \
    --server
```

### Client config

    cat ~/.config/trustyca/config.yaml

```yaml
---
clients:
  local_wfe:
    host: https://localhost:8880
    tls:
      trusted_ca: ~/.trustyca/certs/trusty_infra_root.pem
    request:
      retry_limit: 3
      timeout: 6s
    storage_folder: ~/.trustyca
  remote_wfe_dev:
    host: https://wfe.dev.trustyca.io
    request:
      retry_limit: 3
      timeout: 6s
    storage_folder: ~/.trustyca
  remote_wfe_prod:
    host: https://wfe.prod.trustyca.io
    request:
      retry_limit: 3
      timeout: 6s
    storage_folder: ~/.trustyca
```

### Organization access at sign-in

Sign-in selects the first accessible organization. It never creates an
organization or project. Remove the former `orgs.default_org_name` and
`orgs.default_project_name` settings when upgrading.

With `auth.require_invitations: false` (the default), a user who passes the
provider checks can sign in without an organization. Run `trustyca org create
"My team"`, then `trustyca auth org <ID>` with the returned ID. Create a
project explicitly if needed.

Set `auth.require_invitations: true` to check every OAuth login, including
returning users and the local provider. An active organization or project
grant qualifies. The callback also accepts pending, unexpired invitations
for the verified address. Otherwise the client receives `access_denied`
with `you are not invited to any org`. An allowed domain alone is insufficient.
To bootstrap an empty installation, sign in as a configured `trustyca-admin`
and create the first organization. An email mapped only under `jwt_dpop`
requires a DPoP login for this exemption.

### Login by email

`trustyca auth login <email>`, and a console login with
`idpuser.email=<email>`, name an address and no provider. The server first
decides whether the address may start a login: its domain is in
`auth.allowed_domains`, it is a `trustyca-admin` of the listener (the
`jwt` or `jwt_dpop` email mapping), it is a user, or it has an invitation.
Any other address is refused. Then it chooses the identity provider:

1. the client of `auth.oauth2_clients` that lists the address in `emails`
   or its domain in `domains`;
2. otherwise the provider that receives the mail of the domain. The server
   reads the MX records of the domain, and a domain whose mail is with Google
   Workspace or Gmail signs in with `google`. This takes a `google` client
   without `domains`: one that lists domains serves only those. The server
   needs a resolver for public names; a query is given 3 seconds.

An address with neither is refused: name the provider instead (`trustyca auth
login google`). `trustyca auth providers --email <email>` prints the provider
the server chooses.

Every refusal of an address has one answer, HTTP 403 `login is not available
for this address: ask the administrator of your org`, from `trustyca auth
providers`, `trustyca auth login` and the console alike. It does not say
whether the address is unknown or has no provider; the log of the server does
(`reason=login_refused` with `status=not_admitted` or `status=no_provider`).
A database or a resolver that does not answer is not a refusal: the login is
`temporarily unavailable` (HTTP 503), and the next attempt asks again.

A client of `auth.oauth2_clients` has one of the provider IDs `github`,
`gitlab`, `google` and `local`, in lower case: the server does not start with
another. Its `auth_style` says how the token endpoint takes the client ID and
secret: `header` (HTTP Basic) or `params` (the body of the request). Set it: a
client without one tries both, so a code exchange that fails is sent twice, and
a client that the provider refuses looks like a refused login.

The server compares an address in lower case, without the white space around
it, however it is typed. A domain of `auth.allowed_domains` and the `emails`
and `domains` of a client may be written either way, but two clients must not
list the same address or domain, in one spelling or in two: the server does not
start then, and the error names the entry and the clients. The addresses of the
`trustyca-admin` mapping, and of any other role of `jwt` or `jwt_dpop` that
maps the `email` claim, must be in lower case: the server does not start with
another one, and the error names it. It does not correct the entry, since the
mapping grants a role. Nor does it start with an identity under two roles of one
method of an `identity_map` (`tls`, `jwt`, `jwt_dpop` or `aws`), whether an
address, a SPIFFE URI, an ARN or the value of another claim: the error names the
method, the identity and both roles. An entry of `jwt` or `jwt_dpop` that is
empty names no identity and is refused too, whatever claim the method maps. The
short form of an AWS identity (`account:type/name`) and its full ARN are two
entries, which may be under different roles: the short form is looked up first,
so its role is the one given.

Whether an address is admitted is read from the database for every login by
email and is not remembered. An invitation admits its address until it is
withdrawn or expires, and a user until it is deleted; once nothing admits an
address any more (no allowed domain, no `trustyca-admin` mapping, no user and
no other invitation), the next login by email of that address is refused, on
every instance. Each instance remembers the provider it chose for an address
for 5 minutes, so that the DNS is not asked every time, and a refusal for 30
seconds, so that repeating a refused address does not reach the database. An
address that is admitted and has no provider is looked up again each time.
An invitation, a grant to the user, or a first login that names its
provider, ends the refusal at once on the instance that handled it, and
within those 30 seconds on the others. When the database cannot say whether
the address is a user or has an invitation, the answer is HTTP 503 `login is
temporarily unavailable`, not a refusal, and it is not remembered: try
again. An address of more than 160 bytes is HTTP 400.

Being admitted here sends the browser to the identity provider and nothing
more. With `auth.require_invitations: true` the callback still requires a
grant or an invitation for the address the provider verified, as described
in the previous section: an allowed domain alone is insufficient.

### Local identity provider

The dev configuration (`service.environment: local` in `service.cluster:
local`) offers the `local` provider without an external IdP. By default, `trustyca auth login local+user1@trustyca.io`, or a console
login with `idpuser.email=local+user1@trustyca.io`, signs in as
`user1@trustyca.io`. Any other environment refuses the provider, and an
address with `local+` is an ordinary address there.

## Certificate Information Service

The `cis` service of the `wfe` listener is the read-only view of the CA for
authenticated users: a JSON and gRPC API (`POST /pb.CIS/GetRoots`,
`GetIssuer`, `GetCertificate`, `GetCertificateStatus`, `GetCRL`) that
serves the trust anchors, issuer chains, certificate information and status
and CRLs of every org without their tenancy. The listener admits any
authenticated caller to `/pb.CIS` and refuses a guest. The service holds no
keys and needs no configuration.

    curl -sk https://localhost:8880/pb.CIS/GetIssuer -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "{\"IKID\":\"$IKID\"}"

The `trustyca` CLI reads it with the token of the login:

    bin/trustyca -s https://localhost:8880 auth login
    bin/trustyca -s https://localhost:8880 issuer get $IKID
    bin/trustyca -s https://localhost:8880 cert status --ikid $IKID --serial $SERIAL
    bin/trustyca -s https://localhost:8880 root list    # the anchors of the org of the login; --org for another

## Authority Information Access

The `aia` service serves the URLs embedded in the issued certificates on
its own plain HTTP listener (`http://localhost:8888` in the dev
configuration), without TLS or authentication, as a TLS verifier fetches
them: the issuer certificate (AIA caIssuers, `GET /v1/cert/{ikid}`), the
CRL (CRL Distribution Point, `GET /v1/crl/{ikid}`) and the OCSP responder
(`/v1/ocsp`, `/v1/ocspi/{ikid}`). The listener serves nothing else. The
service holds no keys: OCSP requests are forwarded to `Backend.SignOCSP`,
in process when the `backend` service runs in the same process, else on the
backend listener with the `aia` service client (`make gen_test_certs`
creates its certificate, `trustyca_aia`), and the signed responses are
cached until their next update.

    # the issuer certificate and the CRL of an issuer, by its key identifier
    curl -s http://localhost:8888/v1/cert/$IKID -o issuer.der
    curl -s http://localhost:8888/v1/crl/$IKID -o issuer.crl
    # the status of a certificate
    openssl ocsp -issuer issuer.pem -cert leaf.pem -url http://localhost:8888/v1/ocsp -resp_text

The URL templates of an issuer (`Config` of `RegisterIssuer`, the
`--aia-url`, `--crl-url` and `--ocsp-url` flags of `ca issuer register`)
name the AIA routes with `:ISSUER_ID` or `${ISSUER_ID}`, which the CA
replaces with the key identifier (SKID) of the issuer in the certificates
it signs.

The server does not know the public name of the listener, so the operator
writes the templates in `ca.issuer_urls` of the configuration: a `default`
the server offers and an optional `allowed` list per address (`aia`,
`ocsp`, `crl`). With a list, the settings of an issuer name a listed
template or none; without one, any address is accepted. An instance of an
offline tier names the listener of the online instance that publishes for
it. The console and the CLI read them from the server
(`CA.GetServerMetadata`), which also says whether an org can register key
providers of its own, and whether with an AWS role:

    bin/trustyca -s https://localhost:8880 ca metadata      # the templates the server offers and accepts
    bin/trustycactl -s https://localhost:8880 ca metadata   # the same, for the operator

```yaml
ca:
  issuer_urls:
    aia:
      default: http://localhost:8888/v1/cert/:ISSUER_ID
      allowed:
        - http://localhost:8888/v1/cert/:ISSUER_ID
    ocsp:
      default: http://localhost:8888/v1/ocspi/:ISSUER_ID
    crl:
      default: http://localhost:8888/v1/crl/:ISSUER_ID
```

Write `:ISSUER_ID` in the configuration: the loader expands `${ISSUER_ID}`
as an environment variable.

## Certification Authority

The CA manages the issuers, profiles, trust anchors, certificates,
revocations and CRLs of every org. Both CLIs default to the WFE
(`-s local`, or `-s https://localhost:8880`). An explicit `-s` takes
precedence over `TRUSTYCA_SERVER`.

- Tenants use `pb.CA`. The WFE takes the org from their token.
- Operators use `privpb.Admin`. The WFE maps the email of a DPoP login
  through `identity_map.jwt_dpop.roles.trustyca-admin`. Support lists can
  span orgs. Other CA commands pass the requested scope to Backend.
- The private `backend` listener serves `privpb.Backend` to services with
  mapped TLS certificates. Only status, health and metrics allow anonymous
  probes. Keep this listener on the internal network.

The CA and Admin services call Backend in process when available. On a
separate web pod they use the `ca` and `admin` mTLS clients. The signing
pod holds the issuer keys and loads the profile catalog. Run
`make gen_test_certs` when updating an older development PKI to provision
the Admin service certificate. Keep service keys out of CLI configuration.

For a separate operator endpoint, move `admin` from `servers.wfe.services`
to a listener named `servers.admin`. Configure its TLS settings, operator
DPoP identity map (with the `external_url` its clients use),
`/privpb.Admin:trustyca-admin` authorization rule and
the `timeouts.handler` of the WFE, which bounds a request: a listener has no
bound of its own by default.
Use `--admin-listen-url` to override that listener's address and point
CTL at it with `-s`. Login still uses the WFE and the same token storage.

A customer manages the CA of its org with `trustyca ca ...` and the token
of its login, or of an API key with the matching scope, in the org of that
token (`pb.CA` on the `wfe`, gRPC only). No command takes `--org`: the org
is the one `trustyca auth org` selected, and a command that acts in a
project takes `--project`. The roles of the org and its projects apply: an
Admin makes issuers and profiles, a Security officer approves ceremonies,
an Owner sets the approval policy, and a User signs and revokes:

    bin/trustyca -s https://localhost:8880 ca cert sign --profile server --csr edge.csr --san edge.example.com --out edge.pem
    bin/trustyca -s https://localhost:8880 ca cert revoke $CERT_ID --reason KeyCompromise

A deployment starts with no issuer and the configuration names none: every
issuer belongs to an org, and the first one is the root an org registers.
The `ca` section of the configuration has the key providers of the
authorities and the profile catalog, which every org copies its profiles
from ([authorities.md](Documentation/design/authorities.md)).

`trustycactl ca ...` has the same commands for the operator of the
deployment, through `privpb.Admin` with the DPoP token of an operator.
Lists span all orgs by default, regardless of the org selected at login.
Use `--org` to narrow a list. A project filter also requires its owning
org. The template catalog is shared, so supplying `--org` only checks that
the org exists and is active. For key providers, `--org` filters the list
to providers that accept that org.

A customer makes every change of its orgs with `trustyca`: orgs, projects,
members, profiles, issuers, ceremonies and certificates. The operator
installs the deployment (the key providers and the profile catalog of the
configuration) and lists and supports every org with `trustycactl`; an
operator change of an org, such as registering a profile or setting an
approval policy, names it with `--org` and is made with the customer's
consent. Policies belong to an org or project. Batch CRL publication can
cover all orgs. Backend emits events in the affected org, visible with
`trustyca event list`. Most are recorded asynchronously on a best-effort
basis. Certificate issuance records its event in the same transaction.

[Documentation/LOCAL_TESTING.md](Documentation/LOCAL_TESTING.md) walks
through a local deployment: the operator prepares it, a customer builds a
root and an L1 CA in an offline org with two-person ceremonies and an
issuing CA in another org, and signs a server certificate.

`make dev-ca` makes the authority of a development instance as an
operator, with `trustycactl ca ... --org`
([etc/dev/ceremony](etc/dev/ceremony/README.md)): the org
`dev-root` with the root and the L1 CA in a project each, and the org `dev`
with the issuing CA and its profiles. The three tiers exchange files, as
below, and the files stay in `~/.trustyca/dev-ca`. If activation fails,
rerun `make dev-ca`. It reuses the signed files when the signing receipt
matches the pending request. If files are incomplete or the receipt is
missing, check the signing tier’s certificate record before retrying.

A CA whose parent is in another project, org or instance gets its
certificate in three steps, each where its key is, with files between them
([authorities.md](Documentation/design/authorities.md) section 4). Each step
prints the SHA-256 the people of the other tier compare, and no command
replaces a file that exists. With `trustyca`, each step runs in the org
its login selected (`trustyca auth org`); the operator runs the same steps
with `trustycactl ca ... --org`:

    # the subordinate tier: a key and a certificate request, no certificate yet
    trustyca auth org $SUB
    trustyca ca issuer register --label issuing --type Issuing --cn "Example Issuing CA"
    trustyca ca issuer request $ISSUER --out issuing.csr
    # the signing tier: a CA profile of its issuer signs the request
    trustyca auth org $ROOT
    trustyca ca issuer sign --issuer $SIGNER --profile issuing_ca \
        --request issuing.csr --sha256 $REQUEST_SHA256 \
        --certificate issuing.pem --intermediates issuing.chain.pem --root issuing.root.pem
    # the subordinate tier: the certificate activates the issuer
    trustyca auth org $SUB
    trustyca ca issuer activate $ISSUER --sha256 $CERTIFICATE_SHA256 \
        --certificate issuing.pem --intermediates issuing.chain.pem --root issuing.root.pem
    # or the request is given up: the pending issuer goes with its key
    trustyca ca issuer delete $ISSUER

`ca issuer sign` is `SignIssuerCertificate`, the method of an `Admin` that
signs the certificate of a CA; `SignCertificate`, the method of a `User` and
of an API key, refuses a CA profile. The certificate is a record of the
signing scope, where it is listed and revoked.

The activation leaves the subordinate org with the certificates of the CAs
above its issuer whose keys the deployment does not have: its upstream CAs,
issuers with the status `External`
([authorities.md](Documentation/design/authorities.md) section 9). They sign
nothing here. The AIA serves their certificates, and their CRLs once they
are imported: the tier that has the key signs its CRL, which is carried as a
file like the certificates. The two tiers are two instances here: when the
signing org and the subordinate org are in one deployment, that deployment
has the key of the signer, publishes its CRL itself, and the subordinate org
gets no `External` issuer and imports nothing:

    # the signing tier, on its own instance: its CRL, to a file
    trustyca ca crl publish --ikid $SIGNER_SKID --force
    trustyca ca crl get --ikid $SIGNER_SKID --out signer.crl.pem
    # the subordinate tier, on the online instance: the upstream CAs of the
    # org, and the import, with a login or the token of an API key
    trustyca ca issuer list --status External
    trustyca ca crl import signer.crl.pem
    # or the operator, for the org
    trustycactl ca crl import --org $SUB signer.crl.pem
    # the CRL is then served where the certificate of the issuer points
    curl -s http://localhost:8888/v1/crl/$SIGNER_SKID -o signer.crl

A CRL is imported in PEM or DER. It must be signed by an upstream CA of the
org and be newer than the one that is served, with a higher number. Orgs
under the same upstream CA share its certificate and its CRL: any of them
brings the next one. `ca issuer delete` removes the upstream CA of an org
once no issuer of the org is under it. The deployment remembers the last CRL
of a CA that no org has any more, and refuses an older one later. The summary of the org counts the
upstream CAs whose CRL is missing or due.

An org decides how many people approve an operation on its authorities
([authorities.md](Documentation/design/authorities.md) section 5). With the
default of one, the commands above run at once. With two or more they are
refused, and the same command with `--ceremony` asks for the approvals
instead of running; the others approve the digest they compared, and the
frozen request is then run:

    # an Owner: two people for every operation on the authorities of the org
    trustyca ca policy set --approvals 2
    # an Admin asks: nothing is made yet, and the answer has the digest and
    # the preview of the certificate
    trustyca ca issuer register --label root --type Root --cn "Example Root CA" \
        --profile root_ca --ceremony --description "the root of the org"
    # a Security officer reads what was asked and approves that digest
    trustyca ca ceremony get $CEREMONY
    trustyca ca ceremony approve $CEREMONY --digest $DIGEST
    # an Admin runs it; a signing step names the files it writes here
    trustyca ca ceremony execute $CEREMONY
    trustyca ca ceremony list --status Approved

`--ceremony` is on `ca issuer register`, `import`, `sign`, `activate` and
`destroy` and on `ca policy set`: lowering the number of approvals needs
the approvals it removes. A ceremony waits seven days unless the policy
sets another time (`--ttl`), is moved by people only (not by an API key),
and counts a person once, the one who asks included.

`ca issuer destroy` removes the key of an archived issuer from its key
provider first, and the issuer stays archived while the provider refuses.
Where the key was removed at the provider already, or the provider is gone
or refuses for good, `--leave-key` destroys the issuer without asking it:

    trustyca ca issuer destroy $ISSUER --leave-key

A key that still exists is then left for the operator of the provider to
remove: until then it can sign outside this service.

A profile file has the shape of a `profiles` entry of an `xpki` CA
configuration, one profile per file named after its label. The folder `ca.profile_catalog` of the
configuration is the profile catalog of the deployment
([etc/dev/profiles](etc/dev/profiles/README.md) for the dev instance): the
signing pod reads it at its start and refuses to start with a template that
does not validate. A template belongs to no org and signs nothing; an org
copies one into a profile of its own (`RegisterProfile` with `Template`, or
`ca profile register --template`), with the label, the issuer and whatever
else the request sets, and a later change of the catalog does not touch the
copy. A template without `issuer_label` is bound when it is copied.
Each template has one purpose: `root_ca`, `l1_ca` and `issuing_ca` are the
three tiers of an authority (a root, a CA that signs CA certificates only, a
CA that signs end-entity certificates); `server`, `client` and `peer` are TLS
identities whose keys only sign, for any key type; `ocsp` is the delegated
OCSP responder; `code_sign` and `timestamp` sign software and time stamps;
`data_encryption` is the only one that enciphers, and takes RSA keys only;
the `shaken_*` set is a STIR/SHAKEN authority as ATIS-1000080 profiles it,
whose CAs publish no CRL: their certificates name the CRL of the policy
administrator.
`trustyca ca --help` and `trustycactl ca --help` list the commands; the
references are [Documentation/cli/trustyca.md](Documentation/cli/trustyca.md)
and [Documentation/cli/trustycactl.md](Documentation/cli/trustycactl.md).

Issuer keys live in the key providers of the authorities, `ca.key_providers`:
each has a name, the authority types whose keys it takes and, optionally, the
IDs of the orgs that may use it. The order of the list is the preference: an
issuer that names no provider gets the first one that admits its org and
takes its type. The dev configuration has two KMS emulators of the local
stack: `issuing` (`kms1`) for the issuing and STIR/SHAKEN authorities, and
`root` (`kms2`) for the root and intermediate ones, as a production
deployment keeps the tiers that sign CA certificates apart. A PKCS#11 token
is a third one, `hsm`, in an override of its own ([SoftHSM](#softhsm)).
`trustyca ca providers` lists what the selected org can use, and
`trustycactl ca providers --org <id>` what any org can use.

An org can bring its own AWS KMS or Google Cloud KMS account
(`ca.org_key_providers`, off unless configured). An Owner registers it, and the
issuers of the org keep their keys there:

```sh
# an AWS role: the answer has the external ID and the trust policy to install
trustyca ca provider register --name acme-kms --cloud AWS --region us-west-2
trustyca ca provider update $PROVIDER_ID --role-arn arn:aws:iam::123456789012:role/trustyca

# or an access key, or the key file of a Google service account
trustyca ca provider register --name acme-kms --cloud AWS --region us-west-2 --credentials key.json
trustyca ca provider verify $PROVIDER_ID
```

Prefer the role: the service then stores no secret of the org.
[authorities.md](Documentation/design/authorities.md) section 6.3 has the
details, with the one rule for the IAM policy of the signing pods. The
`key_provider_check` task checks again that a role requires its external ID;
`trustyca ca provider list` shows the last result.

#### Key providers of an org against the real clouds

The emulators of the local stack have no STS, so the role and the service
account are covered by tests that need an account and are skipped without it:

```sh
# the process signs in as the principal, with the default credentials of the AWS
# SDK; the role trusts it with the external ID (at least 32 characters)
export TRUSTYCA_LIVE_AWS_PRINCIPAL=arn:aws:iam::210987654321:role/trustyca-signer
export TRUSTYCA_LIVE_AWS_ROLE_ARN=arn:aws:iam::123456789012:role/trustyca
export TRUSTYCA_LIVE_AWS_EXTERNAL_ID=...
export TRUSTYCA_LIVE_AWS_REGION=us-west-2
# optional: a role that trusts the principal without an external ID
export TRUSTYCA_LIVE_AWS_OPEN_ROLE_ARN=arn:aws:iam::123456789012:role/trustyca-open

export TRUSTYCA_LIVE_GCP_KEY_RING=projects/acme/locations/global/keyRings/ca
export TRUSTYCA_LIVE_GCP_KEY_FILE=/path/to/service-account.json

# optional: make a key, sign with it and destroy it. The cloud keeps and bills
# it until the end of its waiting time
export TRUSTYCA_LIVE_CREATE_KEY=1

go test -count=1 -v -run TestLive ./internal/ca/
```

`crypto_provider` is for the keys of the service itself (a token signing key
named by its URI), and is empty in the dev configuration.

The dev configuration sets `ca.allow_software_keys: true` for the software
provider `inmem` and the PEM keys of an import, which are stored wrapped
by the data protection provider; it is the last choice of the list, and a
`service.environment: prod` instance refuses to start with it.

### Load test

`tests/load` fills a disposable database with synthetic certificates and
reports the plans and timings of the CA queries at that volume:

    go run ./tests/load -rows 10000000 -load -explain -sign 2000 -out load.md
    go run ./tests/load -drop

The last run is in
[Documentation/perf/load-certificates.md](Documentation/perf/load-certificates.md).

## Debug

Add the launch configuration to .vscode/launch.json:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "Local Server",
      "type": "go",
      "request": "launch",
      "mode": "debug",
      "program": "${workspaceRoot}/cmd/trustycasvc",
      "env": {},
      "args": ["--cfg", "${workspaceRoot}/etc/dev/trustyca-config.yaml"],
      "showLog": false
    }
  ]
}
```

## Troubleshooting

### Data protection seed

Every process that uses the dev database (the server, `make test`, the
container tests) must share one `TRUSTYCA_DP_SEED`: an issuer with a
software key (the provider `inmem`, or the PEM key of an import) keeps it
wrapped under the seed of the process that registered it. The Makefile
exports `testseed` unless the environment sets a seed, and the tests use the
environment's seed in the same way, so a seed exported by your shell profile
is used by `make`, by the tests and by a server started from that shell or
the IDE. A request that fails with

    unable to unprotect key of issuer ...: check that the data protection seed (TRUSTYCA_DP_SEED) is the one the key was wrapped under

ran in a process with a different seed than the one that registered the
issuer: start with that seed. Never delete an issuer for this error: the
wrapped key in its row is the only copy. The keys of the issuers that
`make dev-ca` makes are in the KMS emulators, and do not depend on the
seed.

If your build fails with the error `fatal: could not read Username for 'https://github.com': terminal prompts disabled` you likely need to adjust your gitconfig.  
This error occurs when the repo has been cloned via SSH but `go get` clones repositories over HTTPS by default.

You can check how the repo was cloned by running `git config remote.origin.url`. If it starts with `git@` you will need to adjust your gitconfig.  
Open `$HOME/.gitconfig` and add the below section. If you do not have an existing `.gitconfig` you'll need to create it.

```
[url "ssh://git@github.com/"]
    insteadOf = https://github.com/
```

After making the change rerun the build.

## Dashboard

`Documentation/login_page.png`
