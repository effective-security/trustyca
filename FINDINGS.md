# Findings

Active defects and verification gaps. Use stable IDs in reviews; IDs are
never reused. Update or remove an item in the same change that resolves it.
Larger contract or architecture work belongs in [ROADMAP.md](ROADMAP.md).

This file is tracked and the repository is public: no exploitable security
detail goes here. Only ROADMAP.md cites these IDs; code and other docs do
not, since an item is removed when it is fixed. The next free ID is F-133.

Open = actionable work; Needs Decision = a compatibility or operational
choice. Source symbols are stable references; line numbers are omitted.

## Index

| ID    | Package / location                                                                                                                | Title                                                                               | Type        | Severity | Status         |
| ----- | --------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- | ----------- | -------- | -------------- |
| F-011 | internal/ca: Registry.FindProfile, FindIssuer                                                                                     | Failed resolutions are not cached, so an unknown label costs DB lookups per request | performance | LOW      | Needs Decision |
| F-012 | server/service/backend: GetIssuer, model.Issuer.Pb                                                                                | `pb.Issuer.Profiles` is never populated                                             | api         | LOW      | Needs Decision |
| F-013 | internal/ca: Keys.Destroy, discardKey; server/service/backend: UpdateIssuer                                                       | Destroying an issuer whose provider key cannot be removed only logs                 | correctness | LOW      | Needs Decision |
| F-032 | internal/db/pgsql: ListMemberships; server/service/orgs: GetMembers, findMember, checkLastOwner; internal/authctx: getMemberships | The membership reads are capped at the default page (500 rows) without a next page  | correctness | LOW      | Accepted       |
| F-039 | tests/integration/docker-compose.tester.yml: TRUSTYCA_SQL_CONN                                                                    | The integration test stack connects to PostgreSQL without a client certificate      | test gap    | LOW      | Needs Decision |
| F-040 | .project/gen_certs.sh --ec-ca, --store; etc/dev/infra/csr                                                                         | The TLS certificate of Redis and PostgreSQL is ECDSA, not ML-DSA                    | config      | LOW      | Open           |
| F-051 | internal/ca, KeyIDDerived                                                                                                         | The 60-bit form of a key identifier binds an issuer to its key weakly               | security    | LOW      | Needs Decision |
| F-053 | internal/db/pgsql: RegisterUpstreamIssuers, ImportCrl; internal/ca: KeyIDDerived                                                  | One key with identifiers of two methods is two upstream CAs with two CRLs           | correctness | LOW      | Needs Decision |
| F-061 | server/service/backend: prepareImportIssuer; internal/ca: Keys.Destroy | Two issuers can have one key under two identifiers, and destroying one destroys the key of both | correctness | MEDIUM   | Needs Decision |
| F-065 | internal/db: New; github.com/effective-security/xdb: migrate.Migrate | Closing the DB leaves the connection of its migrations open | correctness | LOW      | Open           |
| F-071 | internal/ca: Registry.entry, Resolve, IssuerBySKID | An issuer built from a row that a lookup read before a mutation is kept after the invalidation | correctness | LOW      | Open           |
| F-079 | internal/db/pgsql: GetUserInvites, IsEmailAdmitted; server/service/orgs: DeleteOrg, DeleteProject | The invitations of a deleted org or project are kept | correctness | LOW      | Needs Decision |
| F-083 | server/appcontainer: DryRun, provideCrypto, provideJwt, loadKeyProviders | The dry run does not check the crypto providers | correctness | LOW      | Open           |
| F-085 | internal/ca: Registry.Issuer, ResolveRequest.Issuer, CrlPublisher.publish; server/service/backend: resolveIssuer | An issuer built from a row that a caller read before a mutation is kept after the invalidation | correctness | LOW      | Open           |
| F-087 | server/service/backend: RegisterIssuer; internal/ca/pbconv: ExtensionsFromPb | The extensions of a registration are not limited to a list | security    | MEDIUM   | Open           |
| F-093 | porto/gserver: Server.resolveDependencies; server/app: App.serverOptions | A listener that cannot build its token parser fails with an error that does not name the cause | correctness | LOW      | Open           |
| F-095 | server/app: App.dryRun; server/tasks: the factories; server/service/aia: Factory | What the function of a factory refuses passes the dry run | correctness | LOW      | Open           |
| F-103 | server/service/backend: SignCertificate, SignIssuerCertificate; internal/db/model: Certificate.Validate | A certificate without a subject is refused | api | LOW      | Needs Decision |
| F-104 | server/service/backend: SignCertificate; internal/ca: PreviewCertificate; xpki/authority: Issuer.Preview, Sign | A signing parses the request and verifies its signature twice | performance | LOW      | Open           |
| F-105 | server/service/auth: AuthorizeHandler, GetProviders, AuthProvidersHandler | The authorize request and GetProviders answer the same address differently | api         | LOW      | Needs Decision |
| F-111 | internal/db/model: Event.Validate; internal/db/pgsql: CreateEvent | Metadata of an event that is not UTF-8 is recorded with other text | correctness | LOW      | Needs Decision |
| F-116 | server/appcontainer: checkSQL, dataSourceParams; lib/pq: NewConfig, FindService | A service of the DB connection that is not found is not named | correctness | LOW      | Open           |
| F-118 | server/service/backend: the registries of the tests | The tests of the backend service do not close the registries they build | test gap    | LOW      | Open           |
| F-120 | server/appcontainer: provideDb; lib/pq: Connector.open | An open of the DB with `target_session_attrs=prefer-standby` does not end when no host accepts it | correctness | LOW      | Open           |
| F-121 | server/appcontainer: checkSQL; lib/pq: NewConfig, FindService | A service file of the DB connection that is a pipe stops the start without an error | correctness | LOW      | Open           |
| F-123 | server/appcontainer: provideJwt; porto/pkg/revocation: Validate; porto/gserver/roles | A token whose revocation cannot be read is answered as an invalid one | correctness | LOW      | Open           |
| F-124 | server/service/auth: ExchangeCode; porto/pkg/cache: Provider | The read and the removal of a one-time code are two calls of the cache | correctness | LOW      | Open           |
| F-125 | internal/db: New; xdb/migrate: Migrate | A migration that fails with the words "no change" in its error is taken for a DB that is up to date | correctness | LOW      | Open           |
| F-130 | server/service/auth: handleToken, exchangeCode, grantRefused; golang.org/x/oauth2: Config.Exchange | A code exchange that fails is sent to the token endpoint twice | correctness | LOW      | Open           |
| F-131 | server/service/auth: clientForMX, providerForEmail | A login by email whose MX lookup fails is answered as an address with no provider | correctness | LOW      | Needs Decision |
| F-132 | server/service/auth: GetUserInfo, getGithubEmail | The answer of an identity provider for the user is read and logged without a limit | correctness | LOW      | Open           |

## Details

### F-011: Negative resolutions are not cached

`Registry.FindProfile` and `FindIssuer` cache only the rows they find. A
client that repeats a request for an unknown profile, or for a label that
only exists in the org scope from a project (first probe misses), costs the
DB one or two lookups per request. The authorizer does not cache negative
results either; a short negative TTL with invalidation on `RegisterProfile`
and `RegisterIssuer` is the fix if it shows up.

### F-012: `pb.Issuer.Profiles` is empty

`model.Issuer.Pb` does not fill `Profiles`, the list of profile labels the
issuer serves (the profiles bound to its label plus the `*` profiles in its
`AllowedProfiles`); `internal/db/model` issuer_test asserts it is empty
("profiles are resolved by the service"), but no service resolves them.
`GetIssuer` could compute it with `ListProfiles` by issuer label in the
issuer's scope. Decide what the scope is first: a profile resolves in the
project, then the org, and so does its issuer label, so an org-wide issuer
also serves the project profiles bound to its label in every project
without an issuer of that label, and an org-wide profile requested in a
project with its own issuer of the label resolves to that project issuer.
"The labels of the Active profiles that a request in the issuer's own
scope resolves to it" is computable with one bounded list; the labels
across the projects of the org are not.

### F-013: A key that cannot be destroyed is only logged

`UpdateIssuer(Status=Destroyed)` updates the row first, which clears
`key_protected`, then calls `Keys.Destroy`; for a provider that does not
implement `cryptoprov.KeyManager`, or when the provider call fails, the key
stays in the provider and the service logs an error and returns the
Destroyed issuer. `discardKey` logs the same for the key of an issuer that
failed before it had a row. Decide whether the status change should fail
instead, or the task that reconciles provider keys should own the retry.

### F-032: Membership reads are capped at the default page

`ListMemberships` runs its query through `xdb.ExecuteQuery` with the page
of the request, `xdb.DefaultPageSize` (500 rows) when the callers pass no
limit, and returns a slice without a next page. `GetMembers`, `findMember`,
`checkLastOwner` and the authorizer's `getMemberships` read a whole scope
from it: an org with more than 500 grants, or a user with more than 500
grants, silently loses the rest. A member beyond the cap is not found, an
Owner beyond it is not counted, and the cached grants of a user omit it
(fails closed: fewer permissions). The order is deterministic
(`email ASC, id ASC`), so the dropped rows are the last by email.
Options: page `GetMembers` (`MembersResponse` has no `NextPage`), or
let the callers that need every row (the authorizer, `checkLastOwner`) loop
over the pages in the DB layer.

Decision: accepted as is. Support users are no longer members of every org,
so a user or an org with more than 500 grants is not expected; `GetMembers`
and `ListAPIKeys` keep one page of `xdb.DefaultPageSize` rows.

### F-039: The integration test stack connects to PostgreSQL without a client certificate

The dev connection string of `make start-sql` (`SQL_CONN_TLS`) presents the
ML-DSA `trustyca_client` to PostgreSQL (`sslcert`, `sslkey`), and the server
verifies it (`pg_stat_ssl.client_dn`). `TRUSTYCA_SQL_CONN` of
`tests/integration/docker-compose.tester.yml` cannot: lib/pq refuses a private
key that others can read (`pqutil.SSLKeyPermissions`), and `setup.sh` makes the
keys of the stack world readable, because the bind-mounted files keep the owner
of the host and the service runs as `nonroot`. So the container suite covers
TLS 1.3 with `sslmode=verify-full`, not the client certificate. PostgreSQL does
not require a client certificate in either stack: `pg_hba.conf` is `hostssl`
with `scram-sha-256` and no `clientcert`, so the password is what
authenticates and a presented certificate is only refused when the root did
not issue it. Options: copy the client key for the
service with the owner and mode lib/pq accepts (an init container, or `user:`
of the service set to the owner of the files), `sslinline=true` with the PEM in
the connection string, or a `sql.client_tls` section that registers a
`pq.RegisterTLSConfig` built by porto, which would also let `pg_hba.conf`
require `clientcert=verify-full`.

### F-040: The TLS certificate of Redis and PostgreSQL is ECDSA, not ML-DSA

The dev PKI is ML-DSA except `trustyca_store` and `trusty_infra_ec_ca`, the
CA that issues it (ECDSA P-384, under the ML-DSA root). Go 1.27 omits ML-DSA
from the `signature_algorithms_cert` extension of its ClientHello
(`crypto/tls.isDisabledSignatureAlgorithm`, a workaround for middleboxes,
go.dev/issue/82536), and OpenSSL (`tls_choose_sigalg`, `check_cert_usable`)
presents a certificate only when the signature of its issuer is listed there:
with a certificate of an ML-DSA CA the server logs `no suitable signature
algorithm` and Go reports `remote error: tls: handshake failure`, whatever the
key of the certificate itself. Reproduced with `openssl s_server` 3.5 and the
Go 1.27.4 client; the source of Go 1.27.5 still has the exclusion. The key
exchange is already hybrid (X25519MLKEM768) and the client certificates are
ML-DSA. When a Go release lists ML-DSA in `signature_algorithms_cert`, issue
`trustyca_store` from `trusty_infra_ca` with an ML-DSA key, drop `--ec-ca` and
`trusty_infra_ec_ca`, and update `etc/dev/infra/README.md`, the READMEs and
`Documentation/codemap.md`.

### F-051: The 60-bit form of a key identifier binds an issuer to its key weakly

`core.KeyIDDerived` accepts the second method of RFC 5280 section 4.2.1.2:
`0100` and the least significant 60 bits of the SHA-1 of the key. The
deployment has one certificate and one CRL for a key identifier, so the
rule that an identifier is derived from the key is what keeps an org from
taking the identifier of a CA of another org (`ImportIssuer`,
`ActivatedIssuer`, `UpstreamIssuers`). For a CA that uses the 60-bit form,
a key with the same identifier costs about 2^60 key derivations, which is
far below the other forms (160 bits or more). What it would buy is the AIA
and CRL addresses of that one CA, not a signature. Few CAs use this form.
Decide whether to refuse it (such an upstream CA then gets no row, and an
issuer with it is not imported) or to keep it for compatibility.

### F-053: One certificate and one CRL per key identifier, not per key

`RegisterUpstreamIssuers` and `ImportCrl` key on the subject key identifier.
`KeyIDDerived` accepts several derivations (SHA-1, the 60-bit form, SHA-256
whole or cut, SHA-384/512 cut, of the key bits or of the
SubjectPublicKeyInfo), so two certificates of one CA key with identifiers of
two methods are two upstream CAs: two rows, two CRL streams, and a CRL is
attached to the one whose identifier its authority key identifier names. A
CA that is re-issued with another identifier method (seen when a CA moves
from SHA-1 to an RFC 7093 method) therefore looks like a new CA, and the
"another certificate for the key of an upstream CA is refused" rule does not
catch it. No org gains anything of another org by it. Fix, if wanted: a
column with the SHA-256 of the SubjectPublicKeyInfo and the rule on it.
ROADMAP RM-016 has the open item.

### F-061: One key can be the key of two issuers

`unique_issuer_skid` compares key identifiers, and `KeyIDDerived` accepts several
for one key. An org can so import a key it already has an issuer for, with a
certificate that names the key by another method, under another label or after the
first issuer was archived. Both work, but `Keys.Destroy` of one removes the key in
the provider, and the other signs nothing any more, not even its CRL. A renewal
refuses it for the issuer it replaces (`checkNewKey`), and no other import does.
Fix: a column with the SHA-256 of the SubjectPublicKeyInfo and a unique index on
it, which F-053 needs too, or a lookup of every identifier of the key at the
import. The first changes the schema.

### F-065: The connection of the migrations outlasts the DB

`migrate.Migrate` of `xdb` v1.0.176 takes a connection of the pool for the
migrations (`postgres.WithInstance` of golang-migrate) and never releases it, so
`provider.Close` does not reach it: a server holds one idle connection for its
lifetime, and a test process one for each container it built over a
configuration with `sql.migrations_dir`. A long loop such as
`go test -count=10 ./server/service/backend/` can still reach the limit of the
local PostgreSQL. Fix in `xdb`: run the migrations over a connection that
`Migrate` closes (`postgres.WithConnection`), then raise the version here.
`BeginTx` of a closed `xdb.SQLProvider` also panics, where a statement returns an
error; `pgsql.Provider` refuses the call first, so nothing here reaches it, but
`xdb` should return an error in the same change.

### F-071: An issuer built from a row that a lookup read before a mutation is kept after the invalidation

`InvalidateIssuer` drops the built issuer of a row, and nothing keeps one from
being added afterwards that was built from a row read before the mutation, by
a lookup of the registry that read before the commit and builds after the
invalidation: `Resolve` by a label, and `IssuerBySKID`. The resolutions of the
labels are guarded by the generation of the org; the built issuers are not.
`IssuerBySKID`, `IssuerByKeyHash` and `IssuerByNameHash` look in memory first,
so they answer with that issuer until a lookup has a newer row of it, or
until `ca.issuer_cache_ttl` passes or it is evicted when the issuer is
archived or destroyed, as another instance does. A request by a label is not
affected: it reads the label again, and the current row, which is newer than
the one of the built issuer, builds the issuer again or refuses the request.
`InvalidateProfile` has the same limit for the profile of a delegated OCSP
responder, which the build of an issuer reads: an issuer whose build read the
profile before a change of it, and that is added after the invalidation read
the issuers in memory, is not built again and keeps the former definition as
long.
Fix: take the generation before the row is looked up, one of the whole
registry for `IssuerBySKID`, which has no org before it reads, and compare it
when the built issuer is added. The change must keep three things: the
requests that wait for one build share it also when it is not kept; a build
that is not kept leaves the entry of a retired key provider to the lookups by
hash; a build that fails wakes one waiter, not all.

### F-079: The invitations of a deleted org or project are kept

`DeleteOrg` and `DeleteProject` set the status Inactive and keep the pending
invitations, and `GetUserInvites` and `IsEmailAdmitted` do not look at that
status. Such an invitation should end with its org or project. Fix: delete the
invitations with the org or the project, or leave those of an Inactive one out
of `GetUserInvites` and `IsEmailAdmitted`.

### F-083: The dry run does not check the crypto providers

`App.dryRun` builds no crypto provider (`appcontainer.DryRun`): a client of a
KMS or a PKCS#11 module needs the credentials, and can need the network, of
an instance that runs. So what only their constructors refuse passes the dry
run and fails the start:

- under `crypto_provider.default`, the token configuration files of
  `crypto_provider` (`provideCrypto`) and the file of `auth.jwt_provider`
  (`provideJwt`), which can name a signing key of these providers;
- under `ca.key_providers`, what `loadKeyProviders` and `ca.NewKeys` refuse:
  a token configuration file that does not load, a duplicate name, one crypto
  provider listed twice.

The other settings of the issuer registry are checked (`checkCA`). Fix: part
what needs no provider from the load (`cryptoprov.LoadTokenConfig` reads a
token configuration without loading its provider, and the names need none),
and run that part in the stand-ins of `appcontainer.DryRun`. What a container
loads is closed by its closer, the registry with its caches included, so a
dry run of an instance that has the credentials could also build the
providers and close them; that is a larger change (RM-018).

### F-085: An issuer built from a row that a caller read before a mutation is kept after the invalidation

`Registry.Issuer` (the CRL publisher) and `ResolveRequest.Issuer` (a request
that names its signing issuer by ID, `resolveIssuer`) build the issuer of a
row that the caller read. When the caller read it before a mutation and the
build ends after the invalidation, the issuer of the former row is added and
found as in F-071. The registry cannot tell when the row was read. Fix, after
F-071: the registry reads the row by its ID itself under the generation, or
the caller takes the generation before it reads and passes it with the row.

### F-087: The extensions of a registration are not limited to a list

`RegisterIssuer` checks the extensions of a request against the CA profile, and
has no list of its own of the extensions a registration may carry. Fix: define
that list and refuse the others before the key is made. Details are with the
maintainers.

### F-093: A listener that cannot build its token parser fails with an error that does not name the cause

A listener with a token method in its `identity_map` (`jwt`, `jwt_dpop`) needs
the token parser of the container. When the constructor of the parser fails,
such as on a file of `auth.jwt_provider` that does not exist,
`gserver.Start` (`resolveDependencies`) logs the error and goes on without a
parser, and the start then fails with `unable to create roles AuthZ: dpop: JWT
parser is required`: the error that `trustycasvc` prints does not name the
file. A listener with the auth service is not affected: the factory of the
service asks for the token signer first, and its error is returned. Fix:
return the error of the parser from `resolveDependencies` in porto, or ask
the container for the parser in `App.serverOptions` when the listener has a
token method, which would let the dry run report it too (RM-018).

### F-095: What the function of a factory refuses passes the dry run

A factory of a service or of a task returns a function, which the container
calls with what the service or the task takes. `App.dryRun` has the container
build what that function takes and does not call it, since it would create
the service or the task. So what the function itself refuses passes the dry
run and fails the start: a schedule of a task that `tasks.NewTask` refuses,
and an `aia.ocsp_cache_size` that the cache of the aia service refuses. Fix:
a check that the function and the dry run share, such as one of the schedule
in `App.scheduleTasks` and one of the cache size next to the configuration
of the aia service.

### F-103: A certificate without a subject is refused

`SignCertificate` and `SignIssuerCertificate` refuse a request whose
certificate would have no subject: one with its names in the subject
alternative names only, or one signed with a profile that does not take the
subject of the request. The refusal comes before the signature, from the
validation of the row (`model.Certificate.Validate`: `invalid subject:
required`). Such an end-entity certificate is valid X.509 (RFC 5280 section
4.1.2.6, with a critical subject alternative name), and neither DESIGN.md nor
the API says whether the service issues it. Decide. Storing it needs: the
validation of the model to accept a row without a subject; a choice of what
the `subject` column of `certificate` holds for it (the column is NOT NULL,
and holds an empty string without a migration); and something else to show
where a certificate is named by its subject: the lists and the record of a
certificate in the UI and the CLI, the issue and revocation events, and the
logs. No index and no filter of a list reads the subject. The certificate of
a CA keeps its subject: DESIGN.md section 5.2 refuses the request of a
subordinate without one.

### F-104: A signing parses the request and verifies its signature twice

`SignCertificate` checks the row of a certificate over
`authority.Issuer.Preview` before `Issuer.Sign`, so that no certificate is
signed that the database does not store. Each of the two calls parses the
request, verifies its signature and builds the template: xpki has no call
that signs the certificate a preview built, or that takes a request that is
parsed already. On the machine that measured it, BenchmarkService_SignCertificate
(P-256 keys, the DB mocked) went from 0.79 ms and 542 allocations for a
request to 1.25 ms and 968, and most of the difference is the second
verification of the signature of the request; no DB read, no signature of the
issuer and no key generation is added. Fix: a call of xpki that prepares a
request once, then previews and signs it, and its use in
`core.PreviewCertificate` and `core.CheckedCertificate.Sign`.

### F-105: The authorize request and GetProviders answer the same address differently

A login by email that selects no provider is answered by `AuthorizeHandler`
with HTTP 400 `unsupported IDP`, whatever the reason. `GetProviders` and
`AuthProvidersHandler` answer HTTP 403 with the reason in the text. For an
address of a client whose `provider_id` is not the lower-case name of a
`pb.IDP` value they answer the name of the client, and `AuthorizeHandler`
HTTP 400. The other answers are the same: an address that is too long, and a
DB that cannot answer. `Test_AuthorizeHandler_Provider` pins both.

The README ("Login by email") gives the texts of `GetProviders` for the CLI
and the console alike; the proto and DESIGN.md name no status or text for
either. The CLI asks for the provider before it opens the browser, so its user
reads the reason; a client that starts at the authorize request does not.

Decide on one answer, or document the two. To weigh: how much the answer of
either route should say; what the user of a refused login needs to read; and
the clients that depend on the status or the text of either route today. The
README changes with the decision.

### F-111: Metadata of an event that is not UTF-8 is recorded with other text

`Event.Validate` refuses the text and the lengths that the table of the
events does not hold, and accepts metadata whose names or values are not
UTF-8: the encoding of the map for the jsonb column replaces such bytes with
U+FFFD, so the event is recorded with a value it was not given. The row of a
certificate refuses such metadata (`validateMetadata`). An event does not,
since most events are written in the background (`TryCreateEvent`), where a
refused event is lost with a line in the log. No writer is known to give
such metadata. Decide whether such an event is refused or its metadata is
recorded in a form that keeps the bytes, and check the writers of the auth,
orgs and backend services first.

### F-116: A service of the DB connection that is not found is not named

`checkSQL` answers every error of `pq.NewConfig` with one fixed text, since
most of them repeat a value of the address: the driver does not accept a
parameter of the address, or a PG variable of the environment. The driver also
fails there when `service` or `PGSERVICE` names a service and its file
(`PGSERVICEFILE`, or `~/.pg_service.conf`) is not there or does not have the
service. The start and the dry run are refused with that text, which does not
say that a service is meant. Fix: when a service is named, say in the error that
the service or its file was not found, without a line of the file, which can have
a password.

### F-118: The tests of the backend service do not close the registries they build

The fixtures of `server/service/backend` build an issuer registry, and some
of them key providers of orgs, for each test (`core.NewRegistry`,
`core.NewOrgKeyProviders` in service_test.go, provider_test.go,
providererror_test.go, replace_test.go, metadata_test.go, profile_test.go and
the e2e fixtures) and never call `Registry.Close`, so the goroutines of their
caches and what the caches hold stay until the test process ends. The other
packages close theirs in a cleanup. Fix: `t.Cleanup` with `Close` where each
fixture builds its registry.

### F-120: An open of the DB with prefer-standby does not end when no host accepts it

With `target_session_attrs=prefer-standby`, in the address, in
`PGTARGETSESSIONATTRS` or in a service, the driver of the DB (lib/pq v1.12.3,
`Connector.open`) tries its hosts for a standby first and then again for any
session. When no host accepts a connection the second time either, it starts over
without end, without a pause and without a look at the context: the condition of
the second round is the setting, which does not change. So the start and the dry
run do not end and give no error while the server is not there or refuses the
login, and a pool that is open does the same when it needs a new connection. The
setting works when a host accepts, so it is not refused. Fix: in the driver, one
second round; then update the module. Do not reproduce it against a server that is
in use: the attempts are as fast as the machine allows.

### F-121: A service file of the DB connection that is a pipe stops the start

When `service` or `PGSERVICE` names a service, `pq.NewConfig` opens its file
(`PGSERVICEFILE`, or `~/.pg_service.conf`) without a look at what it is. The open
of a pipe waits for a writer, so the start and the dry run stop in `checkSQL`
without an error. The other files of the connection are refused in this case
(`checkOpens`), but they are taken from the result of `pq.NewConfig`, which is
too late for this one. Fix: with F-116, find the service and its file before
`pq.NewConfig` and check the file with `checkOpens`.

### F-123: A token whose revocation cannot be read is answered as an invalid one

The listeners read the revoked tokens from the cache through porto's
`revocation`, whose `Validate` returns an error without a type for a token that
is revoked and for a cache that does not answer. The identity mapper answers
both with HTTP 401, and takes a cookie session for a guest, so that during an
outage of the cache a client signs in again instead of trying again later. No
request passes with the token. Fix: have `revocation` tell the two apart by
type, and answer a cache that fails with an `httperror` of HTTP 503, which the
mapper returns as it is; a cookie session needs a change of porto's mapper.

### F-124: The read and the removal of a one-time code are two calls of the cache

`ExchangeCode` reads a one-time code from the cache and then removes it, in two
calls, since `cache.Provider` of porto has none that does both. Fix: add one
call to `cache.Provider` that takes the entry (`GETDEL` of Redis,
`LoadAndDelete` of the memory provider, passed through by the proxy provider),
and use it here.

### F-125: A failed migration whose error has the words "no change" is not reported

`db.New` runs the migrations of `sql.migrations_dir` through `xdb.NewProvider`,
whose `migrate.Migrate` (xdb v1.0.176) takes an error of golang-migrate for a DB
that is up to date when its text contains "no change", and returns nil. Only
`migrate.ErrNoChange` says that. The error of a statement that failed has the
text of the statement and the message of PostgreSQL, so a migration with these
words, in a comment or in a name, that fails is not reported: the start goes on
over the schema that the migration left, and the next start fails with the
version that is dirty. Fix: in xdb, compare with `migrate.ErrNoChange` by
identity (`errors.Is` of the standard library); then update the module. Read
in the source of xdb and of golang-migrate v4.20.1, not reproduced: it needs a
DB of its own.

### F-130: A code exchange that fails is sent to the token endpoint twice

`handleToken` makes the `oauth2.Config` of a login for every callback and names
no auth style (`oauth2.AuthStyleAutoDetect`), so the library never remembers
how a provider takes the credentials of the client: it sends them in a header
first and, after any error, in the body. An exchange that fails is sent twice:
a token endpoint that does not answer takes two times `idpAPITimeout`, and a
code that is refused is sent again. When the first request spends the code and
then fails (HTTP 502, a connection that drops), the second one is answered
`invalid_grant`, and the login is Forbidden (`access_denied`) though the
provider failed; it was Forbidden before the type of the error decided, too.
The error is the one of the second
request, so a refusal of the client itself (`invalid_client`,
`unauthorized_client`), which the user cannot fix and the operator should read
as an error, cannot be told from a refused code: `grantRefused` answers both
Forbidden. Seen with a token endpoint of a test: two requests for each exchange
that fails, one for each that works. Fix: name the auth style of each provider
(a setting of `oauth2client.ClientConfig` in xpki), then answer the OAuth
errors that are about the client as a failure of the server.

### F-131: A login by email whose MX lookup fails is answered as an address with no provider

`clientForMX` logs a failed lookup of the mail exchangers and returns no
client, and `providerForEmail` answers Forbidden `no provider for email`
(`AuthorizeHandler`: HTTP 400 `unsupported IDP`), as for a domain whose mail is
with no known provider. A resolver that does not answer, or the limit of the
query (`mxLookupTimeout`), refuses this attempt; the next one asks again. A DB
that cannot say whether the address is admitted is Unavailable
(`errLoginUnavailable`), and so is an identity provider that does not answer
the callback (`idpUnavailable`). To decide, with F-105: whether a lookup that
failed is Unavailable on each route, and what tells it from a domain without
mail exchangers (`net.DNSError.IsNotFound`).

### F-132: The answer of an identity provider for the user is read and logged without a limit

`GetUserInfo` and `getGithubEmail` read the body of the answer with
`io.ReadAll`, and the cause of an answer whose status is not 200 has the whole
body, which `writeOauthError` logs. The code exchange reads 1 MiB at most (the
library) and its cause has the status and the OAuth error only
(`exchangeAnswer`). Fix: bound the read (`io.LimitReader`) and the part of the
body that the cause keeps.
