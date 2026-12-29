# Findings

Active defects and verification gaps. Use stable IDs in reviews; IDs are
never reused. Update or remove an item in the same change that resolves it.
Larger contract or architecture work belongs in [ROADMAP.md](ROADMAP.md).

This file is tracked and the repository is public: no exploitable security
detail goes here. Only ROADMAP.md cites these IDs; code and other docs do
not, since an item is removed when it is fixed. The next free ID is F-148.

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
| F-079 | internal/db/pgsql: GetUserInvites, IsEmailAdmitted; server/service/orgs: DeleteOrg, DeleteProject | The invitations of a deleted org or project are kept | correctness | LOW      | Needs Decision |
| F-087 | server/service/backend: RegisterIssuer; internal/ca/pbconv: ExtensionsFromPb | The extensions of a registration are not limited to a list | security    | MEDIUM   | Open           |
| F-103 | server/service/backend: SignCertificate, SignIssuerCertificate; internal/db/model: Certificate.Validate | A certificate without a subject is refused | api | LOW      | Needs Decision |
| F-104 | server/service/backend: SignCertificate; internal/ca: PreviewCertificate; xpki/authority: Issuer.Preview, Sign | A signing parses the request and verifies its signature twice | performance | LOW      | Open           |
| F-105 | server/service/auth: AuthorizeHandler, GetProviders, AuthProvidersHandler | The authorize request and GetProviders answer the same address differently | api         | LOW      | Needs Decision |
| F-111 | internal/db/model: Event.Validate; internal/db/pgsql: CreateEvent | Metadata of an event that is not UTF-8 is recorded with other text | correctness | LOW      | Needs Decision |
| F-120 | server/appcontainer: provideDb; lib/pq: Connector.open | An open of the DB with `target_session_attrs=prefer-standby` does not end when no host accepts it | correctness | LOW      | Open           |
| F-123 | server/appcontainer: provideJwt; porto/pkg/revocation: Validate; porto/gserver/roles | A token whose revocation cannot be read is answered as an invalid one | correctness | LOW      | Open           |
| F-124 | server/service/auth: ExchangeCode; porto/pkg/cache: Provider | The read and the removal of a one-time code are two calls of the cache | correctness | LOW      | Open           |
| F-125 | internal/db: New; xdb/migrate: Migrate | A migration that fails with the words "no change" in its error is taken for a DB that is up to date | correctness | LOW      | Open           |
| F-127 | internal/ca: Registry.gens, genStripe, keepIssuer | Orgs that share a generation cost each other the build of an issuer | performance | LOW      | Open           |
| F-128 | internal/ca: Registry.entry, issuerBuild | A request that waits for the build of an issuer does not end with its context | correctness | LOW      | Open           |
| F-130 | server/service/auth: handleToken, exchangeCode, grantRefused; golang.org/x/oauth2: Config.Exchange | A code exchange that fails is sent to the token endpoint twice | correctness | LOW      | Open           |
| F-131 | server/service/auth: clientForMX, providerForEmail | A login by email whose MX lookup fails is answered as an address with no provider | correctness | LOW      | Needs Decision |
| F-135 | server/appcontainer: checkConnectionFiles, checkService; lib/pq: NewConfig, Connector.open | A file of the DB connection that is replaced after its check is not seen | correctness | LOW      | Open           |
| F-138 | porto/gserver: Server.resolveDependencies | A listener whose identity map has no token method builds the token parser, and only logs its error | correctness | LOW      | Open           |
| F-139 | x/configloader; internal/config: LoadOAuth2Clients; internal/ca/pbconv: LoadProfile; server/appcontainer: checkRedis, checkSQL | The dry run and the start read some files of the configuration without a check of their kind or size | correctness | LOW      | Open           |
| F-145 | server/service/auth: CallbackHandler, writeOauthError | The log of a login that the identity provider refused on the callback has the description of the request | correctness | LOW      | Needs Decision |
| F-146 | api/pb, privpb: RegisterKeyProviderRequest; server/service/backend: RegisterKeyProvider | A JSON request with the former name `Types` registers a key provider for every authority type | api | LOW      | Needs Decision |
| F-147 | internal/ca: Registry.build, entry | An issuer that cannot be built is built again for each lookup | performance | LOW      | Open           |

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

### F-079: The invitations of a deleted org or project are kept

`DeleteOrg` and `DeleteProject` set the status Inactive and keep the pending
invitations, and `GetUserInvites` and `IsEmailAdmitted` do not look at that
status. Such an invitation should end with its org or project. Fix: delete the
invitations with the org or the project, or leave those of an Inactive one out
of `GetUserInvites` and `IsEmailAdmitted`.

### F-087: The extensions of a registration are not limited to a list

`RegisterIssuer` checks the extensions of a request against the CA profile, and
has no list of its own of the extensions a registration may carry. Fix: define
that list and refuse the others before the key is made. Details are with the
maintainers.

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

### F-127: Orgs that share a generation cost each other the build of an issuer

The registry has `genStripes` (256) generations for all the orgs (`genStripe`).
An invalidation raises the generation of its org, and an issuer that a lookup
builds meanwhile is returned and not kept (`keepIssuer`), so the next lookup
builds it again: its key is loaded again, and the certificate of a delegated
OCSP responder is issued again. For two orgs with one generation, the
invalidations of one have that cost for the issuers of the other that are not
in memory yet; an issuer in memory is not affected. For the resolutions of the
labels the same sharing costs a row that is read again, and for the CRL
publisher a page that is listed again from a due issuer of the other org, one
list and one read of its current CRLs (`CrlPublisher.listPage`); the row of
an issuer is read alone only after `pageRestarts` such listings of a run.
Fix: a generation for each org, in a map under `mu`, or one for each
issuer for `InvalidateIssuer`.

### F-128: A request that waits for the build of an issuer does not end with its context

One request builds an issuer at a time, and the others wait for its lock
(`issuerBuild.mu`), which a context does not end: a request whose context is
cancelled or past its deadline still waits until the builds before it have
ended, each for as long as its own key provider answers, and then builds with
its ended context. The lock that the builds shared before had the same wait.
Fix: wait for a build on a channel together with the context, and keep the two
things the lock gives: one build at a time, and a failed build that wakes one
of the requests that wait.

### F-130: A code exchange that fails is sent to the token endpoint twice

`handleToken` makes the `oauth2.Config` of a login for every callback and names
no auth style (`oauth2.AuthStyleAutoDetect`), so the library never remembers
how a provider takes the credentials of the client: it sends them in a header
first and, after any error, in the body. An exchange that fails is sent twice:
a token endpoint that does not answer takes two times `idpAPITimeout`, and a
code that is refused is sent again. When the first request spends the code and
then fails (HTTP 502, a connection that drops, a body that is not read to its
end, the time limit of the client), the second one is answered
`invalid_grant`, and the login is Forbidden (`access_denied`) though the
provider failed; it was Forbidden before the type of the error decided, too.
One failure of the first request is not sent again: an answer that is longer
than `maxIdpAnswer`, after which the transport of the exchange
(`boundedAnswers`) sends nothing, so that login is Unavailable.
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

### F-135: A file of the DB connection that is replaced after its check is not seen

The files of the connection to the DB (the ones of the TLS, the file of the
passwords and the file of a service) are checked by `checkSQL` before the driver
opens them, by their paths, and the driver opens them again at each connection. A
file that is replaced between the check and the open is not checked, so the open
can fail with the error of the driver, or wait when the new file is a pipe or
grows without end. When the DB is opened, `openError` checks the file of a
service again and answers for the driver. What remains is a file that is changed
and changed back before that, and the connections that the pool opens later. The
process does not replace these files itself. Fix: the driver would have to take
files that are open already, or a limit of time for the open; lib/pq v1.12.3 has
neither.

### F-138: A listener whose identity map has no token method builds the token parser, and only logs its error

`gserver.Start` (`resolveDependencies`) asks the container for the token parser
of every listener with an `identity_map`, also of one without `jwt` and
`jwt_dpop`, such as the backend listener, which knows its callers by their
certificates. So a signing pod builds the token parser, with the cache and the
crypto providers of `crypto_provider`, that nothing in it uses, and when one of
them cannot be built the start logs `jwt.Parser not provided` as an ERROR and
goes on. The dry run does not check them for such a listener, and passes as the
start does. Fix: in porto, ask for the parser only when the identity map has a
token method, and return its error then. `App.parserError`, which reads the
error that the container recorded (`appcontainer.ParserFailure`), can go then
with that record; the dry run keeps its own question until porto has the
function of RM-018.

### F-139: The dry run and the start read some files of the configuration without a check of their kind or size

The files of the crypto providers and of the token provider are opened without a
wait and must be regular files of a limited length (`readTokenFile`). Other files
are read by a library by their name, so the start and the dry run wait for one
that is a pipe, and read a device or a very long file as far as there is memory:

- the configuration file, its overrides and its `.hostmap` file;
- a file that a value of the configuration, of `auth.oauth2_clients` or
  `sql.data_source` names with `file://`, which is read up to 16 MiB, but can be
  a pipe;
- the file of `auth.oauth2_clients` (`oauth2client.LoadConfig`);
- the files of the folders `ca.profile_catalog` (`LoadProfile`) and
  `sql.migrations_dir` (xdb);
- the `cert`, `key` and `trusted_ca` of `cache.redis.client_tls`.

The files of the TLS and of the passwords of the DB connection are checked before
the driver reads them, but for their length. The operator writes these settings,
so a wrong one is the only cause. Fix: check each file as `loadTokenFile` does, or
give `configloader` a reader with the check (`Expander.ReadFile` has one for
`file://` only).

### F-145: The log of a login that the identity provider refused on the callback has the description of the request

`CallbackHandler` takes `error` and `error_description` from the request of the
callback, which the browser of the user sends for the identity provider, and
`writeOauthError` logs the description as it came (`reason` `login_failed`) and
passes it on to the redirect URI of the client. The answers of an identity
provider to the calls of the service are logged by their shape only (the
endpoint, the status, the size, the class of the failure), and this text is not.
Fix: log the code when it is one of `oauthErrorCodes` and the length of the
description. Decision: whether the client still gets the description as it came.

### F-146: A JSON request with the former name `Types` registers a key provider for every authority type

`RegisterKeyProviderRequest.Types` became `AuthorityTypes` (`pb.CA`,
`privpb.Backend`). The number of the field stays, so a gRPC client is not
affected. A JSON client that still sends `Types` is answered without an error:
the JSON of the API skips a name that it does not know (`DiscardUnknown`), and
the provider takes the keys of every authority type, which its answer and the
list show. The console (`trustyca-ui`) sends the old name until it follows
(PLAN.md phase 22, step 8). The key `types` of an entry of `ca.key_providers`
is refused at the start for the same reason.

Question: does the server refuse the old name, or does the console follow before
a deployment?

Options:

1. Nothing in the server: nothing is deployed, and the console changes with
   step 8 of phase 22 before a release.
2. A field `Types` that is marked deprecated in both requests and that the
   services refuse when it is set, removed once the console has followed.
3. The JSON of the API refuses every name that it does not know: a change of the
   contract of all requests, for ROADMAP.md.

Proposed: option 1, with step 8 done before the next release.

Decision: _pending_

### F-147: An issuer that cannot be built is built again for each lookup

`Registry.build` keeps no failure. A lookup of an issuer whose build fails (a
key provider that does not answer, a key that is not the key of the certificate,
a delegated OCSP profile that is gone) reads the row and asks the key provider
again each time, and logs the error each time. The lookups of one issuer share a
build while it runs, and the next lookup starts another one. Fix: remember the
failure of a build for a short time, for the version of the row, and forget it
with `InvalidateIssuer`; F-011 is the same question for a label that is not
found.
