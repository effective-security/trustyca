# Findings

Active defects and verification gaps. Use stable IDs in reviews; IDs are
never reused. Update or remove an item in the same change that resolves it.
Larger contract or architecture work belongs in [ROADMAP.md](ROADMAP.md).

This file is tracked and the repository is public. Nothing is deployed yet,
so security observations are recorded here in the open ([NOTES](#notes)); once
there is a deployment, exploitable detail goes to the maintainers privately.
Only ROADMAP.md cites these IDs; code and other docs do not, since an item is
removed when it is fixed. The next free ID is F-151.

Open = actionable work; Needs Decision = a compatibility or operational
choice. Source symbols are stable references; line numbers are omitted.
A Needs Decision item ends with its question, the options, what is proposed
and a `Decision:` line: write the answer there in place of `_pending_`.

## Index

| ID    | Package / location                                                                                                                | Title                                                                                                | Type        | Severity | Status         |
| ----- | --------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | ----------- | -------- | -------------- |
| F-011 | internal/ca: Registry.FindProfile, FindIssuer                                                                                     | Failed resolutions are not cached, so an unknown label costs DB lookups per request                  | performance | LOW      | Accepted       |
| F-032 | internal/db/pgsql: ListMemberships; server/service/orgs: GetMembers, findMember, checkLastOwner; internal/authctx: getMemberships | The membership reads are capped at the default page (500 rows) without a next page                   | correctness | LOW      | Accepted       |
| F-039 | tests/integration/docker-compose.tester.yml: TRUSTYCA_SQL_CONN                                                                    | The integration test stack connects to PostgreSQL without a client certificate                       | test gap    | LOW      | Accepted       |
| F-040 | .project/gen_certs.sh --ec-ca, --store; etc/dev/infra/csr                                                                         | The TLS certificate of Redis and PostgreSQL is ECDSA, not ML-DSA                                     | config      | LOW      | Open           |
| F-065 | internal/db: New; github.com/effective-security/xdb: migrate.Migrate                                                              | Closing the DB leaves the connection of its migrations open                                          | correctness | LOW      | Open           |
| F-087 | server/service/backend: RegisterIssuer; internal/ca/pbconv: ExtensionsFromPb                                                      | The extensions of a registration are not limited to a list                                           | security    | MEDIUM   | Open           |
| F-104 | server/service/backend: SignCertificate; internal/ca: PreviewCertificate; xpki/authority: Issuer.Preview, Sign                    | A signing parses the request and verifies its signature twice                                        | performance | LOW      | Open           |
| F-120 | server/appcontainer: provideDb; lib/pq: Connector.open                                                                            | An open of the DB with `target_session_attrs=prefer-standby` does not end when no host accepts it    | correctness | LOW      | Open           |
| F-123 | server/appcontainer: provideJwt; porto/pkg/revocation: Validate; porto/gserver/roles                                              | A token whose revocation cannot be read is answered as an invalid one                                | correctness | LOW      | Open           |
| F-124 | server/service/auth: ExchangeCode; porto/pkg/cache: Provider                                                                      | The read and the removal of a one-time code are two calls of the cache                               | correctness | LOW      | Open           |
| F-125 | internal/db: New; xdb/migrate: Migrate                                                                                            | A migration that fails with the words "no change" in its error is taken for a DB that is up to date  | correctness | LOW      | Open           |
| F-130 | server/service/auth: handleToken, exchangeCode, grantRefused; golang.org/x/oauth2: Config.Exchange                                | A code exchange that fails is sent to the token endpoint twice                                       | correctness | LOW      | Open           |
| F-135 | server/appcontainer: checkConnectionFiles, checkService; lib/pq: NewConfig, Connector.open                                        | A file of the DB connection that is replaced after its check is not seen                             | correctness | LOW      | Open           |
| F-138 | porto/gserver: Server.resolveDependencies                                                                                         | A listener whose identity map has no token method builds the token parser, and only logs its error   | correctness | LOW      | Open           |
| F-146 | api/pb, privpb: RegisterKeyProviderRequest; server/service/backend: RegisterKeyProvider                                           | A JSON request with the former name `Types` registers a key provider for every authority type        | api         | LOW      | Accepted       |
| F-149 | server/service/backend: UpdateIssuer, removeKey; internal/db/pgsql: DeleteKeyProvider                                             | An issuer whose key provider refuses for good stays Archived, and its key provider with it           | correctness | LOW      | Open           |
| F-150 | internal/config: CheckFile, CheckFolder; x/configloader; porto/pkg/tlsconfig; golang-migrate: source/file                         | A file of the configuration that is replaced after its check is read as it is                        | correctness | LOW      | Open           |

## Details

### F-011: Negative resolutions are not cached

`Registry.FindProfile` and `FindIssuer` cache only the rows they find. A
client that repeats a request for an unknown profile, or for a label that
only exists in the org scope from a project (first probe misses), costs the
DB one or two lookups per request. The authorizer does not cache negative
results either; a short negative TTL with invalidation on `RegisterProfile`
and `RegisterIssuer` is the fix if it shows up.

Decision: accepted as is (2026-12-29). An unknown label is a mistake of the
client, a miss costs one or two reads by an index, and nothing has measured a
problem. The item comes back with the numbers of a load test; a counter of the
misses, by route and without the label, goes in when the metrics of the
registry are next touched.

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

Decision: accepted (2026-12-29). A production deployment connects to the DB
with the identity of the service, not with a client certificate; the
certificate of the DB server only protects the traffic. The container suite
verifies that certificate (`sslmode=verify-full`) and presents none, which is
what it has to cover.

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

### F-087: The extensions of a registration are not limited to a list

`RegisterIssuer` checks the extensions of a request against the CA profile, and
has no list of its own of the extensions a registration may carry. Fix: define
that list and refuse the others before the key is made. Details are with the
maintainers.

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

### F-146: A JSON request with the former name `Types` registers a key provider for every authority type

`RegisterKeyProviderRequest.Types` became `AuthorityTypes` (`pb.CA`,
`privpb.Backend`). The number of the field stays, so a gRPC client is not
affected. A JSON client that still sends `Types` is answered without an error:
the JSON of the API skips a name that it does not know (`DiscardUnknown`), and
the provider takes the keys of every authority type, which its answer and the
list show. The console (`trustyca-ui`) sends the old name until it follows
(PLAN.md phase 22, step 8). The key `types` of an entry of `ca.key_providers`
is refused at the start for the same reason.

Decision: nothing in the server (2026-12-29). Nothing is deployed, so a change
of a name of the API breaks no client that is in use; the console follows with
step 8 of phase 22 of PLAN.md before a release.

### F-149: An issuer whose key provider refuses for good cannot be destroyed

`UpdateIssuer(Status=Destroyed)` removes the key from its provider first and
commits the status only then (`removeKey`). A provider that removes no keys
does not stop it, and a key that the provider has no more counts as removed.
Every other failure is `Unavailable` and leaves the issuer Archived for
another attempt. A failure that does not pass has no end: credentials without
the right to remove a key, an account of the provider that was closed, a
provider that the deployment has no more. The operator can remove the key at
the provider, and the next attempt completes, but not where the provider cannot
be asked. `DeleteKeyProvider` refuses a provider while an issuer that is not
Destroyed names it, so the provider of the org stays too, and the answer keeps
telling the caller to try again.

Question: how does an issuer leave Archived when its provider will not remove
or describe its key?

Options:

1. A field of the request by which the caller states that the key is out of
   reach or was removed at the provider: the status changes without the
   provider, under the policy of any destruction, and the event says so.
2. Tell the failures apart: a refusal of the provider is `FailedPrecondition`
   with its reason, and only a provider that does not answer is `Unavailable`.
   The issuer stays Archived in both.
3. As today: the operator restores the access of the provider, or removes the
   key there.

Proposed: 1 with 2. Destroyed stays a statement about the key, made by the
provider or by the person who destroys it.

Decision: agree.

### F-150: A file of the configuration that is replaced after its check is read as it is

A start and a dry run check the files that a library reads by their names
before it reads them (`config.CheckFile`, `CheckFolder`): the configuration
file, its hostmap and its overrides (`configloader.Factory`), the file of
`auth.oauth2_clients` (`configloader.Unmarshal`), the profiles of
`ca.profile_catalog` (`pbconv.LoadProfile`), the migrations of
`sql.migrations_dir` (golang-migrate, under xdb), and the files of the TLS of
the listeners, of the service clients and of Redis (porto). The library opens
the file again by its name, so a file that is replaced between the check and
that open is not checked: the read waits when the new file is a pipe, and takes
a file of any length. A client reads its files at each dial, and the listener
of a TLS reads them again when they change, long after the check. The process
does not replace these files itself, and the operator names them, as for the
files of the DB connection (F-135). The files that the service reads itself are
not affected: the files of the `file://` values (`config.ReadValueFile`) and
the ones of the crypto providers and of the token provider (`readTokenFile`)
are opened once, without a wait, and read to a limit. Fix: readers that take a
file that is open already, or its content: in `configloader` for the
configuration files and `Unmarshal`, in porto for the files of a TLS, and a
source of golang-migrate over checked files; `pbconv.LoadProfile` can then read
through `config.ReadFile`.

## NOTES

The 17 left

- Decided, not implemented (1): F-149 (options 1 with 2).
- Accepted (4): F-011, F-032, F-039, F-146.
- Need a change outside this repo (11):
  - F-040: a Go release.
  - F-065, F-125: xdb. (IN PROGRESS)
  - F-104, F-130: xpki. (IN PROGRESS)
  - F-120, F-135: lib/pq. (IN PROGRESS)
  - F-123, F-124, F-138: porto.
  - F-150: x (configloader), porto and a source of golang-migrate.
- Needs a product decision (1): F-087 (MEDIUM), marked Open.

Security observations

Nothing is deployed yet, so these are recorded here in the open. They have no
ID until one is taken up. Most serious first:

1. SignCertificate with a profile that lists no AllowedExtensions accepts an authority key identifier from the caller (confirmed with a real run). The stored issuer key ID is then not the issuer's, so a revoked certificate is missing from the CRL and OCSP answers unknown. Raw key usage and raw SAN pass the same way. Suggested fix: refuse subject and authority key identifiers from requests and store the issuer's own.
2. The SAN field of a sign request bypasses the profile's name patterns, and the Subject field fills the subject even when the profile does not take it from the CSR.
3. The login callback does not refuse an address the provider marks unverified. A reviewer's run got a token that way. Accounts and invitations are matched by address.
4. porto's cache cleans .. segments in keys. This service is closed against it since #80; porto itself still needs the fix.
5. orgs.DeleteInvite has no grant check.
6. Lesser items:
   - An empty auth.allowed_redirect_domains turns the redirect check off, and the scheme is not checked.
   - API-key verification timing differs for a refused key.
   - Addresses that differ only in look-alike letters are both accepted.
   - xpki still logs a PIN file reference at WARNING in its own loader.
   - lib/pq has several TLS-fallback behaviours worth a look.

### Decisions that may want to reverse

- #91:
  - The start and the dry run refuse a file of the configuration that is a pipe, a device or over 16 MiB: the configuration file, its hostmap and overrides, the OAuth2 clients file, a profile of the catalog, a migration, and a TLS file of a listener, of a service client or of Redis; a TLS file of the DB connection over 16 MiB too. Mounted secrets work as before.
  - A build of an issuer that fails is remembered for 10 seconds. After a key provider answers again with nothing changed here, its issuers keep the failure for up to that long; an invalidation of the issuer or of a profile of its org, and a change of a key provider of the org on this instance, end it at once.
  - A request that waits for the build of an issuer ends with its context, and a request that ended builds nothing.
- #87: the start now refuses a token configuration, PIN file or auth.jwt_provider file that is a pipe, a device or over 64 KiB. Mounted secrets work as before.
- #85:
  - A provider answer that is not valid UTF-8 anywhere in the body fails the login with 503.
  - An address, name or ID with control or hidden characters is refused with 403.
  - OAuth error descriptions are no longer logged.
- #84: database-service errors name where a value came from and never print it.
- #83: the database count is the last check of an API-key login. I declined Codex's point about a project deleted between the check and the count.
- #86: I declined one Codex point: an older issuer stays in memory when a newer build is not kept, which is what the original finding asked to preserve.
