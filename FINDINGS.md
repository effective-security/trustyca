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
Repo = our other repository that has to change first, `—` when none does; what
to ask of it is in [ROADMAP.md](ROADMAP.md#requests-to-our-other-repositories).

## Index

| ID    | Package / location                                                                                                                | Title                                                                                             | Type        | Severity | Status   | Repo                                             |
| ----- | --------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ----------- | -------- | -------- | ------------------------------------------------ |
| F-011 | internal/ca: Registry.FindProfile, FindIssuer                                                                                     | Failed resolutions are not cached, so an unknown label costs DB lookups per request               | performance | LOW      | Accepted | —                                                |
| F-032 | internal/db/pgsql: ListMemberships; server/service/orgs: GetMembers, findMember, checkLastOwner; internal/authctx: getMemberships | The membership reads are capped at the default page (500 rows) without a next page                | correctness | LOW      | Accepted | —                                                |
| F-039 | tests/integration/docker-compose.tester.yml: TRUSTYCA_SQL_CONN                                                                    | The integration test stack connects to PostgreSQL without a client certificate                    | test gap    | LOW      | Accepted | —                                                |
| F-040 | .project/gen_certs.sh --ec-ca, --store; etc/dev/infra/csr                                                                         | The TLS certificate of Redis and PostgreSQL is ECDSA, not ML-DSA                                  | config      | LOW      | Open     | —                                                |
| F-087 | server/service/backend: RegisterIssuer; internal/ca/pbconv: ExtensionsFromPb                                                      | The extensions of a registration are not limited to a list                                        | security    | MEDIUM   | Open     | —                                                |
| F-120 | server/appcontainer: provideDb; lib/pq: Connector.open                                                                            | An open of the DB with `target_session_attrs=prefer-standby` does not end when no host accepts it | correctness | LOW      | Open     | —                                                |
| F-135 | server/appcontainer: checkConnectionFiles, checkService; lib/pq: NewConfig, Connector.open                                        | A file of the DB connection that is replaced after its check is not seen                          | correctness | LOW      | Open     | —                                                |
| F-146 | api/pb, privpb: RegisterKeyProviderRequest; server/service/backend: RegisterKeyProvider                                           | A JSON request with the former name `Types` registers a key provider for every authority type     | api         | LOW      | Accepted | —                                                |
| F-150 | internal/config: CheckFile; porto/pkg/tlsconfig                                                                                   | A TLS file that is replaced after its check is read as it is                                      | correctness | LOW      | Open     | [porto](ROADMAP.md#porto)                        |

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

### F-087: The extensions of a registration are not limited to a list

`RegisterIssuer` checks the extensions of a request against the CA profile, and
has no list of its own of the extensions a registration may carry, besides the
basic constraints and the key identifiers, which it refuses. Fix: define
that list and refuse the others before the key is made. Details are with the
maintainers.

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

### F-146: A JSON request with the former name `Types` registers a key provider for every authority type

`RegisterKeyProviderRequest.Types` became `AuthorityTypes` (`pb.CA`,
`privpb.Backend`). The number of the field stays, so a gRPC client is not
affected. A JSON client that still sends `Types` is answered without an error:
the JSON of the API skips a name that it does not know (`DiscardUnknown`), and
the provider takes the keys of every authority type, which its answer and the
list show. The console (`trustyca-ui`) sends the new name since step 8 of phase
22 of PLAN.md. The key `types` of an entry of `ca.key_providers`
is refused at the start for the same reason.

Decision: nothing in the server (2026-12-29). Nothing is deployed, so a change
of a name of the API breaks no client that is in use, and the console has the new
name.

### F-150: A TLS file that is replaced after its check is read as it is

A start and a dry run check the files of the TLS of the listeners, of the
service clients and of Redis (`config.CheckFile`) before `tlsconfig` of porto
reads them by their names. porto opens the file again by its name, so a file
that is replaced between the check and that open is not checked: the read waits
when the new file is a pipe, and takes a file of any length. A client reads its
files at each dial, and the listener of a TLS reads them again when they change,
long after the check. porto also reads the file `<cert>.ocsp` beside a
certificate, which no setting names and the check does not look at. The process
does not replace these files itself, and the operator names them, as for the
files of the DB connection (F-135). The files that the service reads itself are
not affected: they are opened once, and what was opened is checked
(`config.ReadFile`): the configuration with its hostmap and overrides, the
OAuth2 clients, the profiles of the catalog, the files of the `file://` values,
and the ones of the crypto providers and of the token provider. The migrations
are not either: xdb reads them through `config.FolderFS`, which does the same.
Fix, outside this repo: in porto (v1.2.472 reads with `os.ReadFile`, as its
`main` does on 2026-12-31), a reader of the files of a TLS that the caller
gives, as `configloader` has one.

## NOTES

The 9 left

- Accepted (4): F-011, F-032, F-039, F-146.
- Need a change outside this repo (4):
  - F-040: a Go release.
  - F-150: porto (the files of a TLS). The parts of x and xdb are done. The request is in ROADMAP.md.
  - F-120, F-135: lib/pq.
- Needs a product decision (1): F-087 (MEDIUM), marked Open.

Security observations

Nothing is deployed yet, so these are recorded here in the open. They have no
ID until one is taken up. Most serious first:

1. The login callback does not refuse an address the provider marks unverified. A reviewer's run got a token that way. Accounts and invitations are matched by address.
2. Lesser items:
   - An empty auth.allowed_redirect_domains turns the redirect check off, and the scheme is not checked.
   - API-key verification timing differs for a refused key.
   - Addresses that differ only in look-alike letters are both accepted.
   - porto's cache cleans .. segments in a key. The key cannot leave the prefix of the cache, but a part that a request gives can name another entry. This service is closed against it since #80; `cache.JoinKey` of porto, merged and not released yet, refuses such a part (ROADMAP.md).
   - lib/pq has several TLS-fallback behaviours worth a look.

### Decisions that may want to reverse

- What a caller of `SignCertificate` may give:
  - The subject and authority key identifiers are refused in a request and in a profile, also in one that lists them.
  - With a profile that lists no `AllowedExtensions`, an extension that the CA writes itself (key usage, extended key usage, subject alternative name, certificate policies, authority information access, CRL distribution point, OCSP no-check) is refused. Before, an empty list allowed all of them. Any other extension is taken as before.
  - The names of `SAN` match the patterns of the profile. Before, only those of the CSR did.
  - `Subject` still sets the subject of a profile that does not take it from the CSR (`AllowedFields`), as the API documents, and its common name matches `AllowedNames`.
- An Admin no longer withdraws the invitation of an Owner, nor replaces it with one of another role. One that expired is free.
- `UpdateIssuerRequest.LeaveKey`: an issuer is Destroyed without asking its key provider, under the policy of any destruction. The key can still sign outside the service while the provider has it; the event says that it is left. A refusal of a provider is answered with its code (409), also the one of a PKCS#11 token when it lasts until somebody changes the key, the token or its PIN; any other failure is 503. A server that is older than the field ignores it and asks the provider to remove the key; nothing is deployed, so there is none, as for F-146.
- The start and the dry run read every migration of `sql.migrations_dir` before the DB is opened, also one that the DB has already: a folder or a migration that cannot be read is refused, with the name of the setting and not the path.
- The update of x, xdb, xpki and porto:
  - xpki refuses each common name of a request that does not match `AllowedNames` itself, before the check of this service, and its error has the name, in the answer and in the log, as for a request with one common name. Before, a name that is not the last one was told by its place only.
  - A code exchange is sent once when the OAuth2 client names its `auth_style` (`header` or `params`); the dev clients of github and google have `params`. A client without one still gets a second request after a failure. With one, a provider that refuses the client itself is a failure of the server (500 `server_error`), not a refused login.
  - A one-time code is taken from the cache in one call (`GETDEL`, Redis 6.2 or later). When the answer of the cache is lost after it took the code, the login has to start again.
  - A request with a token is answered with 503 while the cache does not say whether the token is revoked, a cookie session too. Before, it was refused as if the token were invalid.
  - A certificate is signed within a minute of its check, with the serial number that was checked; the caller checks again after that.
  - Of the overrides that a hostmap names, only the one of the host is read and checked. Before, a pipe in the place of the override of another host refused the start too.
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
