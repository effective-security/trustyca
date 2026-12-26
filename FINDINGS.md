# Findings

Active defects and verification gaps. Use stable IDs in reviews; IDs are
never reused. Update or remove an item in the same change that resolves it.
Larger contract or architecture work belongs in [ROADMAP.md](ROADMAP.md).

This file is tracked and the repository is public: no exploitable security
detail goes here. Only ROADMAP.md cites these IDs; code and other docs do
not, since an item is removed when it is fixed. The next free ID is F-093.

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
| F-066 | server/service/backend: prepareRegisterIssuer; internal/ca: NewRootIssuer, NewSignedIssuer, NewPendingIssuer | A registration with an invalid SAN or extension is refused only after its key was made | correctness | LOW      | Open           |
| F-068 | server/service/auth: AuthorizeHandler | The branch that asks for the provider of `idpuser.email` a second time is unreachable | correctness | LOW      | Open           |
| F-071 | internal/ca: Registry.entry, Resolve, IssuerBySKID | An issuer built from a row that a lookup read before a mutation is kept after the invalidation | correctness | LOW      | Open           |
| F-072 | internal/ca: OrgKeyProviders.byID, load, Forget; server/service/backend: verifyKeyProvider, checkKeyProvider | A read that predates `Forget` loads the former version of a key provider again | correctness | LOW      | Open           |
| F-073 | internal/ca: Registry.InvalidateProfile, responderProfile; server/service/backend: RegisterProfile, DeleteProfile | A changed OCSP responder profile does not reach the issuers in memory | correctness | LOW      | Open           |
| F-074 | porto/xhttp/httperror: Wrap, WrapWithCtx; the DB calls of server/service | A failed DB call is answered by the text of its error: as 400 or 404, and the 404 is in no log | correctness | LOW      | Open           |
| F-079 | internal/db/pgsql: GetUserInvites, IsEmailAdmitted; server/service/orgs: DeleteOrg, DeleteProject | The invitations of a deleted org or project are kept | correctness | LOW      | Needs Decision |
| F-080 | server/service/orgs: DeleteInvite | The withdrawal of an invitation leaves no event and no log | correctness | LOW      | Open           |
| F-083 | server/app: App.dryRun; server/appcontainer: the constructors | The dry run accepts settings that the start refuses: unknown services and tasks, and what most constructors load | correctness | LOW      | Open           |
| F-084 | internal/db/pgsql/query: UpdateIssuer, ActivateIssuer, SetIssuerStatus; internal/ca: newer | Updates of an issuer that overlap can leave its current row with an `updated_at` that is not greater | correctness | LOW      | Open           |
| F-085 | internal/ca: Registry.Issuer, ResolveRequest.Issuer, CrlPublisher.publish; server/service/backend: resolveIssuer | An issuer built from a row that a caller read before a mutation is kept after the invalidation | correctness | LOW      | Open           |
| F-090 | server/app: App.Run | The dry run opens the metrics port | correctness | LOW      | Open           |
| F-091 | internal/config: CheckRedirectDomains | An entry of `auth.allowed_redirect_domains` that is not a plain host name or address passes the check at load | config | LOW      | Open           |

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

### F-066: The SAN and extensions of an issuer are checked after its key is made

`RegisterIssuer` does not check the values of `SAN` and `Extensions` before
`registerIssuerOp.run` makes the key: a name that does not parse, an extension
without a value and one that the CA profile does not allow fail the certificate
request or the signature. The key is destroyed then, but each such request makes
one; a cloud KMS schedules it for deletion and keeps it for the waiting period.
The preview of a ceremony refuses these values for a root and for an issuer that
a parent signs, and not for a Pending issuer. Fix: check them in
`prepareRegisterIssuer`, with what `PreviewRootIssuer` and
`PreviewSignedIssuer` do and a check of the request for a Pending issuer.

### F-068: A branch of AuthorizeHandler is unreachable

`AuthorizeHandler` asks `providerForEmail` for the provider of
`idpuser.email` when the request names no provider, and answers `unsupported
IDP` (HTTP 400) when it gets none. The later `else if idpuserEmail != ""`
branch, which asks again and would return the error of `AuthProviderForEmail`,
is therefore never reached. The handler and `GetProviders` answer the same
address with different statuses. Fix: remove the dead branch, and decide on one
answer for both.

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
affected: it reads the label again, and the current row builds the issuer
again or refuses the request (F-084 has the exception). Fix: take the
generation before the row is looked up, one of the whole registry for
`IssuerBySKID`, which has no org before it reads, and compare it when the
built issuer is added. The change must keep three things: the requests that
wait for one build share it also when it is not kept; a build that is not
kept leaves the entry of a retired key provider to the lookups by hash; a
build that fails wakes one waiter, not all.

### F-072: A read that predates `Forget` loads the former version of a key provider again

`OrgKeyProviders.byID` reads the row of a key provider and `load` adds the
provider to memory afterwards. `Refresh` is safe, since `load` keeps the newer
version of the row. `Forget` only removes, and the backend calls it when the
row changed and its new version is not in memory: after a `Refresh` that
failed (`verifyKeyProvider`), and for a row that is not the one an operation
was prepared with (`checkKeyProvider`). A lookup that read the row before the
change can add the former version after `Forget`, with nothing in memory to
compare it with, and the issuers of the org are then built with the former
settings and credentials of the provider until `ca.issuer_cache_ttl` passes,
as on another instance. A deletion is not concerned: `DeleteKeyProvider`
refuses while an issuer that is not Destroyed has its key in the provider and
clears the reference of the others, so no usable issuer names a provider that
is loaded again after its row is deleted. Fix: a generation that `Forget`
raises and `load` compares, as the registry has for the resolutions of its
labels.

### F-073: A changed OCSP responder profile does not reach the issuers in memory

An issuer is built with the profile of its delegated OCSP responder
(`responderProfile`) and keeps it. `RegisterProfile` and `DeleteProfile`
invalidate the resolutions of the profile only (`InvalidateProfile`), so an
issuer in memory signs the certificates of its responder with the former
definition until it is built again: after `ca.issuer_cache_ttl`, an eviction or
an invalidation of the issuer, on the instance that made the change as on the
others. The change is checked before it is stored (`checkResponderIssuers`), so
the issuer still loads with the new definition. Fix: `InvalidateProfile` also
drops the issuers in memory whose settings name the label in its scope, or the
backend invalidates the issuers that `ListResponderIssuers` returns.

### F-074: A failed DB call is answered by the text of its error

`httperror.Wrap` of porto chooses the status of a plain error by its text: one
that contains `not found`, `Not Found` or `404` is HTTP 404 (gRPC NotFound), one
that contains `invalid`, `bad` or `400` is HTTP 400. The services answer a failed
DB call with `httperror.WrapWithCtx(ctx, err, "request failed")`, so a failure
whose text reads like one of these (`driver: bad connection`, a file of the
connection that is `not found`, a reset that names a port with `404` in it) is
answered as a bad request or as not found, not as a failure of the server. porto
does not log a 404 (`logRequest` of gserver, `logError` of marshal), so the cause
of that one is in no log. Fix: answer a failed DB call with the status of a
server failure where the caller knows it is one, in one helper for the services,
or log the cause before it is wrapped.

### F-079: The invitations of a deleted org or project are kept

`DeleteOrg` and `DeleteProject` set the status Inactive and keep the pending
invitations, and `GetUserInvites` and `IsEmailAdmitted` do not look at that
status. Such an invitation should end with its org or project. Fix: delete the
invitations with the org or the project, or leave those of an Inactive one out
of `GetUserInvites` and `IsEmailAdmitted`.

### F-080: The withdrawal of an invitation is not recorded

`AddMember` records `Member invited` and logs the invitation, and
`DeleteMember` records `Member removed`. `DeleteInvite` deletes the invitation
and records nothing: `pb.EventType` has no value for it, and the service logs
no line. The events of an org so show an invitation and never its end, unless it
was accepted. Fix: an event type for the org and for the project scope, recorded
with a NOTICE line when an invitation was deleted, and not when none matched.

### F-083: The dry run accepts settings that the start refuses

After the checks of `App.loadConfig`, `--dry-run` opens the DB and loads the
OAuth2 clients, and nothing else. It does not look up the names in the
`services` of an enabled listener (`service.Factories`) and in `tasks`
(`tasks.Factories`), and it does not run the other constructors of the
container that these services and tasks need: a `jwt_provider` file that does
not exist, or a `cache.provider` that is not supported, passes the dry run and
fails the start. Fix: in `App.dryRun`, look up the names, and resolve the
constructors that the enabled listeners and the tasks need where that has no
side effect. It must open no listener, no metrics port and no connection that
the dry run does not need: of a constructor that connects (Redis, a KMS), check
only the settings. It can be done one constructor at a time.

### F-084: Updates of an issuer that overlap can leave its current row with an `updated_at` that is not greater

`Registry.entry` builds an issuer in memory again when the row has a greater
`updated_at` than the built one (`newer`, a strict comparison). `UpdateIssuer`,
`ActivateIssuer` and `SetIssuerStatus` set the column to `Now()`, the start of
the transaction, and the column has milliseconds. The operations of an org
share its lock, so only the row lock of the issuer orders two updates of it:
two that commit in the reverse order of their start, or within one
millisecond, leave the current row with an `updated_at` that is not greater
than the one of the row before it. A built issuer of the former row that is
in memory then (F-071, F-085, or on another instance) serves the current row
until `ca.issuer_cache_ttl` passes or it is evicted. The effect is outdated
settings only: a renewal has another row ID, and an issuer that is no longer
Active is refused by its row. Fix: set `updated_at` in the three queries as
the key providers do (`exprNextVersion` of `query/keyprovider.go`,
`GREATEST(Now(), updated_at + INTERVAL '1 millisecond')`), so that every
update of a row has a greater one.

### F-085: An issuer built from a row that a caller read before a mutation is kept after the invalidation

`Registry.Issuer` (the CRL publisher) and `ResolveRequest.Issuer` (a request
that names its signing issuer by ID, `resolveIssuer`) build the issuer of a
row that the caller read. When the caller read it before a mutation and the
build ends after the invalidation, the issuer of the former row is added and
found as in F-071. The registry cannot tell when the row was read. Fix, after
F-071: the registry reads the row by its ID itself under the generation, or
the caller takes the generation before it reads and passes it with the row.

### F-090: The dry run opens the metrics port

`App.Run` sets up the metrics before it reaches the branch of `--dry-run`, so a
dry run with the Prometheus metrics enabled listens on their address. Next to a
running instance of the same configuration it fails with the address in use,
though it is meant to check the configuration without starting anything. Fix:
set up the metrics after the branch of the dry run.

### F-091: A redirect domain that is not a plain host name passes the check at load

`CheckRedirectDomains` refuses an entry of `auth.allowed_redirect_domains` with
ASCII capitals, with white space or empty. It says nothing about any other entry
that is not a host name or an address in the form the login compares: one with a
port or a scheme (`localhost:4200`, `https://app.example.com`), a wildcard
(`*.example.com`), an address in brackets (`[::1]`), a dot at the end, capitals
that are not ASCII, or a character that no host name has, such as a zero-width
space, a byte order mark, a soft hyphen, a NUL or invalid UTF-8. Such an entry
matches no host that a client can reach, or only an unusual spelling of one, so
a login that uses the host gets `redirect_url not_allowed`. Fix: accept only what
can be compared: a host name of lower-case ASCII letters, digits, hyphens and
dots, without a dot at the end (another script in its `xn--` form), or an IP
address in the form `url.URL.Hostname` returns. A configuration that lists
another entry beside the right one would then not start.
