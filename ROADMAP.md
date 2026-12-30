# Roadmap

Active planned work. Order is suggested, not a delivery commitment. Current runtime navigation
is in [Documentation/codemap.md](Documentation/codemap.md); the current bugs
are in [FINDINGS.md](FINDINGS.md).

## Implemented baseline

[PLAN.md](Documentation/PLAN.md) phase 1: login, orgs, projects, memberships,
invites, API keys and the authorization layer; phase 2 and 2a: the CA
tables, the CA core library (`internal/ca`: tenant-scoped issuer registry,
keys) and the issuer, profile, root and signing methods
of the CA service; phase 3: the certificate, revocation and current CRL
methods of the CA service, the `trustyca-ra` and `trustyca-aia` roles of
the backend listener and the CA client; phase 4: CRL publishing
(`internal/ca.CrlPublisher`, `PublishCrls`, the `crl_renewal` task) and the
`cert_status` task (expiry and retention); phase 5: the CIS service
(`server/service/cis`: the JSON and gRPC API for authenticated callers);
phase 6: the operator tooling (`trustycactl ca ...`,
the `privpb.Admin` support lists across orgs, the CIS commands of
`trustyca`); phase 7: the hardening; phase 8: the AIA service
(`server/service/aia`: the public AIA, CRL and OCSP routes and the OCSP
response cache on a plain HTTP listener); phase 9: the signing plane split
(`pb.CA` on the `wfe` forwards the calls of the tenants to
`privpb.Backend` on the backend listener, with a named service client per
pod role, DESIGN.md §2.1 and §2.2), which the container suite runs as a web
pod and a signing pod with tenant tokens (`tests/integration`,
`test_tiers.sh` and `test_customer.sh`); phase 18: the certificates and CRLs
of upstream CAs (RM-012: `External` issuers, `ImportCrl`, the report of the
issuers that such a CRL revokes, and the refusal of an issuer that is
revoked already); the server metadata (RM-015: the public addresses that
`ca.issuer_urls` offers and lists, and the report of the issuers with
another one, DESIGN.md §5.6); what the console could not learn from the API
(RM-017, from the review of trustyca-ui #20: `ServerMetadata.OrgKeyProviders`
says whether an org registers key providers and whether with an AWS role,
an Active issuer reports the addresses a renewal does not inherit, the CA
profile that signed its certificate and its key, and the preview of the key
of a Pending issuer names the Active issuer of its label; DESIGN.md §5.6,
[issuer-renewal.md](Documentation/design/issuer-renewal.md)).

## Active work

| ID     | Status      | Repo | Work                               | Ownership / contract                                                                                                                                                         |
| ------ | ----------- | ---- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RM-007 | Open        | — | Profile invalidation across instances | The issuer registry of a backend instance learns of a profile changed elsewhere after `ca.issuer_cache_ttl`; broadcast the invalidation to every backend instance (Redis pub/sub or PostgreSQL NOTIFY) (DESIGN.md §2.1, §5.1) |
| RM-008 | Open        | — | Least privilege of the signing plane | A data protection key for issuer keys that the web pods do not hold (today one provider wraps the token signing key and the software issuer keys), DB roles per pod role, name constraints on tenant issuing CAs, and a method allowlist per `trustyca-*` role in `authctx` instead of the prefix that trusts every service role for every reachable method (DESIGN.md §2.1) |
| RM-010 | Open        | — | Post-quantum follow-ups | The CA issues ML-DSA (FIPS 204) roots, issuers and leaves, signs their CRLs and delegates their OCSP (`KeySpec` `ML-DSA`, `CertProfile.AllowedKeyAlgorithms`, DESIGN.md §5.3); the TLS listeners and clients take an ML-DSA pair through porto (TLS 1.3 only). Open: the key paths of the providers in this service. `xpki` confirmed ML-DSA against live AWS KMS (2026-11-09) and on PKCS#11 v3.2 software tokens, not on a hardware HSM, and Google Cloud KMS has no ML-DSA for HSM keys (its ROADMAP.md item 3.2); no test here makes an ML-DSA issuer key in a KMS, although `xpki` tests ML-DSA on the `local-kms` release that the dev stack runs; DPoP and JWT keys are classical by choice, since `xpki` supports RFC 9964: `trustycactl dpop-key gen` needs a key type, and the login a way to carry a proof of 6 to 11 KB, which is in the query string today; an ML-DSA variant of the dev PKI (`etc/dev/infra/csr`, `gen_certs.sh`) and a container test of an ML-DSA wfe listener |
| RM-011 | Open        | — | Authorities owned by orgs: tiers, onboarding and key ceremonies | Design accepted 2026-12-16: [authorities.md](Documentation/design/authorities.md); PLAN.md phases 11 to 18 have what is built. Every issuer and trust anchor belongs to an org: `ca.bootstrap_config`, the platform issuers and `trustycactl ca org bootstrap` are gone (phase 14), in development too, where `make dev-ca` makes the authority. A tier (root, L1, issuing CA) is a scope with its own key, and tiers exchange a request and a certificate as files, whether a tier is an org, an air-gapped instance or `xpkitui`. New: key providers of the authorities apart from `crypto_provider`, limited by authority type and org, with `GetKeyProviders` (trustyca-ui BE-12); a profile catalog whose templates an org copies; `SignIssuerCertificate`, the only method that signs a CA request from outside the scope; `DeleteIssuer` for a Pending issuer (BE-13); ceremonies with an approval policy of N different approvers that the server enforces; the infrastructure PKI of the deployment named `trusty_infra_*` and never loaded as an issuer; a container test with two instances |
| RM-013 | In progress | [xpki](#xpki) | Key provider of an org | Built: [authorities.md](Documentation/design/authorities.md) section 6.3, PLAN.md phases 19 and 21. An Owner registers the cloud KMS account of the org (an AWS role with an external ID, an AWS access key, or a Google service account key), and the issuers of the org keep their keys there. The ID of the provider row selects the provider, never the key URI. Off by default (`ca.org_key_providers`). A scheduled task checks again that a role requires its external ID, and one that is open or denied gets no new issuer. An HSM of an org stays an entry of `ca.key_providers` that the operator limits with `orgs`. Open: a confirmation against the real AWS and Google services, the role form above all, since the emulators have no STS (the tests are there and need an account: README, "Key providers of an org against the real clouds"); a data protection key that the web pods do not hold (RM-008). The pages of trustyca-ui (authorities.md section 14) are built with the result of the check (its PLAN.md phase 13, trustyca-ui #20) and were run in a browser against the emulator with an access key: register, verify, replace the credentials, an issuer key in the provider, the refused delete. Its role form, the result of the scheduled check and Google ran on fakes only, until the confirmation against the real services. The confirmation of the credential forms themselves is item 15.4 of xpki's ROADMAP.md |
| RM-014 | Open        | — | Operators of an air-gapped instance | An instance that reaches no identity provider signs its operators in with a client certificate that the listener maps to a role. Open: a client certificate option of `trustycactl`, how such an operator is a member of an org and is counted as an approver, a certificate for each officer, and a test of an instance without an identity provider ([authorities.md](Documentation/design/authorities.md) section 10). A listener that the internet reaches keeps the mapping off |
| RM-016 | Open        | [xpkitui](#xpkitui) | Follow-ups of the upstream CAs | What RM-012 (built, [authorities.md](Documentation/design/authorities.md) section 9) left out. Another certificate for the key of an upstream CA (a renewal under the same key, a cross-certificate) is refused, so replacing one means removing the rows of every org first. The key of an upstream CA cannot be brought into the deployment, so a hierarchy is imported from the root down: taking it needs the last CRL kept, its number continued and its revocations carried over. The CRL of an upstream CA is still one per key identifier: a CA that is issued again with an identifier of another method is refused as another certificate for its key, so its rows are removed first, as for a renewal under the same key. A CA above an issuer whose key an issuer of the deployment has under another key identifier gets no row: the deployment answers for that key under the identifier of its own certificate only. A CA above an issuer whose key identifier is not derived from its key gets no row, and its addresses do not answer. A certificate that an issuer of the deployment revoked counts against an activation only once its CRL is published, and revoking the certificate of a subordinate CA does not tell the org that has the CA. When the CRL of an upstream CA revokes a CA whose key an org of the deployment has, that org is told, and the other orgs with an issuer under the CA are not: they have no row of it. Telling them needs a search by chain and a report that is kept for the issuer and the CA that revoked, not for the issuer alone. A scheduled fetch of the CRL where the upstream tier publishes it on a network. Open in `xpkitui`: the offline tool signs the CRL (its PLAN.md M9.9) |
| RM-018 | Open        | [porto](#porto) | Dry run of what porto starts | `trustycasvc --dry-run` checks what the service does itself before a listener starts: the services and the tasks, and what the container builds for them (codemap.md, server/app). What porto does as it starts is not checked, since porto checks it only while starting: what `gserver.Start` does after the services of a listener (its roles and authz rules; its certificate: the dry run does not open the files of `server_tls`, so one that is missing or cannot be read fails only the start; its addresses), the settings of `metrics` (a provider that is not supported, a provider without its section), which `appinit.Metrics` checks as it starts them, and the file of `--cpu-profile`. The crypto providers of `crypto_provider` and of `ca.key_providers` are not loaded: the dry run checks what needs none loaded, and what a loader refuses, or a key of `auth.jwt_provider` that its provider does not have, fails only the start; a dry run of an instance that has the credentials could load the providers and close them. Open: a function of porto that builds the identity and authorization providers of a listener without opening its addresses, an exported check of the metrics settings (in porto, `pkg/appinit`), and one of the settings of a Redis cache, which `appcontainer.checkRedis` repeats from `cache.NewRedisProvider` today and which would own what the parse of the address accepts and the client refuses (a `pool_size` or `min_idle_conns` beyond what the client can allocate passes `redis.ParseURL`, and `redis.NewClient` panics on it); then `App.dryRun` calls them |
| RM-019 | Open        | [xpki](#xpki) | Managed key providers of an org | Designed, not built: [kms_isolation.md](Documentation/design/kms_isolation.md) section 5.3. An org without a cloud account of its own gets a part of the account of the deployment, with an identity of its own that the signing pod takes for each provider: a key ring and a service account on Google Cloud, a role and tagged keys on AWS, so the cloud and not only the service keeps the orgs apart. Open: the templates of the operator from which the server derives the place and the identity of an org (a request names neither), an identity apart from the signing pods that makes the keys and grants the rights, the cost of a key ring or a role for each org, and `xpki`, which has to confine an AWS provider to a prefix and to tags (its ROADMAP.md item 18). PLAN.md phases 22 to 24 build the rest of that design |
| RM-020 | Open        | — | A signing workload for an org | Designed, not built: [kms_isolation.md](Documentation/design/kms_isolation.md) section 5.4. A backend that signs for one org, with the identity of that org as its only one, for an org that does not accept a signing pod shared with others. Open: a locator that finds the backend of an org behind `pb.CA` (DESIGN.md §2.1), how such a backend is deployed and given its identity, and what it checks itself of a request, since a backend that trusts the web pods for the tenant and the profile adds little. It builds on RM-008 |
| RM-021 | Open        | — | A token of an HSM that an org registers | Postponed on 2026-12-27 ([kms_isolation.md](Documentation/design/kms_isolation.md) section 5.5). Today the HSM of an org is an entry of `ca.key_providers` that the operator limits with `orgs`. Open: an org that registers a token by its label and a PIN on a PKCS#11 module that the operator declared, where the PIN is kept and who may replace it, one login to a token in a pod that serves many orgs, and how a token is shown to belong to the org that names it |
| RM-022 | Open        | — | An end-entity certificate without a subject | Decided on 2026-12-29: the service issues no certificate without a subject, and `SignCertificate` and `SignIssuerCertificate` refuse the request (`model.Certificate.Validate`). Workload identities (a URI name only) and some device certificates have their names in the subject alternative names only, which RFC 5280 section 4.1.2.6 allows with a critical extension. Open, when a profile of that kind is planned: a field of the profile that allows it, refused by default; a row without a subject (the `subject` column holds an empty string); the check that the extension is there and critical (`xpki` v2.1.359 marks the names critical when the subject is empty); what the lists, the events and the logs show in the place of the subject. The certificate of a CA keeps its subject |

### The reference for key ceremonies

`xpkitui` ([github.com/effective-security/xpkitui](https://github.com/effective-security/xpkitui),
`../xpkitui`) is how a key ceremony is run offline, and the example for RM-011 and
RM-016, whose design ([authorities.md](Documentation/design/authorities.md))
gives the service the same steps and the same digests to compare, so that a
step of the service and a session of `xpkitui` can be at either end of a
file: `Documentation/design/ceremony.md` has the two sessions, the plan, the
rehearsal, the approval and the evidence, `Documentation/operator-guide.md` the
same from the keyboard, and `PLAN.md`, M9, which CA is offline, how long each is
valid, and which configuration each one has. Its signing session writes
`out/HANDOVER.md` with what this service needs.

## Requests to our other repositories

What the items of this file and of [FINDINGS.md](FINDINGS.md) wait for in the
other repositories of `effective-security`; their `Repo` column names the
repository, and `—` means that nothing is needed from one. The quoted text of
a request stands alone: post it in that repository as it is, under its title.
_Here_ is what this repository does with the release. Checked on 2026-12-30
against xpki v2.1.359, porto v1.2.472 and xdb v1.0.179. A request is removed
when its release is taken here. RM-010 has no request: what it names of `xpki`
(item 3.2 of its ROADMAP) waits for Google Cloud.

| Repo                | Request                                                                                                     | Needed for                     | Kind     | Can start                              |
| ------------------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------ | -------- | -------------------------------------- |
| [xpki](#xpki)       | [Check every common name against AllowedNames](#xpki-check-every-common-name-against-allowednames)          | FINDINGS.md, notes             | security | Now                                    |
| [xpki](#xpki)       | [Load a PIN file without a warning that names it](#xpki-load-a-pin-file-without-a-warning-that-names-it)    | FINDINGS.md, notes             | bug      | Now                                    |
| [xpki](#xpki)       | [Tell what a PKCS#11 module answered](#xpki-tell-what-a-pkcs11-module-answered)                             | FINDINGS.md, `LeaveKey` (note) | API      | Now                                    |
| [xpki](#xpki)       | [Confirm the provider credentials on real clouds](#xpki-confirm-the-provider-credentials-on-real-clouds)    | RM-013                         | test     | With an AWS and a Google Cloud account |
| [xpki](#xpki)       | [Confine a provider to a part of an account](#xpki-confine-a-provider-to-a-part-of-an-account)              | RM-019                         | feature  | Later, with RM-019                     |
| [porto](#porto)     | [Read the TLS files with a reader of the caller](#porto-read-the-tls-files-with-a-reader-of-the-caller)     | F-150                          | API      | Now                                    |
| [porto](#porto)     | [Check a server without starting it](#porto-check-a-server-without-starting-it)                             | RM-018                         | API      | Now                                    |
| [porto](#porto)     | [Build a cache key from parts that a caller gives](#porto-build-a-cache-key-from-parts-that-a-caller-gives) | FINDINGS.md, notes             | security | Now, low priority                      |
| [xdb](#xdb)         | [Read the migrations from an fs.FS](#xdb-read-the-migrations-from-an-fsfs)                                  | F-150                          | API      | Now                                    |
| [xpkitui](#xpkitui) | [Sign the CRL of an offline CA](#xpkitui-sign-the-crl-of-an-offline-ca)                                     | RM-016                         | feature  | Now, with its design                   |

### xpki

#### xpki: Check every common name against AllowedNames

> `authority.Issuer` compares `AllowedNames` with `Subject.CommonName` only
> (`certTemplate` in `authority/issuer.go`). When a subject has several common
> names, `crypto/x509` keeps the last one there, while all of them are signed,
> since `Subject.Names` becomes `ExtraNames`. With `AllowedNames:
> ^.*\.good\.example$`, a CSR with the common names `a.bad.example` and then
> `a.good.example` is signed with both; in the other order it is refused.
> Please match every attribute with the OID 2.5.4.3 of the final subject, after
> `csr.PopulateName`, and refuse the request when one does not match. The rule
> belongs in `certTemplate`, so that `Sign` and the prepared and previewed
> certificates share it.
>
> Done when: a test signs a CSR with two common names in both orders and gets
> the refusal each time, two names that match are signed, and a subject without
> a common name behaves as today.

Here: nothing has to change. `internal/ca` checks every common name itself
(`checkNamePatterns`) and keeps doing it; the note in FINDINGS.md goes.

#### xpki: Load a PIN file without a warning that names it

> `cryptoprov.LoadTokenConfig` looks for the file of a `file:` PIN in three
> folders and logs a WARNING with its name (`pinfile`) for each one that does
> not have it. The first folder is empty, so a relative name always gives a
> warning, also when the file is then found and the load succeeds. The name can
> tell where a secret of the deployment is. Please log nothing for a folder that
> is only tried, and when no folder has the file return an error that names the
> token configuration, as the read error does now, and not the PIN file.
>
> Done when: a test loads a relative and an absolute PIN file and sees no log
> line above DEBUG, and the error and the log of a missing file do not have its
> name.

Here: update the module and remove the note in FINDINGS.md.

#### xpki: Tell what a PKCS#11 module answered

> A caller has to tell a refusal of a token, which lasts until somebody changes
> something (`CKR_TOKEN_WRITE_PROTECTED`, `CKR_PIN_LOCKED`), from a failure
> that may pass (`CKR_DEVICE_ERROR`, a lost session). The code is in the
> error chain only as `pkcs11.Error` of `github.com/miekg/pkcs11`, which needs
> cgo, so a program that is also built without PKCS#11 cannot look for it.
> Please export from `cryptoprov`, without cgo, a way to get the code and its
> `CKR_` name from an error of a provider, for example an interface that
> `errors.As` finds. The errors of `GenerateKey`, `GetKey`, `DestroyKey` and of
> a signer should have it. Which codes are refusals can stay with the caller.
>
> Done when: the interface compiles with `CGO_ENABLED=0`, a test gets the code
> of a refused `DestroyKey` through it, and `errors.Is` with
> `cryptoprov.ErrKeyNotFound` works as before.

Here: `ca.ProviderRefusal` answers a refusal of a token with 409, as it does for
the clouds, where it is 503 today.

#### xpki: Confirm the provider credentials on real clouds

> This is item 15.4 of the ROADMAP. The credentials of a KMS provider and
> `awskmscrypto.CheckRoleExternalID` ran against fake STS, token and KMS servers
> only. trustyca lets the owner of an organization register such an account, so
> please run each form once against the real services: an AWS access key, an AWS
> role with an external ID (also one whose trust policy does not require it,
> which the check has to report), and a Google service account key. For each,
> make a key, sign, list and destroy.
>
> Done when: the permissions that were enough are written down for each form,
> and what differs from the fakes is fixed or has an item.

Here: run the tests of the README, "Key providers of an org against the real
clouds", with the same accounts, then close the open part of RM-013.

#### xpki: Confine a provider to a part of an account

> This is item 18 of the ROADMAP, which has the scope. trustyca plans to keep
> the keys of several organizations in one account, with an identity for each.
> It needs an `awskmscrypto` provider that is confined to an alias prefix and to
> tags: `GenerateKey` sets them, and `GetKey`, `KeyInfo`, `ListKeys`,
> `DestroyKey` and a signer refuse a key without them, by what AWS says of the
> key and not by the ID that the caller wrote. For `gcpkmscrypto` it needs a
> test that no key ID reaches a key outside the key ring of the provider.
>
> Done when: a provider that is confined refuses, in each of these calls, a key
> of the same account that another prefix or tag has, named by its ID, its ARN
> and its alias.

Here: RM-019 uses it for the managed providers. Nothing here waits for it before
that item is started.

### porto

#### porto: Read the TLS files with a reader of the caller

> `pkg/tlsconfig` reads the certificate, the key, the CA files and
> `<cert>.ocsp` with `os.ReadFile`. A service that wants to refuse a pipe, a
> device or a file without end can only check the names first, and a file that is
> replaced after the check, or before a later reload, is read as it is. Please
> accept a reader of the type `func(name string) ([]byte, error)`, as
> `configloader.WithConfigReader` of `x` does, and use it for every one of these
> files, at each reload too. It has to be reachable from everything that loads
> TLS files: `NewServerTLSFromFiles`, `NewClientTLSFromFiles`,
> `NewKeypairReloader`, `ClientTLS.Config`, `transport.TLSInfo`, an option of
> `gserver.Start`, `cache.NewRedisProvider`, and `retriable.New`. Without a
> reader nothing changes. A missing `.ocsp` file stays no error; any other error
> of the reader for it should be reported.
>
> Done when: a test for each entry point sees all its files go through the
> reader, a reload calls it again, and an error of the reader at a reload keeps
> the pair that was loaded before.

Here: give `config.ReadFile` as the reader for the listeners, the service
clients and Redis, and remove `config.CheckFiles` where it only guarded these
reads. F-150 then has the migrations left.

#### porto: Check a server without starting it

> A service with a dry run has to say what `gserver.Start` and
> `appinit.Metrics` would refuse, without opening an address, starting a
> goroutine or registering a sink. Today it copies their rules or misses them.
> Please export three checks, and let the start use the same code:
>
> 1. In `gserver`, a function that takes the `Config`, the `jwt.Parser` and the
>    options of a listener, and checks what `Start` does after the services are
>    built: the scheme of each address against `server_tls`, the certificate
>    files with the minimum version and the cipher suites, the identity
>    providers (`roles.New`) and the rules of `authz.New`.
> 2. In `pkg/appinit`, the rules of `validateMetricsProviders`: an unknown
>    provider, one that is named twice, and one without its section. The part
>    about a sink that already runs in the process stays with the start.
> 3. In `pkg/cache`, a check of `RedisConfig`: the address, `client_tls`, and
>    the limits that go-redis enforces with a panic. `pool_size=9223372036854775807`
>    passes `redis.ParseURL`, and `redis.NewClient` then panics.
>    `NewRedisProvider` should return an error for it. No error repeats the
>    address, which can have a password.
>
> Done when: each check refuses, with the same error as the start, what the
> start refuses for these reasons, and a test shows that a check leaves no
> listener, goroutine or registered collector.

Here: `App.dryRun` calls the three, `appcontainer.checkRedis` and
`checkRedisAddress` go, and RM-018 has the crypto providers and the file of
`--cpu-profile` left. The repository `metrics` needs no change.

#### porto: Build a cache key from parts that a caller gives

> `pkg/cache` and `pkg/redisclient` clean a key as a rooted path, so `..` cannot
> leave the prefix of the provider. Inside the prefix it still can name another
> entry: `code/` followed by the input `../session/1` is the key `session/1`. A
> service that puts the input of a request in a key has to refuse this itself.
> Please add a function that joins the parts of a key and returns an error for a
> part that is empty, is `.` or `..`, or has a `/`, and say in the
> documentation of `cache.Provider` to use it for a part that comes from a
> request. The cleaning of existing keys does not change.
>
> Done when: the function has a table test with these parts, and the
> documentation of both packages names it.

Here: nothing is open to it, since the form of a one-time code is checked before
the cache is read. Use the function for the keys of `server/service/auth`, and
remove the note in FINDINGS.md.

### xdb

#### xdb: Read the migrations from an fs.FS

> `migrate.Migrate` gives golang-migrate a folder as `file://`, and
> `NewProvider` takes only its name (`MigrationConfig.Source`). A service that
> wants to refuse a pipe or a very long file can only check the names first, and
> a file that is replaced after the check is read as it is. Please let the
> caller give the migrations as an `fs.FS`: a field of `MigrationConfig`, and a
> function beside `migrate.Migrate`. `source/iofs` of golang-migrate reads one,
> with `migrate.NewWithInstance`. It also lets a service embed its migrations.
> `Source` works as today; to set both is an error. The locks, `ForceVersion`
> and `MigrateVersion` are the same for both.
>
> Done when: a test migrates PostgreSQL and SQL Server from an `fs.FS` with the
> result that the folder gives, an error of its `Open` is in the chain of the
> returned error, and a nil `fs.FS` with an empty `Source` runs no migration.

Here: give an `fs.FS` that opens a file once and checks what it opened, with the
limit of `config.ReadFile`, and remove `config.CheckFolder`. With the reader of
porto this closes F-150.

### xpkitui

#### xpkitui: Sign the CRL of an offline CA

> This is M9.9 of PLAN.md. An offline root or L1 has no tool that signs its CRL,
> so the certificates under it name a CRL that nobody publishes. trustyca
> already takes the file: `CA.ImportCrl` stores the CRL of an upstream CA and
> serves it at the address of its certificates. Please design, then build, a
> session that signs a CRL with the key of an offline CA, from the last CRL and
> the certificates to revoke, with the approval and the evidence of the other
> sessions. The file has to be one PEM block `X509 CRL` with a complete CRL (no
> delta), signed by that CA, still valid when it is imported, and with a higher
> CRL number and a newer date than the last one. The design also has to say how
> a plan gives a certificate the addresses of the CRL and of its issuer, which
> it can do only with a raw extension today.
>
> Done when: a rehearsal signs a first CRL and a second one that revokes a
> certificate, the second has the higher number and keeps the entries of the
> first, and `ImportCrl` of trustyca takes both in order.

Here: add the exchange to the container test of the two tiers, and remove the
sentence about the offline tool from RM-016.

## Completion policy

Move completed features into their owning docs and update the codemap in
the same change. Contract changes include proto/SQL generation and
compatibility notes; shared-state changes require race and multi-process
checks. Never infer completion from a historical milestone's recorded test
or benchmark result.

## Security

- A deployment sets `identity_map.jwt_dpop.external_url` to the origin its
  clients use: a DPoP proof is checked against it, never against a host of the
  request (DESIGN.md §10). Before prod, run one `--dpop-key` login plus a gRPC
  command against dev (wfe.dev.trustyca.io) with that setting, and confirm that
  the Redis of the deployment does not evict keys.

## Lint

- Tighten the golangci-lint configuration.
- Report uses of deprecated APIs (staticcheck SA1019) in lint and CI.
