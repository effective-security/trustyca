# Trusty CA Implementation Plan

Execution plan for [DESIGN.md](design/DESIGN.md), from phase 11 for
[authorities.md](design/authorities.md), in phase 20 for
[issuer-renewal.md](design/issuer-renewal.md), and from phase 22 for
[kms_isolation.md](design/kms_isolation.md). Phases are ordered by dependency;
each phase ends with a green `make build test lint`. A finished phase keeps a
one-line summary here: its steps, decisions and tests are in the git history
of this file (`git log -p -- Documentation/PLAN.md`) and in the
[codemap](codemap.md).

## Completed phases

| Phase | Delivered |
| ----- | --------- |
| 0     | Design artifacts: DESIGN.md, this plan, the tables of `sql/trustycadb/migrations/1_tables.up.sql` with nullable `(org_id, project_id)` tenancy, the protos with `(es.api.allowed_roles)` and `(es.api.scopes)` |
| 1     | Orgs, projects, memberships, invites, API keys and the authorization layer (`internal/authctx`: roles, grants, scopes, the Authorizer, CheckAccess), DESIGN.md section 3 |
| 2     | The CA tables in `internal/db` and the CA core library (`internal/ca`: keys, issuer creation; its platform bootstrap went in phase 14) |
| 2a    | Multi-tenant issuer resolution: the issuer registry keyed by row ID with scoped label resolution and its caches (DESIGN.md section 5.1), with the warm and cold resolution benchmark |
| 3     | The CA gRPC service: issuers, profiles, roots, signing, certificates, revocation and the current CRL, the `trustyca-ra` and `trustyca-aia` identities |
| 4     | The revocation pipeline: CRL publishing (`internal/ca.CrlPublisher`, `PublishCrls`, the `crl_renewal` task) and the `cert_status` task (expiry and retention) |
| 5     | The CIS service (`server/service/cis`): the read-only JSON and gRPC API of authenticated callers |
| 6     | Operator tooling: the `ca` commands of `trustycactl` (`ca org bootstrap` went in phase 14), the `privpb.Admin` support lists, the CIS commands of `trustyca` |
| 7     | Hardening: the metrics of DESIGN.md section 11, deny by default on the backend listener, the load test of the CA tables (`tests/load`, Documentation/perf/load-certificates.md) |
| 8     | The AIA listener (`server/service/aia`): the issuer certificate, CRL and OCSP routes of the issued certificates over plain HTTP, the OCSP response cache |
| 9     | The signing plane (steps 1 to 3, 5 and 6): named service clients, `privpb.Backend` on the backend listener with every CA method and an explicit `OrgID`, `pb.CA` on the wfe as a proxy that takes the org of the token (DESIGN.md sections 2.1 and 2.2); step 4, the two pods in one stack, is phase 17 |
| 10    | Web UI sessions: the cookie session of the console, the `local` identity provider, token revocation and the container integration tests (section below) |

## Phase 10: Web UI sessions (done)

The console (`trustyca-ui`) calls the `wfe` over gRPC-Web in bearer mode or
in cookie mode (its DESIGN.md section 4.2). The cookie mode, its CORS, the
`local` provider of the tests and the integration suite were compared with
cynos, whose console runs the same porto stack, and brought in line.

1. Cookie session: `POST /v1/auth/org` (`AuthOrgHandler`, the BE-2 item of
   the console plan) runs the org switch of `Auth.SelectOrg` and writes the
   new token into the auth cookie with a new CSRF cookie; `SelectOrg` (gRPC)
   keeps returning no token to a cookie session. `GET /pb.Auth/RevokeToken`
   went: a GET passes porto without the CSRF check, so any page could sign
   a cookie session out; the sign-out is `DELETE /pb.Auth/RevokeToken`,
   which removes the cookies first.
2. Token revocation: the JWT parser of the container has porto's
   revocation over the cache (Redis), as cynos does. Before it every
   `RevokeToken` answered Unimplemented, so a signed-out token stayed valid
   until it expired. A guest is refused (`no token to revoke`).
3. The `local` identity provider: offered only by `service.environment:
   local` in `service.cluster: local` (`config.Service.IsLocal`, the dev
   configuration; every other environment fails closed). `local+<user>@<domain>`
   signs in as `<user>@<domain>` without an invitation, and the authorize
   end-point sends the browser to the callback of its own host, so the
   cookies are set for the host the console logs in on.
4. Configuration: the wfe CORS admits the console in cookie mode
   (`https://app.local.trustyca.io:4200`, under the cookie domain
   `.local.trustyca.io`); the server certificate of `make gen_test_certs`
   names `api.local.trustyca.io` (`TEST_CERTS_SAN`); the `"*"` exposed
   header went (a credentialed response never honors it).
5. The `trustyca` CLI sends the stored token over gRPC to every server, not
   only to the hosts of its config file, as its HTTP client does.
6. `tests/integration` and `make docker-citest`, also in CI: the service
   image in a compose stack with its own PKI, PostgreSQL, Redis and the KMS
   emulator; the CLI signs users in through the `local` provider
   (`test_auth.sh`), and curl plays the browser and the console in cookie
   mode (`test_cookies.sh`: CORS, the cookies, the CSRF double submit over
   gRPC-Web and REST, the org switch, the sign-out). The binaries link the
   PKCS#11 provider with cgo, so `make docker-build` compiles them in the
   golang image of the Debian release the images run on.

## Phases 11 to 19: authorities owned by orgs

Design: [authorities.md](design/authorities.md), accepted 2026-12-16. Each
phase rewrites the sections of DESIGN.md, the README and the codemap that it
makes wrong.

| Phase | Content | Design | Status |
| ----- | ------- | ------ | ------ |
| 11    | Key providers of the authorities | Section 6 | Done |
| 12    | Profile catalog | Section 7 | Done |
| 13    | The signing step between tiers | Sections 3.3, 4 | Done |
| 14    | Orgs only: the bootstrap goes | Sections 3.4, 8, 13 | Done |
| 15    | The infrastructure PKI apart | Sections 3.1, 13.1 | Done |
| 16    | Ceremonies and the approval policy | Section 5 | Done |
| 17    | Container suite with two instances | Section 13.3 | Done |
| 18    | Upstream CAs and their CRLs (follow-ups: ROADMAP RM-016) | Section 9 | Done |
| 19    | Key providers of an org (not run against the real clouds: ROADMAP RM-013) | Section 6.3 | Done |

### Phase 11: key providers of the authorities

1. Configuration: `ca.key_providers` (name, description, config, types,
   orgs) and `ca.pkcs11_manufacturers`; `crypto_provider` keeps the keys of
   the service and is given to the token provider, and is empty when the
   service has no key in a provider. The container loads the providers of
   the authorities only for a process with the backend service or the
   `crl_renewal` task.
2. `internal/ca.Keys` resolves a provider by its configured name for an org
   and an authority type; an empty name is the first provider that admits
   both. `issuer.key_provider` stores the name. The software provider stays
   behind `ca.allow_software_keys`.
3. `GetKeyProviders` on `pb.CA` and `privpb.Backend` (`Admin`), with its
   CLI command (`trustycactl ca providers`): name, description, kind and
   types, nothing of the configuration. The set is the configuration's, so
   it is returned whole.
4. Development: the providers `issuing` (`kms1`) and `root` (`kms2`); the
   container stack has one emulator, `kms`, for every type. A PKCS#11
   provider is a `key_providers` entry whose manufacturer is listed in
   `ca.pkcs11_manufacturers`.
5. Tests: a provider that does not take the type or the org is answered as
   not found; the order of the list; `ImportIssuer` with a key of another
   scope stays refused; the provider map under the race detector.

### Phase 12: profile catalog

1. `ca.profile_catalog`: a folder with one profile per file, read and
   validated when the signing pod starts; a template that does not validate
   stops the start. `etc/dev/profiles` grows into the catalog: `root_ca`,
   `l1_ca`, `issuing_ca`, `server`, `client`, `peer`, `ocsp`, `code_sign`,
   `timestamp`, `data_encryption` and the STIR/SHAKEN set. The STIR/SHAKEN
   templates name the CRL of the policy administrator with its CRL issuer,
   as a profile extension (`2.5.29.31` with typed content, which `xpki`
   encodes), and follow ATIS-1000080 clause 6.4.1: a CA made from them has
   no cRLSign key usage. `issuer.crl_sign` records that with the
   certificate: such an issuer publishes no CRL, a publishing run skips it
   and the summary does not count it.
2. `GetProfileTemplates` (`Viewer,APIKey`, `ca:read`): the catalog is the
   deployment's and bounded, so it is returned whole.
3. `RegisterProfileRequest.Template`: the server copies the template, then
   applies the fields of the request; the copy keeps the name of its
   template in its `config` (`CertProfile.Template`). A change of the
   catalog never changes a copy.
4. CLI: the list of templates, and `--template` on the profile command.
5. Tests: a copy with and without overrides; an unknown template; a copy
   that survives a changed catalog; the catalog is not a profile a request
   can sign with.

### Phase 13: the signing step between tiers

1. `SignIssuerCertificate` on `pb.CA` and `privpb.Backend` (`Admin`, no API
   key): a CA profile of the signing issuer, the request of a key outside
   the scope, the path length check of `RegisterIssuer` with a parent, the
   optional SHA-256 of the request. The certificate and its issue event are
   one transaction in the scope of the signing issuer; the answer has the
   certificate, the chain and the root.
2. `SignCertificate` refuses a CA profile.
3. `DeleteIssuer` for a `Pending` issuer: the row removed while it is
   still `Pending`, the key destroyed in its provider, an `IssuerDeleted`
   event written.
4. CLI: the request of a `Pending` issuer to a file (`ca issuer request`),
   the signing step from a request file to certificate, chain and root
   files (`ca issuer sign`), the activation from those files (`ca issuer
   activate`), `ca issuer delete`; each prints the digests of section 4.3,
   which the service computes (`Issuer.CsrSha256`, the answer of the
   signing step).
5. Tests: an org signs the request of another org and the other activates;
   two projects of one org; a request with a wrong digest, a profile that
   is not a CA profile, a chain without room, a `User` and an API key are
   refused; a deleted `Pending` issuer frees its label and its key; a
   certificate does not outlive the issuer that signs it; the certificate
   of a root has no AIA and no CRL address.

### Phase 14: orgs only

Done.

1. `ca.bootstrap_config`, `internal/ca/bootstrap.go`, the platform parent
   of `RegisterIssuer`, `trustycactl ca org bootstrap` and `Platform` of
   the `privpb.Admin` lists are gone. `org_id` of the six CA tables is
   `NOT NULL`: a lookup by label or a count without an org fails before
   the database (`query.ErrOrgRequired`), a mutation matches `org_id = ?`,
   and only the support lists and the tasks name every org. Admin's
   `trustycactl ca root list` is a support list. Tenant `ListRoots` uses
   the token's org. The CIS `GetRoots` takes
   the org of the request or of the caller's token.
2. No shared fixture was needed: the suites that used `trusty.l1` and
   `trusty.svc` register the root and the issuing CA of an org of their own
   through the service, which is also the test of the onboarding.
3. `make dev-ca` (`.project/dev_ca.sh`): the orgs `dev-root` (the root and
   the L1 CA, a project each) and `dev` (the issuing CA, org-wide, and its
   profiles), files between the tiers, against the local service. A second
   run changes nothing, and a run that stopped continues from the request
   of a `Pending` issuer.
4. Files: `etc/dev/ca-config.*.yaml` and `etc/dev/certs/ceremony.yaml` are
   gone; `etc/dev/ceremony/root`, `l1` and `shaken` have the plans of the
   offline tiers for `xpkitui`, one folder for each CA, with the
   configuration of that CA only (`etc/dev/ceremony/README.md`).
   The CA configuration of the infrastructure PKI moved in phase 15.
5. Documents: DESIGN.md sections 4, 5.1, 5.2, 6, 9 and 10, the README
   (onboarding without a bootstrap), the codemap.
6. Tests: a service that starts with no issuer
   (`TestRegistry_StartsEmpty`, the first block of `test_operator.sh`); the
   onboarding of section 8 through the API and through the commands of the
   operator; the registry without the platform scope under the race
   detector.

### Phase 15: the infrastructure PKI apart

Done.

1. The names and the layout of section 13.1: `trusty_infra_root`,
   `trusty_infra_ca`, `trusty_infra_ec_ca`, `trustyca_store`,
   `etc/dev/infra/` (`root/`, `csr/`, a CA configuration for the root and
   one for the CAs, a README with the hierarchy). The development root was
   made again with a subject that says what it is
   (`Trusty Infra Dev Root CA`), and the root signs both CAs: the PKI has
   two tiers.
2. `gen_certs.sh` (`--root`, `--ca`, `--ec-ca`, `--store`,
   `--root-ca-config`, `--ca-prefix`; a certificate file ends with the
   certificate of its CA), the `Makefile` (`gen_test_root`,
   `gen_test_certs`, `start-localstack`, `SQL_CONN_TLS`), the compose
   files, the configurations, `tests/integration/setup.sh`, the SQL start
   script, the CLI defaults and the README follow. `etc/dev/certs` is gone.
3. Tests: `make gen_test_certs`, the local stack, `make test` and
   `make docker-citest` with the new names; no file or subject of the
   infrastructure PKI is named by a CA test. The parse tests of the two
   CLIs keep their configuration in a folder of the test, not in the home
   of the developer or in `/tmp`, where a file of an earlier run named the
   old root.

### Phase 16: ceremonies and the approval policy

Done.

1. Tables `ca_policy`, `ceremony`, `ceremony_approval` and their DB methods
   (reads on the read-only interface, the moves in transactions or as one
   statement that carries its condition): `DecideCeremony` counts the
   approvals of a ceremony in a transaction that locks it, `ClaimCeremony`
   takes the lease of an execution and `CompleteCeremony` ends it.
   `Expired` is computed from `expires_at`, never stored.
2. `GetPolicy`, `SetPolicy`, `CreateCeremony`, `ApproveCeremony`,
   `RejectCeremony`, `CancelCeremony`, `ExecuteCeremony`, `GetCeremony`,
   `ListCeremonies` on `pb.CA` and `privpb.Backend`, with the roles of
   section 5.3 and the events of section 5.5. None takes an API key, and
   only a caller with a user moves a ceremony.
3. Each method under the policy is a `prepare` that changes nothing and an
   operation that runs (`server/service/backend/operation.go`), shared by
   the direct call and the ceremony. The request is frozen as its protobuf
   bytes with their SHA-256; an execution verifies them, checks the
   operation again as its caller, and asks for the approvals of the policy
   now in force as well as of the one the ceremony was created under.
4. The preview of a root, of an issuer signed by a parent and of a signing
   step (`internal/ca/preview.go` over `authority.PreviewRoot` and
   `Issuer.Preview`), stored with the ceremony; the certificate with its
   SHA-256 for an activation, an import and a destruction.
5. The direct calls are refused where the policy asks for two or more
   approvals (section 5.4), for the operator and the RA too.
6. CLI: `trustycactl ca ceremony list|get|approve|reject|cancel|execute`,
   `ca policy get|set`, and `--ceremony` on `ca issuer
   register|import|sign|activate|destroy` and `ca policy set`. `ca ceremony
   execute` writes the files of a signing step.
7. Tests: creating a ceremony is the first approval, so a policy of 1 is
   approved at once; the one who asks counts once; the same person twice
   counts once; an approval with another digest is refused; concurrent
   executions, one wins (race detector, over the mock and over the
   database); an API key and a caller without a user are refused; a policy
   change is itself under the policy; a number above the possible approvers
   is refused; a policy raised after the approvals stops the execution;
   expiry; a failed execution run again; the direct call with one and with
   two approvals; the tiers of a hierarchy through ceremonies
   (`TestService_Ceremony_Tier`, `TestService_Ceremony_EndToEnd`).

### Phase 17: container suite with two instances

Done.

1. `tests/integration` runs two instances on two networks that share no
   container but the test runner: the offline one (every listener, its own
   database, KMS and secrets, the cache of one process) with the root and
   the L1 CA, and the online one as a web pod (`--backend-listen-url none`)
   and a signing pod (`--wfe-listen-url none --aia-listen-url none`) over
   one database, which is also the two-app test of phase 9 step 4: the four
   earlier tests run unchanged against the two pods.
2. `test_tiers.sh` runs the offline instance under a policy of two
   approvals, with two operators: the root, the L1 CA and the signing step
   are ceremonies. It carries the request of a tenant's issuing CA from the
   online instance to the offline one and the certificate, the chain and
   the root back, as files, signs server certificates through the `wfe`
   with a tenant token, checks one with `openssl verify` against the root
   of the offline instance, revokes another, and reads the OCSP answers,
   the CRL and the issuer certificate at the URLs the certificate carries,
   from the AIA of the web pod.
3. The tenant CLI got the two commands the test signs and revokes with,
   `trustyca cert sign` and `trustyca cert revoke`, on `pb.CA`
   (`Cli.CAClient`, gRPC only).
4. Found by the offline instance and fixed: the code exchange of the CLI
   login failed with `cache.provider: memory`, since the one-time code was
   stored as a string and read as bytes (`Test_LocalProvider_Code` covers
   both cache providers).

### Phase 18: upstream CAs and their CRLs

Done.

1. `IssuerStatus.External`: `ActivateIssuer` and `ImportIssuer` add, in
   their transaction, a row for each CA of the verified chain above the
   issuer that the org does not have and no issuer of the deployment has
   the key of (`core.UpstreamIssuers`, `db.RegisterUpstreamIssuers`). The
   AIA route serves its certificate; it signs nothing, its status does not
   change, and `DeleteIssuer` removes it once no issuer of the org is under
   it (`db.DeleteUpstreamIssuer`).
2. Two orgs under one upstream CA: `UNIQUE (skid)` holds for the issuers
   that have a key and `UNIQUE (org_id, skid)` for the `External` rows, so
   each org has a row of its own with the same certificate, and the
   deployment has one CRL for the key identifier. Another certificate for a
   registered key identifier is refused, a row is added only for a key
   identifier that is derived from the key (`core.KeyIDDerived`), which
   `ImportIssuer` and `ActivateIssuer` now require of the certificate of an
   issuer too, and a key identifier is that of an issuer with a key or of
   upstream CAs, never both. A removal moves the CRL to the row of another org, and the last
   one takes it away; its number stays (`last_crl`), so no older CRL is
   imported later, and an issuer with the key of that CA is refused
   (`db.ErrFormerUpstream`).
3. `ImportCrl` (`Admin,Security,APIKey` with `ca:write`; `core.ParseCrl`,
   `core.UpstreamCrl`, `db.ImportCrl`): one complete CRL, signed by an
   `External` issuer of the org, with a higher number than the stored one
   and a `thisUpdate` that is not earlier. The CRL route serves it, `GetCRL`
   answers every org under the CA, the summary counts it with a renewal
   window of 30 days, and the publishing runs skip the row. An issuer of
   the deployment that the CRL revokes is reported to its org
   (`core.RevocationReporter`, a `CertificateRevoked` event), once for a
   CRL; the `crl_renewal` task repeats a report that was cut off.
   `ActivateIssuer` and `ImportIssuer` refuse an issuer that a stored CRL
   revokes, itself or a CA above it (`core.FindChainRevocation`).
4. The CLIs: `trustycactl ca crl get --out` writes the CRL of an authority
   to a file, and `trustycactl ca crl import` and `trustyca crl import`
   bring it in, in PEM or DER (`clioutput.ReadCRL`).
5. Tests: the certificate and the CRL checks of the core; the queries and
   the transactions on PostgreSQL (two orgs under one CA, the removal of
   one, another certificate for a key identifier, the number that only
   grows); the service with the CA and the AIA over the database
   (`TestService_Upstream_EndToEnd`); and in the container suite the CRLs
   of the offline root and L1, carried as files, imported by the tenant and
   the operator, fetched at the addresses the certificates carry, and
   checked with `openssl verify -crl_check_all` before and after the
   offline tier revokes the issuing CA.

### After phase 18

The console, in `trustyca-ui` (its PLAN.md phase 11 and its DESIGN.md
sections 8.1, 8.3 and 8.7 to 8.10, from section 14 of the design), has the
pages of these phases: the form that creates a first org and the setup guide,
the ceremonies with their previews and approvals, the issuer pages on top of
them with the signing step and the key providers, the profile catalog, the
approval policy of the org, and the upstream CAs with their CRLs. Its tests
run against fakes; the flow itself is tested against a server by `make dev-ca`
and `make docker-citest` here, and by hand in a browser.

The `trustyca` CLI then got the authority commands of a customer:
`trustyca ca ...` (`api/cli/command/ca`) has the commands of `trustycactl
ca ...` on `pb.CA`, in the org of the token, with `--project` for a project
and no `--org`. `cert sign`, `cert revoke` and `crl import` of phases 17 and
18 moved under it (`trustyca ca cert sign`, `ca cert revoke`, `ca crl
import`). The two trees share their flags (`internal/cliflags`).
[LOCAL_TESTING.md](LOCAL_TESTING.md) is the flow of a customer, run by hand
on the dev database: an offline org with a root and an L1 CA under a policy
of two approvals, an issuing CA in another org, and a server certificate.

The server metadata followed (RM-015, DESIGN.md section 5.6): the
operator configures the public AIA, OCSP and CRL addresses of the issuers
in `ca.issuer_urls`, a default URL template and an optional list per
address; `GetServerMetadata` on `pb.CA`, `privpb.Backend` and
`privpb.Admin` (`trustyca ca metadata`, `trustycactl ca metadata`) returns
them for the issuer wizard of the console, and a list is enforced on the
settings of `RegisterIssuer`, `ImportIssuer` and `UpdateIssuer`, in a
ceremony when it is created and when it is executed. The dev configuration
offers the routes of its `aia` listener and lists none; the container suite
runs both instances under a list (`test_customer.sh`, `test_tiers.sh`). The
issuer forms of the console read it. An issuer registered before the list
keeps its address, and `Issuer.UnlistedURLs` reports it in the answers on
issuers and in both CLIs.

What the console could not learn from the API followed (RM-017):
`ServerMetadata.OrgKeyProviders` says whether an org can register key
providers and whether with an AWS role; an Active issuer reports the
addresses a renewal does not inherit (`UninheritedURLs`), the CA profile
that signed its certificate (`CAProfile`, the column `issuer.ca_profile`,
empty for a certificate of another tier and for the issuers registered
before it) and its key (`KeySpec`, with `KeySpecUnsupported` when the
service generates no such key); and the preview of a ceremony for the
key of a Pending issuer names the Active issuer of its label (`ActiveID`,
`ActiveSha256`).

### Phase 19: key providers of an org

Done. It is built on `xpki` v2.1.349, which loads a key from a given provider,
checks that a role requires its external ID and closes an AWS provider.

1. Schema and DB: the `key_provider` table and `issuer.key_provider_id` in
   `1_tables.up.sql` and its down migration, the generated model and schema;
   `RegisterKeyProvider`, `GetKeyProvider`, `GetOrgKeyProviders`,
   `GetKeyProviderIssuer`, `UpdateKeyProvider` and `DeleteKeyProvider` of the
   DB, each in the org of the row. A change holds the lock of the org that an
   authority operation shares.
2. `internal/ca`: `OrgKeyProviders` loads a provider from its row with the
   model `kp-<id>`, keeps it for `ca.issuer_cache_ttl`, and retires the one
   that new credentials replace with the issuers built on it. Generating,
   signing, importing, the check of the scope and destroying go through the
   provider of the row.
3. Verification: one key is listed, a role is checked for its external ID, the
   AWS account is the one of the first verification, and the key of an issuer
   in the provider is compared with its certificate.
4. API: the methods of section 11 on `pb.CA`, `privpb.Backend` and
   `privpb.Admin`, their events, `ImportIssuerRequest.KeyProvider`, the ID of
   the provider in the digest of a ceremony, and `GetKeyProviders` with the
   providers of the org first.
5. Configuration: `ca.org_key_providers` (`enabled`, `aws_principal`, and
   `aws_endpoint` for an emulator, which the prod environment refuses), off by
   default and on in the dev configuration.
6. CLIs: `trustyca ca provider ...` and `trustycactl ca provider ...`. A
   secret is read from a file, never from a flag.
7. Tests: two orgs with one cloud and one name over the two KMS emulators of
   the local stack (`orgprovider_e2e_test.go`), and an access key against the
   emulator of the container suite (`test_customer.sh`). The emulators have no
   STS and no accounts: the role form and the account of an access key are
   tested with fakes, and nothing
   ran against the real services (ROADMAP RM-013).

## Phase 20: issuer renewal under one label (done)

Built from [issuer-renewal.md](design/issuer-renewal.md),
accepted 2026-12-24. A new issuer takes the label of the one it replaces in one
transaction, so the label always has an Active issuer. The schema is created
again; signing pods of an older version must not run on it.

1. Schema and DB: `unique_issuer_org_project_label` becomes a partial unique
   index, one Active and one Pending issuer for a label of a scope;
   `FindIssuer` prefers the Active, then the Pending, then the newest issuer;
   `GetLabelIssuers`, and `ArchiveIssuer`, which archives only an Active one.
2. `internal/ca`: the registry caches a label only while its issuer is Active,
   and a parent or a signing issuer that is given by ID is resolved by its row,
   not by its label again.
3. `ReplaceID` on `RegisterIssuer` and `ImportIssuer`: the checks before a key
   is made, the archival in the same transaction, and the settings of the
   Active issuer for a request without a `Config`.
4. `ReplaceID` on `ActivateIssuer`, for a renewal that another tier signs.
5. Ceremonies: the replaced issuer in `CeremonyPreview`, and the copied
   settings in the frozen request.
6. CLIs: `--replace` on `ca issuer register`, `import` and `activate` of
   `trustyca` and `trustycactl`.
7. Tests: a signature at every step of a renewal, a failure after the archival,
   two renewals at the same time, two keys under one label in the key
   providers, and a renewal under the offline L1 in the container suite.
8. Documents: DESIGN.md, the codemap, the generated references and ROADMAP.md.
   The console (`trustyca-ui`) follows with a Renew action.

## Phase 21: the roles of the key providers are checked again (done)

Design: [authorities.md](design/authorities.md) section 6.3. An org can open
the trust policy of its role after it was verified. The schema is created
again.

1. Schema and DB: `role_check` and `checked_at` of `key_provider`;
   `ListRoleKeyProviders`, and `SetKeyProviderCheck`, which stores a result
   with its event only over the row that was checked.
2. `internal/ca`: `KeyProviderChecker`. `Keys.Provider` refuses a provider
   whose role is open or denied, and the backend checks it again in the transaction of
   the operation.
3. The `key_provider_check` task, in the dev configuration every hour.
4. API and CLIs: `OrgKeyProvider.RoleCheck` and `CheckedAt`, and the events
   `KeyProviderCheckFailed` and `KeyProviderCheckPassed`.
5. Tests against the real AWS and Google services, which need an account and
   are skipped without one (README). They were not run (ROADMAP RM-013).

## Phases 22 to 24: key provider isolation

Design: [kms_isolation.md](design/kms_isolation.md), proposed 2026-12-27.
`xpki` v2.1.359 has what the phases asked of it (section 8 of the design),
and this module builds with it since 2026-12-28. What the design postpones is
in ROADMAP.md: RM-019, RM-020 and RM-021.

Order: step 3 of phase 24 came first, with its tests, since step 1 found that
an issuer signed a CRL with a key that is not the one of its certificate.
Phase 22 followed, whose names phase 23 prints and tests, then phase 23, then
the rest of phase 24.

| Phase | Content | Design | Needs of `xpki` | Status |
| ----- | ------- | ------ | ----------------- | ------ |
| 22    | The vocabulary of the key providers and what an org can register | Section 6 | Nothing new | Done: steps 1 to 7 on 2026-12-28, step 8, the console, on 2026-12-29 |
| 23    | SoftHSM in the local stack and in the container suite | Section 9 | `hsm-tool softhsm install`, there since v2.1.359 | Done, 2026-12-29 |
| 24    | The reference of a key and its check | Section 7 | Nothing new | Done, 2026-12-29 |

### Phase 22: the vocabulary of the key providers

1. Protos: `Types` becomes `AuthorityTypes` in every message of a key
   provider (`KeyProvider`, `OrgKeyProvider`, the requests of `pb.CA` and
   `privpb.Backend`); `KeyProvider.Manufacturer`;
   `OrgKeyProvidersMetadata.Providers` with `OrgKeyProviderOption` and
   `KeyProviderCredentialForm`, in place of `AWSRole`. `make proto generate`
   and `make docs`.
2. Configuration: `authority_types` of an entry of `ca.key_providers`, in
   place of `types`, in the dev, test and container configurations. An entry
   that still has `types` fails the start and the dry run (`checkCA`): the
   loader skips a key that it does not know, and the provider would take the
   keys of every type. Not done: the column `key_provider.types` and the
   model keep their name, which is not of the API, so no schema is created
   again.
3. `internal/ca`: `KeyProvider.Pb` sets the manufacturer, also of a provider
   of an org that is listed from its row; `OrgKeyProviders.Metadata` builds
   the options from what the binary was built with (`ExcludedReason` of the
   provider packages of `xpki`, which `loader.Providers` reports) and from
   `aws_principal`. A provider of a cloud that the build has no provider of
   is refused when it is registered.
4. The PKCS#11 vendors of both settings are registered with
   `loader.RegisterPKCS11` of `xpki`, and what it refuses (an empty name, the
   name of a provider that is not a token) fails the start: the error was
   dropped before. The dry run refuses the same names, and a token
   configuration whose manufacturer has no loader when the start would load
   it: the loaders are of the process, so the dry run registers the names of
   each setting in a copy of the registry, in the order of the start
   (`dryRunLoaders`).
5. CLIs: `ca providers` of `trustyca` and `trustycactl` print the
   manufacturer and the authority types, `ca metadata` the options with
   their forms; the golden files are rewritten on purpose.
6. Documents: authorities.md section 6 and 11, DESIGN.md section 5.6, the
   README, the codemap and the generated references.
7. Tests: the manufacturer of a KMS, a token and the software provider; the
   options with and without `aws_principal`, with the feature off, and for a
   build without a cloud; a vendor name that is refused; the dry run.
8. The console, in `trustyca-ui` (kms_isolation.md section 6.3): the
   manufacturer and the authority types in the list, with the providers of the
   deployment beside those of the org, the options and their forms in the
   registration, the fields of a form required only while it is chosen, and a
   form that is not available shown with its reason. A JSON client that still
   sends `Types` registers a provider of every authority type, since the JSON of
   the API skips a name that it does not know; the console sends the new name.

### Phase 23: SoftHSM in the local stack and in the container suite

1. `make hsmconfig`: SoftHSM from the image of the `softhsm` service of
   `docker-compose.trustyca.yml` and a token, with `hsm-tool softhsm install`
   (`--dir`, `--token`, `--image`; `--force` only where the target says that
   it erases the keys). `make tools` installs `hsm-tool` in the `xpki`
   version of `go.mod`, not `@latest`. Everything goes to a folder of the
   user, `~/.trustyca/softhsm`. The comment of the service names the target.
   An installation that is there is kept; `make hsmconfig-reset` is the
   target that erases the keys.
2. `etc/dev/trustyca-config.hsm.yaml`, merged with `--cfg-override`: the
   provider `hsm` for `Root` and `Intermediate`, before `root`. The dev
   configuration starts without the fixture. The list of an override
   replaces the one of the base file, so the file has its two providers too.
3. The README and LOCAL_TESTING.md: the target, `SOFTHSM2_CONF` for the
   service, and a root in the token through `make dev-ca` or by hand.
4. `tests/integration`: `setup.sh` installs the module and a token with the
   tool into a folder of the user for the suite, `~/.trustyca-ci/softhsm`,
   and the signing pod of the offline instance mounts it at the same path,
   since the configuration of the token has absolute paths. The folder of
   the suite in the checkout does not serve: the tool refuses a folder that
   other users can replace, and a checkout is writable by its group under
   the usual umask of 002. The tool makes the files for the user of the host
   only, so the suite opens this throw-away token to the user of the
   container. The root and the L1 CA of `test_tiers.sh` are made there, in
   the provider `hsm`, which is before the KMS of the instance.
5. Tests: a suite of `internal/ca` on the token (generate, sign, import by
   URI, the scope of a label, destroy, and a root with an ML-DSA key),
   skipped without the fixture and required in CI
   (`testutils.RequireSoftHSM`: the workflow sets
   `TRUSTYCA_INTEGRATION=required` and runs `make hsmconfig`); the key
   providers of the override, loaded as a start loads them
   (`server/appcontainer`); the provider in `ca providers` of the container
   suite, with its manufacturer.

### Phase 24: the reference of a key and its check

1. Settled on 2026-12-28 by a run that was not kept (section 7 of the
   design): an issuer whose reference names another key is built. The Go
   library then refuses each certificate, but a CRL is signed and stored, and
   does not verify. Step 3 is the fix and has the test.
2. Done: `ImportIssuer` stores the reference that the provider reports
   (`IdentifyKey`, `ExportKey`): the ID of an AWS key in place of an alias,
   the version of a Google Cloud key in place of its name
   (`Keys.importKey`, `reportedKey`). AWS KMS identifies the signer of an
   alias by the alias, so the ID is the one of the description of the key
   (`KeyManager.KeyInfo`); the ARN of a key stays, since a key of another
   account is reached by nothing else, and the ARN of an alias of such a key
   gives the ARN of the key. The scope and the certificate are
   checked on the key that the stored reference gives (`scopedKey`), loaded
   by it. `ImportKey` stores the same reference.
3. Done: the build of an issuer compares the public key of the signer with
   the certificate (`createIssuer`, `ErrKeyNotOfCertificate`). An issuer that
   fails it is not built and signs nothing; the error is logged with the ID
   of the issuer, and a caller gets `Internal`. Tests: the row of an issuer
   with the key of another one, for each lookup and for a CRL, and a
   reference that moves in its provider and back
   (`internal/ca/registry_key_test.go`).
4. Done: the tests of step 2. On the KMS emulator, an import by alias that
   stores the ID, and the alias moved to another key
   (`internal/ca/awskms_test.go`; the test moves the alias with a client of
   the AWS SDK, since the provider moves none). Google Cloud KMS has no
   emulator and `xpki` exports no fake, so a new version is a provider of
   the tests that names its keys both ways (`namedKeys` in
   `internal/ca/keyref_test.go`): a name that its signer follows, and a name
   that gives the key it names at the load. It also moves a name to the key
   of another org while the import resolves it.
5. Done: the CRL publisher verifies a CRL with the certificate of its issuer
   before it stores it (`checkCrlSignature`, `ErrKeyNotOfCertificate`).
   Step 3 compares the keys when an issuer is built, and an issuer in memory
   keeps its signer: with a signer that signs by its reference, a reference
   that moves is found only when the issuer is built again. Test: a signer
   of a fake that follows its reference, with its public key
   (`TestCrlPublisher_SignerFollowsReference`).
6. Done: DESIGN.md section 5, authorities.md section 6.3, the codemap.

## Open work

1. The CA flows of the console through `pb.CA` with a cookie session
   (onboarding, a ceremony approved by two members, signing and revoking
   over gRPC-Web) in the container suite. Phase 17 runs the web pod and the
   signing pod apart and a tenant token through the `wfe`; the ceremonies
   it runs are those of the operators through Admin on the WFE.
2. Profile invalidation broadcast to every backend instance (Redis pub/sub
   or PostgreSQL NOTIFY); until then a profile change reaches a remote
   backend after `ca.issuer_cache_ttl` (ROADMAP RM-007). A token revocation
   reaches the other instances within porto's snapshot of the revoked IDs
   (5 minutes) for the same reason.
3. Least privilege of the signing plane: a data protection key for issuer
   keys that the web pods do not hold, DB roles per pod role, name
   constraints on tenant issuing CAs, a method allowlist per service role
   in `authctx` (ROADMAP RM-008).
4. `ca` registers no JSON route on the wfe (`httppb.GetCAHTTPHandler` with
   the access check), as `cis` does; the console speaks gRPC-Web and does
   not need it.

## Verification checklist per phase

- `make proto` (when protos change), `go generate ./...`, `make build`,
  `make test`, `make lint`, `make docker-citest` (when the server, the CLI
  or the configuration of the wfe change).
- Schema changes: `make drop-sql start-sql gen-sql-schema docs` and commit the
  regenerated `internal/db/model`, `internal/db/schema`, `internal/db/README.md`
  and `Documentation/api/internal_db_*.md`.

## NOTES

- do not create new SQL migrations until explicitly asked, the service is in development and not deployed.
  We continue using `sql/trustycadb/migrations/1_tables.up.sql` and if needed can drop and re-create the schema on migration changes.
