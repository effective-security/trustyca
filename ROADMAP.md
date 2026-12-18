# Roadmap

Active planned work. Order is suggested, not a delivery commitment. Current runtime navigation
is in [Documentation/codemap.md](Documentation/codemap.md); defects are in
the local, gitignored `FINDINGS.md`, whose IDs are not cited here.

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
response cache on a plain HTTP listener).

## Active work

| ID     | Status      | Work                               | Ownership / contract                                                                                                                                                         |
| ------ | ----------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RM-001 | Open        | Public precondition error contract | server/service/orgs answers HTTP 409 `conflict` / gRPC FailedPrecondition (preconditionFailed); map FailedPrecondition to 409 in porto so Go gRPC clients agree (they see 400 `bad_request`; only the CA service of the wfe restores 409 for what a remote backend returns, `ca.forwardedError`), then pin it |
| RM-002 | Open        | Issuer renewal under one label     | `UNIQUE NULLS NOT DISTINCT (org_id, project_id, label)` on `issuer` holds in every status, so a renewed issuer cannot take the label of the archived one; replace it with a unique index on Active (and Pending) issuers, or rename archived issuers (DESIGN.md §5.4) |
| RM-003 | Open        | OCSP issuer lookup by IKID         | `pb.OCSPRequest` carries the DER request only; the CA finds an issuer that is not in memory by a SHA-1 key hash through the `skid` index, so a SHA-256 CertID, an imported issuer whose SKID is not the SHA-1 of its key, and a lookup by name hash miss a cold issuer. Add an optional `IKID` that the AIA routes `/v1/ocspi/{ikid}` pass on, so every hash algorithm resolves without a scan (DESIGN.md §8) |
| RM-005 | Open        | Deny by default on the wfe listener | The index page of the UI is served at `/`, so `/` stays under `authz.allow_any` of the wfe and every path without a rule is open to every identity at the authz layer; the services rely on the access check of each method. Serve the UI pages under a listed prefix, or add an exact-match rule to porto's authz, then remove `/` from `allow_any` as the backend listener does |
| RM-006 | In progress | Signing plane split (PLAN.md phase 9) | `pb.CA` on the `wfe` for the tenants (the org of the token, no `OrgID` in the requests) forwards every call to `privpb.Backend` on the backend listener, the API of the service identities with an explicit `OrgID`, with named service clients per pod role (DESIGN.md §2.1, §2.2). Open: a two-app integration test through the wfe with a tenant token. The console calls every service over gRPC-Web (trustyca-ui DESIGN.md section 2.1), so the JSON route of `pb.CA` on the wfe is not needed for the Web UI and stays optional |
| RM-007 | Open        | Profile invalidation across instances | The issuer registry of a backend instance learns of a profile changed elsewhere after `ca.issuer_cache_ttl`; broadcast the invalidation to every backend instance (Redis pub/sub or PostgreSQL NOTIFY) (DESIGN.md §2.1, §5.1) |
| RM-008 | Open        | Least privilege of the signing plane | A data protection key for issuer keys that the web pods do not hold (today one provider wraps the token signing key and the software issuer keys), DB roles per pod role, name constraints on tenant issuing CAs, and a method allowlist per `trustyca-*` role in `authctx` instead of the prefix that trusts every service role for every reachable method (DESIGN.md §2.1) |
| RM-010 | Open        | Post-quantum follow-ups | The CA issues ML-DSA (FIPS 204) roots, issuers and leaves, signs their CRLs and delegates their OCSP (`KeySpec` `ML-DSA`, `CertProfile.AllowedKeyAlgorithms`, DESIGN.md §5.3); the TLS listeners and clients take an ML-DSA pair through porto (TLS 1.3 only). Open: the ML-DSA key paths of AWS KMS, GCP KMS and PKCS#11 are unverified against live services (xpki v2.0 release notes: Cloud KMS has no HSM ML-DSA keys; `local-kms` rejects the key specs, so the dev stack uses software keys); DPoP and JWT keys stay classical until xpki's `jwt` supports RFC 9964; an ML-DSA variant of the dev PKI (`etc/dev/infra/csr`, `gen_certs.sh`) and a container test of an ML-DSA wfe listener; the registry's internal profile name reaches clients in authority errors other than `SignCertificate` (the issuer creation errors) |
| RM-011 | Open        | Authorities owned by orgs: tiers, onboarding and key ceremonies | Design accepted 2026-12-16: [authorities.md](Documentation/design/authorities.md); PLAN.md phases 11 to 18 have what is built. Every issuer and trust anchor belongs to an org: `ca.bootstrap_config`, the platform issuers and `trustycactl ca org bootstrap` are gone (phase 14), in development too, where `make dev-ca` makes the authority. A tier (root, L1, issuing CA) is a scope with its own key, and tiers exchange a request and a certificate as files, whether a tier is an org, an air-gapped instance or `xpkitui`. New: key providers of the authorities apart from `crypto_provider`, limited by authority type and org, with `GetKeyProviders` (trustyca-ui BE-12); a profile catalog whose templates an org copies; `SignIssuerCertificate`, the only method that signs a CA request from outside the scope; `DeleteIssuer` for a Pending issuer (BE-13); ceremonies with an approval policy of N different approvers that the server enforces; the infrastructure PKI of the deployment named `trusty_infra_*` and never loaded as an issuer; a container test with two instances |
| RM-012 | In progress | Certificates and CRLs of upstream CAs | Built (PLAN.md phase 18, [authorities.md](Documentation/design/authorities.md) section 9): an `External` issuer row for each CA above an issuer of an org whose key is in another tier, `ImportCrl` for its CRL, carried as a file and checked against that CA, and the AIA routes that serve the certificate and the CRL; one certificate and one CRL for a key identifier, shared by the orgs under that CA. Open: another certificate for the key of an upstream CA (a renewal under the same key, a cross-certificate) is refused, so replacing one means removing the rows of every org first; the key of an upstream CA cannot be brought into the deployment while orgs have it as an upstream CA, so a hierarchy is imported from the root down; an imported CRL that lists an issuer of the deployment changes nothing for that issuer, which should be archived or reported; a CA above an issuer whose key identifier is not derived from its key gets no row, and its addresses do not answer; the number of the last CRL of an upstream CA is kept while an org has a row of it, so the deployment should keep it after the last row is removed and take no older CRL when an org comes back under that CA; the rule of one certificate and one CRL is by key identifier, so the same key under identifiers of two derivation methods is two CAs with two CRLs, which a rule by key would join; a scheduled fetch of the CRL where the upstream tier publishes it on a network. The offline tool signs the CRL (xpkitui PLAN.md M9.9) |
| RM-013 | Open        | Key provider of an org | An org that brings its own HSM or cloud account: a provider configuration kept for the org, wrapped by the data protection provider, and loaded for that org only. Needs a way in `xpki` to give a provider credentials that are not those of the pod ([authorities.md](Documentation/design/authorities.md) section 6.3). After RM-011 |
| RM-014 | Open        | Operators of an air-gapped instance | An instance that reaches no identity provider signs its operators in with a client certificate that the listener maps to a role. Open: a client certificate option of `trustycactl`, how such an operator is a member of an org and is counted as an approver, a certificate for each officer, and a test of an instance without an identity provider ([authorities.md](Documentation/design/authorities.md) section 10). A listener that the internet reaches keeps the mapping off |
| RM-015 | In progress | Server metadata for the issuer wizard (ask from trustyca-ui) | Built (DESIGN.md §5.6): `ca.issuer_urls` of the signing pod configures, for each of the AIA issuer certificate (`AiaURL`), OCSP (`OcspURL`) and CRL distribution point (`CrlURL`), an optional `default` URL template and an `allowed` list; `CA.GetServerMetadata` (`Viewer,APIKey`, `ca:read`; `privpb.Backend` and `privpb.Admin`; `trustyca ca metadata`, `trustycactl ca metadata`) returns them through the tenant WFE with one entry per address and an explicit mode (`Unconfigured`, `Suggested`, `Restricted`). `:ISSUER_ID` (or `${ISSUER_ID}` in the API) is the issuer SKID. The answer is the configuration only, never a request header or a listener address, so an offline CA names the online tier that publishes for it. A list is enforced by the checks that registration, import, updates and ceremonies share, when a ceremony is created and again when it is executed; an update may keep the address an issuer has, and a deployment without a list accepts what it did. Open: the wizard of trustyca-ui reads it; an issuer registered before the list keeps signing with its address until its settings change, so a report of such issuers, or a refusal to sign, is undecided; an address cannot be required or forbidden outright (a deployment without an OCSP responder leaves it unconfigured, which accepts any); templates are `http` and `https` only (no `ldap`); the addresses are those of the deployment, not of an org (after RM-013) |

### The reference for key ceremonies

`xpkitui` ([github.com/effective-security/xpkitui](https://github.com/effective-security/xpkitui),
`../xpkitui`) is how a key ceremony is run offline, and the example for RM-011 and
RM-012, whose design ([authorities.md](Documentation/design/authorities.md))
gives the service the same steps and the same digests to compare, so that a
step of the service and a session of `xpkitui` can be at either end of a
file: `Documentation/design/ceremony.md` has the two sessions, the plan, the
rehearsal, the approval and the evidence, `Documentation/operator-guide.md` the
same from the keyboard, and `PLAN.md`, M9, which CA is offline, how long each is
valid, and which configuration each one has. Its signing session writes
`out/HANDOVER.md` with what this service needs.

## Completion policy

Move completed features into their owning docs and update the codemap in
the same change. Contract changes include proto/SQL generation and
compatibility notes; shared-state changes require race and multi-process
checks. Never infer completion from a historical milestone's recorded test
or benchmark result.

## Security

- DPoP replay protection is missing. porto's server-side DPoP check passes
  an empty config: no replay cache, no proof-to-token hash (`ath`), no
  trusted URL; this is an upstream porto item. It applies to the `backend`
  listener as well, where the operators authenticate with DPoP. The trustyca login endpoint has
  no replay cache either: the only one xpki ships is in-memory and rejects
  every proof once full, and login needs no authentication, so anyone could
  fill it and block DPoP logins. A Redis-backed cache is the right shape.
- gRPC DPoP proofs are checked against the incoming `:authority`; forwarded
  host headers are not used. Before prod, run one `--dpop-key` login plus a
  gRPC command against dev (wfe.dev.trustyca.io) to confirm the ingress passes
  `:authority` through unchanged.

- No server-side bound on a request (porto). The gRPC and gRPC-Web calls of
  a listener run as long as the client's `grpc-timeout` allows, and without
  one until the client goes away: porto's `timeout.request` is the drain
  timeout of a stopping listener (its config comment calls it the timeout
  for client requests to finish), and the listener `timeouts` are read
  deadlines only. The console sends 60 s on the key operations, so nothing
  blocks it (trustyca-ui BE-7), but an API client can hold a signing or key
  generation handler indefinitely. Upstream porto item: a configurable
  maximum deadline per listener (applied when the client sends none or a
  longer one) and a config name or comment that says what `timeout.request`
  is; then set the maximum on the `wfe` and `backend` listeners above the
  longest key operation.

## Lint

- Tighten the golangci-lint configuration.
- Report uses of deprecated APIs (staticcheck SA1019) in lint and CI.
