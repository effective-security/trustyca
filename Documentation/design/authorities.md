# Authorities: tiers, onboarding and key ceremonies

**Status:** accepted 2026-12-16. It is built in phases: [PLAN.md](../PLAN.md),
11 to 19, has what is done. [DESIGN.md](DESIGN.md) describes the service as
it runs; a phase rewrites the sections of DESIGN.md that it makes wrong, in
the same change.

It replaces the platform bootstrap (DESIGN.md sections 5.1 and 5.2), the org
onboarding of section 6, and ROADMAP RM-011. It gives RM-012 and RM-013
their design.

## 1. Why

Found while `xpkitui` was built to run ceremonies as production runs them
(its PLAN.md, M9). The list is the service as it was when this design was
accepted; PLAN.md says which of it is gone:

1. **One hierarchy does two jobs.** `etc/dev/ca-config.local.yaml` loads
   `trustyca_l1_ca` and `trustyca_l2_ca` as the platform issuers `trusty.l1`
   and `trusty.svc`. They are the CAs under which `gen_certs.sh` issues the
   TLS certificates of the listeners and of the service identities. So the
   PKI of the deployment is also the parent of every tenant CA, and the file
   name `trustyca_root` says that it is the root of the product. It is not: what
   the service issues (STIR/SHAKEN, code signing, identities) has nothing to
   do with how its pods talk to each other.
2. **No place for a real hierarchy.** The only way an org gets its first CA
   without leaving the service is a platform L1 whose key is online
   (`ca.bootstrap_config`, `trustycactl ca org bootstrap`). A root and an L1
   that are offline, which is what production has, fit nowhere.
3. **CA configurations mix tiers.** `etc/dev/certs/ca-config.bootstrap.yaml`
   has `ROOT`, `L1_CA`, `L2_CA` and the leaf profiles, and
   `etc/dev/certs/ceremony.yaml` makes every CA in one plan.
   `etc/dev/ca-config.bootstrap.yaml` and `etc/dev/ca-config.shaken.local.yaml`
   are read by nothing.
4. **One crypto provider for everything.** `crypto_provider` has one set of
   providers, every org may name any of them, and nothing tells the key
   store of a root from the one of an issuing CA.
5. **Nothing asks a second person.** One Admin makes a CA key, activates an
   issuer or destroys a key alone.

## 2. Decisions

Taken with Denis on 2026-12-16.

| ID | Decision |
| -- | -------- |
| D1 | Offline means a tier that the network cannot reach: an instance of this service on premises with its own database and key store, or `xpkitui` (or `hsm-tool`) on a machine of its own. A request is carried to it by hand and the certificate carried back. Local testing uses separate orgs of one instance, and the end-to-end test two instances, one for the root and the L1 and one for the orgs. In both the tiers exchange files, as production does |
| D2 | Every issuer and trust anchor belongs to an org. `ca.bootstrap_config` and the platform issuers go, in development and tests too |
| D3 | Approvals are enforced by the server: an org policy of N different approvers, and the one who asks may be one of them |
| D4 | The PKI of the deployment is named `trusty_infra_*` and has nothing in common with an authority of the product |
| D5 | An air-gapped instance signs its operators in with a client certificate, which the listeners can map today (`identity_map.tls`). Hardening it (a certificate option of `trustycactl`, a certificate per officer) comes later |
| D6 | A shared profile is a template: an org copies it and owns the copy |
| D7 | The CRLs and certificates of upstream CAs (RM-012) are designed here and built as a later phase (phase 18, section 9) |
| D8 | This document is reviewed once, then the phases are built without a stop |
| D9 | Taken on 2026-12-23: an org brings its own cloud KMS account (section 6.3). The ID of its provider row selects the provider, never the key URI. An HSM of an org stays a setting of the operator |

## 3. The model

### 3.1 Two PKIs

| | Infrastructure PKI | Authorities |
| - | ------------------ | ----------- |
| What it is for | TLS between the pods, and to Redis and PostgreSQL | What the product issues: an org's CAs and their certificates |
| Who makes it | The deployment: a Kubernetes CA (`kubeca`) in a cluster, `gen_certs.sh` on a developer machine | The org, in ceremonies |
| Names | `trusty_infra_root`, `trusty_infra_ca`; the service certificates keep `trustyca_server`, `trustyca_peer`, ... | The org's own |
| Does the service load it as an issuer | Never | Yes: rows of `issuer`, in the org |
| Key store | Files of the deployment | The key providers of the authorities (section 6) |

No certificate of one is ever in a chain of the other.

### 3.2 A tier is a scope with its own key

A CA is an issuer row of an org, org-wide or in a project. A hierarchy has
tiers, usually three:

| Tier | Type | Signs | Validity it gives | Its certificate lasts |
| ---- | ---- | ----- | ----------------- | --------------------- |
| Root | `Root` | Itself, once; L1 CAs | L1: 10 years | 20 to 25 years |
| L1 | `Intermediate` | Issuing CAs | L2: up to 5 years | 5 to 10 years |
| L2 | `Issuing` (or `Shaken`, `ShakenDelegated`) | End-entity certificates, its OCSP responder | The profiles of the org | Up to 5 years |

A tier never needs the key of the tier above it. Where a tier lives is a
decision of the deployment, and the service does not care which:

| Placement | Where the key is | How it signs the tier below | For |
| --------- | ---------------- | --------------------------- | --- |
| An air-gapped instance | Its own HSM, its own database | A signing step there (section 4.2) | Root and L1 in production |
| The offline tool | An HSM, through `xpkitui` or `hsm-tool` | A signing session of `xpkitui` (the template `sign`) | Root and L1 in production, with no service to run |
| An org of the online instance, on a provider of its own | A key provider that other orgs cannot use | A signing step | An L1 that signs often; development; the end-to-end test |
| The scope of its subordinate | Any provider the org may use | `RegisterIssuer` with `ParentID`, in one call | Tests, and a hierarchy an org keeps online by choice |

For a root, production uses one of the first two rows: its key is on a
network apart from everything else. The other two rows keep a key where the
online service can reach it, which is right for an L1 that an org chooses
to keep online, for development and for tests (section 15, rows 5 and 9).

An org lays its tiers out as it likes. `mycompany-prod` with the projects
`root-certs` and `l1-certs` keeps the root and what it signed in one
project and the L1 and what it signed in another; three orgs, one for each
tier, work the same way. A project matters here for two reasons: the
certificates a CA signed are records of its project, and the approval
policy can differ by project (section 5.1).

### 3.3 What moves between tiers

Two files: a certificate request up, a certificate with its chain down.
Nothing else, and never a key. It is the same whether the two tiers are two
instances, two orgs of one instance, or the service and `xpkitui`.

```mermaid
sequenceDiagram
  participant S as Subordinate tier (its org)
  participant P as Parent tier (its org, its instance, or xpkitui)
  Note over S: request step
  S->>S: RegisterIssuer, no parent: key made, issuer Pending
  S-->>P: file: the request, and its SHA-256 to compare
  Note over P: signing step
  P->>P: SignIssuerCertificate (or a signing session of xpkitui)
  P-->>S: files: certificate, chain, root, and the SHA-256 of the certificate
  Note over S: activation step
  S->>S: ActivateIssuer: issuer Active
  S->>S: profiles from the catalog, first certificate
```

A root has no parent: its key and its self-signed certificate are one step
(`RegisterIssuer` with `Type = Root`).

### 3.4 Orgs own everything

There is no platform issuer, trust anchor or profile row. `org_id` of
`issuer`, `root_certificate`, `certificate_profile`, `certificate`,
`revoked` and `crl` is always an org, and the columns are `NOT NULL`: a
lookup by label or a count names its org or fails before the database, and
only the support lists of the operator and the tasks of the service name
every org. What an operator shares with every org is the profile catalog
(section 7), which is files, not rows.

What went: `ca.bootstrap_config`, `internal/ca.Bootstrap`, the platform
parent of `RegisterIssuer`, `trustycactl ca org bootstrap`, `Platform` of
`privpb.ListAllIssuersRequest`, and the platform case of `ListRoots` and
the CIS `GetRoots`. Tenant and CIS requests list the anchors of one org.
Admin may list anchors across orgs with `trustycactl ca root list`.

## 4. The ceremony

The rules are those of `xpkitui` (its `Documentation/design/ceremony.md`,
sections 1 and 2), with the methods of this service in the place of its
sessions.

1. A key and the certificate another key signs for it are two steps, in two
   places. The request step makes a key and loads none. The signing step
   signs with a key that existed before and makes none.
2. A root is one step.
3. Nothing runs without an approval (section 5).

### 4.1 Steps and methods

| Step | Method | Where | What it does |
| ---- | ------ | ----- | ------------ |
| Root | `RegisterIssuer`, `Type = Root`, `Profile` | The scope of the root | Makes the key, signs its own certificate with a CA profile of the scope, registers the anchor. `Active` |
| Request | `RegisterIssuer`, no `ParentID` | The scope of the subordinate | Makes the key and the request. `Pending`, with `Csr` |
| Signing | `SignIssuerCertificate` (new) | The scope of the parent | Signs a request from outside the scope with a CA profile of the parent |
| Activation | `ActivateIssuer` | The scope of the subordinate | Takes the certificate, the chain and the root; they must be for the key of the `Pending` issuer and verify. `Active` |
| Import | `ImportIssuer` | The scope of the CA | A key that exists in a provider (made by `xpkitui` or `hsm-tool`), by its URI, with its certificate. `Active`. It is for a CA that has issued nothing yet: the service knows only the certificates it signed, so the CRL of a CA that issued elsewhere before would miss what was revoked there |
| In one call | `RegisterIssuer` with `ParentID` | Same project or an org-wide parent | Request and signing at once, when the parent is org-wide or of the same project. Kept for tests and for an org that wants it. It is one ceremony, under the stricter of the policies of the two scopes |
| Giving up | `DeleteIssuer` (new) | The scope of the subordinate | Removes a `Pending` issuer: its key is destroyed in the provider and its label is free again. An issuer that was ever `Active` is never deleted |

A `Pending` issuer is never removed by the service on its own: the way to
an offline root and back can take weeks. The console shows how old it is.

After activation an org adds profiles (section 7) and issues. The settings
of an issuer (`IssuerConfig`: the AIA, CRL and OCSP addresses, the timings,
the allowed profiles) with the profiles bound to it are its CA
configuration; there is no file.

### 4.2 The signing step: SignIssuerCertificate

A CA certificate for a key outside the scope gets a method of its own, and
the two kinds of certificate are kept apart:

- `SignCertificate` signs end-entity certificates only: it refuses a
  profile with `ca_constraint.is_ca`. It is the method of `User` and of API
  keys with `certs:issue`.
- `SignIssuerCertificate` (`Admin`, no API key) is the only method that
  signs with a CA profile for a key outside the scope. It signs the request
  of a subordinate CA:

| Field | Meaning |
| ----- | ------- |
| `ProjectID` | The project of the signing issuer; empty for an org-wide one |
| `IssuerID` | The signing issuer: `Active`, of the scope |
| `Profile` | A CA profile bound to it |
| `Request` | The PKCS#10 request, PEM |
| `RequestSha256` | Optional: the SHA-256 of the DER of the request, as the people of the subordinate tier gave it. The request is refused when it differs |
| `NotAfter` | Optional: shortens the validity of the profile |
| `Label` | Optional: the label of the certificate record |

It checks what `RegisterIssuer` with a parent checks today: the profile is
a CA profile; the chain of the signing issuer leaves room for a subordinate
with the path length of the profile (`checkPathLength`); the request is
signed by its own key; the key algorithm is one the profile allows. The
subject and the names come from the request, within what the profile
allows; the key usages and the path length are those of the profile,
whatever the request asks for.

A request of another party gets three checks more. It has a subject. Its
subject is not the subject of the signing issuer: a certificate with the
name of its issuer is self-issued, and a self-issued certificate is not
counted in a path length (RFC 5280 section 6.1), so it would pass the
constraint above. Its key is not the key of the signing issuer. The text
holds one request and nothing after it.

It answers with the certificate, the chain (the signing issuer and what is
between it and the root) and the root: the three values `ActivateIssuer`
takes, and with the SHA-256 of the request it signed. The certificate is a
row of `certificate` in the scope of the
signing issuer, with its issue event, so the project `root-certs` lists
what the root signed and `RevokeCertificate` puts one of them on the CRL of
the root.

The AIA, CRL and OCSP addresses in the certificate are those of the
`IssuerConfig` of the signing issuer, as for every certificate it signs.
For a root on an air-gapped instance they name the public AIA listener of
the online one (section 9). They are set before the first signing step: a
later change reaches only the certificates signed after it. The preview of
the ceremony shows them to the approvers.

No instance guesses these addresses from a request or from its listeners:
its operator writes them in `ca.issuer_urls`, the URL templates the
instance offers and, with a list, the only ones the settings of an issuer
may name (DESIGN.md section 5.6). `GetServerMetadata` returns them to the
console and to `ca metadata`, so the person who sets up an issuer picks an
address instead of typing one. The configuration of an offline instance
names the listener of the online one, and leaves out what it has not (an
OCSP responder).

Two rules that hold today and get a test: a certificate never outlives the
issuer that signs it (`xpki` cuts the validity), and the certificate of a
root itself has no AIA and no CRL address.

### 4.3 What a person compares

| Value | Shown at | Shown again at |
| ----- | -------- | -------------- |
| SHA-256 of the DER of the request | The request step | The signing step, before the approval |
| SHA-256 of the certificate | The signing step | The activation step, before the approval |
| Subject, key algorithm, path length, validity | Asked for at the request step | What the certificate has, at activation |

They are the digests `xpkitui` shows, so a step of the service and a
session of `xpkitui` can be at either end.

The service computes both, so the console and the CLI show the same
values. A `Pending` issuer has the digest of its request as `CsrSha256`,
next to `Csr`. The signing step takes it as `RequestSha256` and answers
with it and with the certificate, whose `Sha256` is the second digest. A
digest is lower case hex; one typed with colons, spaces or upper case is
the same digest.

With the CLI the three steps are three commands and four files:

```sh
# the subordinate tier: its key and its request
trustycactl ca issuer register --org $SUB --label issuing --type Issuing --cn "Issuing CA"
trustycactl ca issuer request  --org $SUB $ISSUER --out issuing.csr
# the signing tier: the request in, the certificate, the chain and the root out
trustycactl ca issuer sign --org $ROOT --issuer $SIGNER --profile issuing_ca \
    --request issuing.csr --sha256 $REQUEST_SHA256 \
    --certificate issuing.pem --intermediates issuing.chain.pem --root issuing.root.pem
# the subordinate tier again
trustycactl ca issuer activate --org $SUB $ISSUER --sha256 $CERTIFICATE_SHA256 \
    --certificate issuing.pem --intermediates issuing.chain.pem --root issuing.root.pem
```

`--sha256` of `sign` is compared by the service, `--sha256` of `activate`
by the command before it sends the file. A command never replaces a file
that exists: a request or a certificate another tier waits for is not
overwritten. `trustycactl ca issuer delete` gives a `Pending` issuer up.

## 5. Approvals

An approval here is a control of the service: it decides whether the
service runs an operation, and it leaves a record. It does not replace what
the key ceremony of a root needs outside the service: the quorum of the HSM
that activates the key, the script, the witness or the recording. Those
belong to the tier that has the key, and `xpkitui` is the tool for them.

### 5.1 Policy

An org has a policy, and a project may have its own:

| Field | Meaning | Default |
| ----- | ------- | ------- |
| `Approvals` | How many different people must approve a ceremony. The one who asks may be one of them | 1 |
| `CeremonyTTL` | How long a ceremony waits for its approvals and its execution | 7 days |

The policy of a project applies to the ceremonies of that project, the
policy of the org to the others. With `Approvals = 1` one Admin still does
everything alone, as today; 2 or more is dual control. The one who asks is
counted: `Approvals = 2` is the one who asks and one other person, which a
product that does not count the requester calls one approval.

`SetPolicy` is for an `Owner`, and is itself a ceremony under the policy
it changes, so that one person cannot set the number to 1 and then act
alone: the direct call works only while the policy that applies to the
scope asks for one approval. Who asks for the change and who executes it is
an `Owner` at the scope, although a ceremony in general is an `Admin`'s. It
refuses a number larger than the members who can approve at the scope (the
members with `Security`, `Admin` or `Owner` org-wide, and for the policy of
a project also those of the project), so that an org cannot lock itself
out, and a `CeremonyTTL` outside one hour to 90 days. A change that names
no `CeremonyTTL` keeps the one of the policy that applied.

The policy that counts is the one in force when an operation runs. A
ceremony keeps the number it was created under, and `ExecuteCeremony` also
asks for the number of the policy of that moment: approvals collected under
a weaker policy do not outlive it, and such a ceremony is canceled and
created again.

What the policy does not stop: an Owner who adds a second account of their
own and approves with it. Memberships are not under the policy. The
approvals name each account and the membership events show when it was
added, so it is visible afterwards; a deployment that must prevent it
limits who may sign in (`auth.allowed_domains`, the identity provider).

### 5.2 A ceremony

A ceremony is one step of section 4 with its approvals and its record.

```mermaid
stateDiagram-v2
    [*] --> Pending: CreateCeremony (checked, frozen, digest)
    Pending --> Approved: ApproveCeremony, N different people
    Pending --> Rejected: RejectCeremony
    Pending --> Canceled: CancelCeremony
    Pending --> Expired: CeremonyTTL passed
    Approved --> Executed: ExecuteCeremony
    Approved --> Failed: ExecuteCeremony failed
    Failed --> Executed: ExecuteCeremony again
    Approved --> Canceled: CancelCeremony
    Approved --> Expired: CeremonyTTL passed
    Executed --> [*]
```

| Type | The operation it wraps |
| ---- | ---------------------- |
| `IssuerKey` | `RegisterIssuer`: a root, a request, or signed by a parent of the scope |
| `IssuerCertificate` | `SignIssuerCertificate` |
| `IssuerActivation` | `ActivateIssuer` |
| `IssuerImport` | `ImportIssuer` with a key URI. A PEM key is never put in a ceremony: software keys are for development, where the policy is 1 and the direct call does |
| `IssuerDestruction` | `UpdateIssuer` to `Destroyed` |
| `PolicyChange` | `SetPolicy` |

`CreateCeremony` accepts exactly one operation and checks it as a direct
call. It sets the org from the ceremony and rejects a different project.
It prefixes the deterministic protobuf request with a version marker and
a SHA-256 digest of the effective inputs. These include the operation
type, resolved profile, key provider, public signer settings and chain,
or the effective TTL of a policy change. The outer SHA-256 covers the
entire stored value. `Ceremony.Request` shows the request as JSON.

Execution resolves those inputs again. A changed input or a request from
before this binding was introduced requires a new ceremony. The binding
excludes generated keys, serial numbers and the execution time.

The scope of a ceremony, whose policy it is under and whose roles move it,
is the scope of the issuer its operation makes, acts on or signs with: the
project of the request for a new or an imported issuer, the project of the
issuer for an activation, a destruction and a signing step. When an org-wide
parent signs a project issuer in one call, the requester, approvers and
executor need their respective roles in both scopes. The higher approval
count and the shorter waiting period apply.

For a root, for an issuer a parent of its scope signs and for a signing
step, `CreateCeremony` also builds the certificate that would be signed,
without a signature (`authority.PreviewRoot`, `Issuer.Preview` of `xpki`;
for a new issuer with a key that is not the one it will have),
and keeps what a reviewer needs from it: subject, issuer, validity, key
usage, path length, the AIA and CRL addresses, the algorithms. A request
for a key alone shows its subject and its key, and the Active issuer of its
label when there is one, with the SHA-256 of its certificate (`ActiveID`,
`ActiveSha256`): the approvers see that the key is a renewal, while the
issuer to replace stays the choice of the activation; an activation, an import and
a destruction show the certificate itself with its SHA-256. That preview is
the rehearsal of `xpkitui`, in the form a web page can show. No key is made
and nothing is signed before the execution.

What the preview builds is a check of `RegisterIssuer` itself, the last one
and the same for a direct call, for `CreateCeremony` and again for
`ExecuteCeremony`: the certificate of a root or of an issuer a parent of
its scope signs, and the certificate request of a key alone, are built
before a key is made, with the code that makes the issuer and a key that is
not the one of an issuer; and so is the row that the registration would
store, which is validated as it is when it is stored. A request that would
fail there is refused as an invalid argument, and no key is made for it in
the key provider: a name of `SAN` that does not parse, an extension without
a value, one whose value or identifier does not encode or that the CA
profile does not allow, a common name or a key algorithm the CA profile
refuses, and a subject or settings that the row does not hold (a subject
without a value, one that is too long, a NUL character). A request for a
key alone has no CA profile yet: the tier that signs it applies its own. A
ceremony whose request is refused since it was created, as after a change of
its CA profile, is refused at its execution before a key is made, and stays
as it was. After its key is made, a registration fails only on what needs
the key, changed after the check or is known to the database alone: the key
provider and what it says of the key, the signature, a parent or a profile
that changed since the check, a label or a key that another issuer took, and
the commit. The key is destroyed when the transaction is known to be rolled
back, and kept when the commit itself failed and its outcome is not known:
the issuer may be registered, and its key cannot be made again.

The key in these previews is one of the process, not of a request: the
service keeps a throwaway key for each key algorithm and size, made in
memory on first use, because the check runs for every request and to make an
RSA key takes up to seconds. It signs the certificate requests of the
previews and nothing that leaves the process, it is in no key provider and in
no row, and no issuer gets it. The preview shows the algorithm and the size
of the key, never the key or a digest of it.

Creating a ceremony is the approval of the one who asks, recorded as the
first one. With `Approvals = 1` the ceremony is `Approved` at once.

`ApproveCeremony` takes the ID and the digest the approver was shown: an
approval of something else than what is stored is refused. The decisions
about one ceremony are counted one after the other, in a transaction that
locks it, and a person has one decision. `RejectCeremony` ends a `Pending`
ceremony, whatever approvals it had.

`ExecuteCeremony` verifies the stored digest and counts the approval rows.
It repeats the direct checks as the executor before taking a 15-minute
lease. Policy changes lock the org exclusively. Other operations share a
lock on the same org while they recheck the policy and commit. This also
protects first policy writes and inherited org policies.

Only the current claim can record success or failure. The operation and
the reference to its result (`RefID`) commit together. A failed transaction
rolls back before the service records a failure, which it does even when
the deadline of the request ended the execution. A process exit before
commit allows another attempt after the lease lapses. A retry after a
committed signing step retrieves the certificate and chain without signing
again. For other completed operations, use `GetCeremony` to find the result
by `RefID`. The database transaction cannot roll back keys created in
external providers: the service destroys the key of a registration that
rolled back, best effort. It keeps the key when the commit itself fails,
since the issuer may be registered. Destruction of an issuer's key runs only
after commit, and does not end with the request.

Expiry needs no task: a ceremony that still waits (`Pending`, `Approved`,
`Failed`) past its `expires_at` is answered as `Expired` and refuses every
move; its row is never rewritten.

### 5.3 Who approves

| Call | Role at the scope of the ceremony |
| ---- | --------------------------------- |
| `CreateCeremony`, `ExecuteCeremony`, `CancelCeremony` | `Admin` |
| `ApproveCeremony`, `RejectCeremony` | `Security` (so also `Admin` and `Owner`) |
| `GetCeremony`, `ListCeremonies`, `GetPolicy` | `Viewer` |
| `SetPolicy` | `Owner` |

The role is the one at the scope of the ceremony, where an org-wide role
is inherited: an `Admin` of a project runs the ceremonies of the project
and none of the org. The operation inside is checked with its own roles as
well, when the ceremony is created and when it is executed, which is why a
`PolicyChange` is an `Owner`'s.

An approver is counted once, by who it is: the user of a token, which the
WFE forwards to the backend (the principal `user:<id>`). An API key
creates and approves nothing here: none of these methods lists `APIKey`. A
service identity that forwards no user (the RA, a job) moves no ceremony
either: an org that an RA manages keeps a policy of 1, or its people
approve in the console. The operator (`trustyca-admin`) is a person with a
user: it names the org, counts once and is not above the policy. The
identity of the certificate of an operator on an air-gapped instance
(section 10) as a principal comes with the certificate login of that
instance.

### 5.4 The direct calls

`RegisterIssuer`, `SignIssuerCertificate`, `ActivateIssuer`, `ImportIssuer`,
`UpdateIssuer` to `Destroyed` and `SetPolicy` stay. With `Approvals = 1` at
the scope they run as today: the caller is the one approver. With 2 or more
they are refused as a precondition (`a ceremony with N approvals is
required`), for every caller, the RA and the operator included. The
settings of an issuer and its archival (`UpdateIssuer` without `Destroyed`)
and the removal of a `Pending` issuer (`DeleteIssuer`) are not under the
policy. The console always goes through a ceremony, so its pages are the
same for every policy; `trustycactl` asks for one with `--ceremony` on the
command of the operation and moves it with `ca ceremony`.

### 5.5 The record

A ceremony keeps the frozen request, its digest, the preview, each
approval (who, when, the digest, a comment), who executed it, and what it
made. Each move writes an event of the org (`CeremonyCreated`,
`CeremonyApproved`, `CeremonyRejected`, `CeremonyExecuted`,
`CeremonyCanceled`), next to the events of the operation itself
(`IssuerRegistered`, `IssuerActivated`, `CertificateIssued`, and the new
`IssuerDeleted` and `PolicyChanged`). The console offers the record of a
ceremony as a file. It is not sealed: the sealed evidence is the one of an
`xpkitui` session, for the tiers that are run with it.

## 6. Key providers

[kms_isolation.md](kms_isolation.md), proposed 2026-12-27, has what keeps the
keys of one org from another across the providers of this section, the
changes it proposes to their API (`AuthorityTypes`, the manufacturer, what an
org can register: PLAN.md phases 22 to 24), and what it postpones.

### 6.1 Two configurations

| Section | Holds | Loaded by | Used for |
| ------- | ----- | --------- | -------- |
| `crypto_provider` | The keys of the service itself | Web and signing pods | The token signing key, when `auth.jwt_provider` names a key in a provider. No issuer key |
| `ca.key_providers` | The keys of the authorities | The signing pod only | Issuer keys and their OCSP responders |

Today `crypto_provider` is one set of providers, and only the issuer keys
use it: the token signing key is loaded without a provider and the data
protection key comes from a seed. After the split a web pod loads no key
provider of the authorities, and the rights to them (the KMS permissions,
the PIN of an HSM) are given to the signing pod alone. A data protection
key of the signing pod that the web pods do not hold is the other half of
this (ROADMAP RM-008).

### 6.2 A provider of the authorities

```yaml
ca:
  key_providers:
    - name: issuing        # the name the API, the issuer rows and the console use
      description: KMS of the issuing CAs
      config: ${TRUSTYCA_CONFIG_DIR}/kms/aws-dev-kms.yaml   # a token configuration of xpki
      authority_types: [Issuing, Shaken, ShakenDelegated]   # authority types whose keys it takes; empty takes all
    - name: root
      description: KMS of the roots and the L1 CAs
      config: ${TRUSTYCA_CONFIG_DIR}/kms/aws-dev-kms2.yaml
      authority_types: [Root, Intermediate]
      orgs: []             # IDs of the orgs that may use it; empty admits every org
  pkcs11_manufacturers: [SoftHSM]
```

`authority_types` was `types`: an entry that still has `types` fails the
start and the dry run, since the loader of the configuration skips a key that
it does not know and the provider would take the keys of every type.

`pkcs11_manufacturers` lists the vendor names of the PKCS#11 tokens: a token
configuration with one of them as its manufacturer loads a PKCS#11 module
(`SoftHSM` has its loader without an entry). Each section
lists the vendors of its own providers: the loaders are of the process, so the
names of one section serve the providers of the other one only where the start
builds that one first. An empty name, the name of a provider that is
no token (`AWSKMS`, `GCPKMS`, `inmem`), and a token configuration whose
manufacturer has no loader fail the start and the dry run.

`RegisterIssuerRequest.KeyProvider` is the name. Empty is the first
provider of the list that admits the org and takes the type, so the order
of the list is the preference. A provider that does not take the type, or
does not admit the org, is answered as one that does not exist. An org is
named by its ID: an org name is not unique and an alias is not chosen by
the operator. The label of a key in its provider stays
`trustyca/{org}/{project}/{label}`, which is what `ImportIssuer` checks.

The software provider (`inmem`: a key wrapped by the data protection
provider and stored in the issuer row) is offered when
`ca.allow_software_keys` is set, which a production configuration refuses.
The name is reserved with or without that setting: an entry of
`ca.key_providers` named `inmem` fails the start and the dry run, since an
issuer reports its provider by name and one of a KMS or an HSM would be taken
for a software key.

`GetKeyProviders` (`Admin`) gives the providers the org may use, in that
order, optionally for one authority type: name, description, kind (KMS,
PKCS#11, software), manufacturer (`AWSKMS`, `GCPKMS`, `inmem`, or the vendor
of a token: what a key URI of the provider names) and the authority types it
takes. Nothing else of the configuration: no model, no endpoint, no path, no
PIN. The list is the configuration's and short, so it
has no pages.

### 6.3 A provider of an org

**Status:** accepted (D9, 2026-12-23) and built: PLAN.md phases 19 and 21.
ROADMAP RM-013 has what is open. Nothing ran against the real AWS and Google
services: the README has the tests that do.

An org keeps the keys of its issuers in its own cloud account. It holds the
keys and can end the access of the service, while the service runs the CA.
`xpki` v2.1 loads a KMS provider with credentials that are not those of the
pod (`cryptoprov.LoadProviderWithCredentials`) and never falls back to the
identity of the pod.

**What an org can bring**

| Cloud | Credentials | What the service stores |
| ----- | ----------- | ----------------------- |
| AWS KMS | An IAM role that the signing pod assumes, with an external ID that the service chose | The ARN and the external ID, no secret of the org |
| AWS KMS | An access key | The key, wrapped |
| Google Cloud KMS | A service account key | The key, wrapped |

Refused: a Google account that the identity of the pod impersonates (Google
has no external ID, so an org could name the account of another), a
temporary AWS key (it is not renewed), and an access key together with a
role. A PKCS#11 module is a library loaded into the pod, so it never comes
from an org: the HSM of an org stays an entry of `ca.key_providers` that the
operator limits with `orgs` (section 6.2).

**Which provider a key is in**

`Keys` finds a provider by the manufacturer and the model of the key URI. Two
orgs that both bring `AWSKMS` have the same ones, and a caller writes the URI
of an import.

- `issuer.key_provider_id` names the `key_provider` row of the issuer; empty
  is a provider of the deployment, which works as today. The row, checked
  against the org, selects the provider. The URI only names the key in it.
- The service sets the model: `kp-<ID of the row>`. It is unique in the
  deployment and is never used again.
- A provider of an org is never found by its names. A key is loaded from the
  provider of the row (`cryptoprov.NewSignerFrom`), so a URI cannot reach the
  provider of another org. A URI whose manufacturer or model is not the one of
  the provider is refused before any request to a KMS.
- The URI of an import only finds the key. The row keeps the reference that
  the provider reports for it: the ID of the key where the caller wrote an
  alias, the version where they wrote the name of a Google Cloud key
  ([kms_isolation.md](kms_isolation.md) section 7).

| Approach | Trade-off | |
| -------- | --------- | - |
| The ID of the row on the issuer, and a key loaded from the provider of that row | Needs a column, and every use of a key goes through the row | Chosen |
| `OrgID/ProjectID` in the model, in one `Crypto` | No column. An org with two accounts of one cloud has a collision, and a model that is unique does not stop a caller who writes the model of another org in a URI | No |
| A provider ID in `xpki` | An ID is no authorization either: the check of the org stays here. `xpki` loads a key from a given provider instead, which needs no lookup | No |

**Setup**

1. `RegisterKeyProvider` (name, cloud, region or key ring, credentials,
   authority types) makes a `Pending` row. For a role the answer has the
   external ID, 256 random bits that stay with the row, and the
   trust policy to install, with the principal of the signing pod
   (`ca.org_key_providers.aws_principal`; without it a role is refused).
2. `UpdateKeyProvider` with the ARN of the role that has the policy, or
   `VerifyKeyProvider` when the credentials came with the registration. Both
   load the provider and list one key. For a role they first ask for it
   without an external ID and with a random one, and both must be denied
   (`awskmscrypto.CheckRoleExternalID`): otherwise any org that knows the ARN
   could use the role. The first of them that succeeds records the AWS account:
   the one in the ARN of the role, or what STS says of the access key
   (`GetCallerIdentity`, which needs no permission). Then the provider is
   `Active`. A listing does not prove
   the right to create a key or to sign; the first issuer does.

The region and the key ring have a strict form. They end up in the
comma-separated `Attributes` of the token configuration and in a host name,
so a free value could add an `Endpoint` and take the credentials elsewhere.
Endpoints are never taken from a request: `ca.org_key_providers.aws_endpoint`
is the emulator of a development deployment, and the prod environment refuses
it.

The IAM policies of the signing pods must have no condition on
`sts:ExternalId`. Such a condition denies the two requests of step 2 whatever
the trust policy of the org says, and an open role would pass the check. The
pods reach the KMS and the STS of the regions of the orgs.

**Use**

- `GetKeyProviders` lists the `Active` providers of the org, for the org and
  all its projects, before those of the deployment. An issuer that names no
  provider gets the first one that takes its type, so the own one of the org.
- An org has at most 32 providers. A name is unique in the org and is not
  `inmem` or the name of a provider of the deployment that the org may use. A
  provider of the deployment that gets the same name later does not change an
  issuer: its row has the ID. For that org the name stays the one of its own
  provider, also while that one is `Pending` or does not take the authority
  type: the one of the deployment is neither listed nor used, so no key is made
  in another KMS than the caller named.
- `ImportIssuerRequest.KeyProvider` names the provider; empty is one of the
  deployment, found by the URI as today. The label of the key must start with
  the scope, as in section 6.2.
- When the provider fails, the operation fails. No other provider is tried. The
  answer of the cloud is logged, and the caller gets `Internal` without it.
- The key that the provider gives for an issuer must be the key of its
  certificate, at every load and not only at the import. An org can move an
  alias or add a version of a key in its account: the issuer then signs
  nothing until the reference names its key again
  ([kms_isolation.md](kms_isolation.md) section 7).
- A ceremony binds the provider: its digest has the ID of the row. A provider
  that is replaced by another one of the same name after the approvals is
  refused at the execution. New credentials of the same provider are not, since
  they are of the same account.
- The change of a provider and an operation on an authority exclude each other
  by the lock of the org. An operation that was prepared with a provider that
  has changed since makes no key: it is refused as a precondition, and the
  next try uses the new one.

**Changes**

- `UpdateKeyProvider` replaces the credentials after the checks of
  `VerifyKeyProvider`. They must be of the AWS account the provider was first
  verified with, whether it has an issuer or not: a ceremony that was approved
  before the first issuer would otherwise make its key in another account. The
  key ring of a Google Cloud provider names its project. When the provider has
  issuers, both methods also load the key of the newest `Active` one, else of the newest that is not
  `Destroyed`, and compare it with the certificate, so that the credentials of
  another account are refused. Credentials that fail a check are not stored.
  The name, the cloud, the region and the key ring never change: another
  account or region is another provider.
- `DeleteKeyProvider` is refused as a precondition while an issuer that is
  not `Destroyed` names the provider. It never touches a key in the account
  of the org.
- The instance that makes a change drops the provider and the issuers it has
  in memory; the former provider is closed a minute after the longest request
  of the listeners (`timeouts.handler`) can have ended, or when the instance
  stops, with the providers it has in memory; a stopping instance waits for
  them no longer than a listener waits for its requests. A request that read
  the provider before the change ends with what it read and does not bring
  the former provider back into memory: the next request reads the provider
  again. Another instance signs with the former credentials
  until `ca.issuer_cache_ttl` has passed (ROADMAP RM-007). To stop the service
  at once, an org ends the access in its cloud account.

**Who**

The methods are for an `Owner`, without an API key, and an operator names the
org. They are not under the approval policy: they make no key and sign
nothing, and the operations on the issuers in the provider stay under it. Each
writes an event of the org, without the credentials.

**The credentials**

They are wrapped by the data protection provider with the row, and are never
returned, logged, or written in an event or a ceremony. Two limits stay:

- They pass through the web pod in the request, and a web pod has the data
  protection key until RM-008 gives the signing plane its own. Whoever
  controls a web pod and reads the database can unwrap them. A role has
  nothing to unwrap, so it is the form to recommend.
- A role that its org opens after the verification is noticed by the next run
  of the `key_provider_check` task, not at once.

**The role after its verification**

An org can change the trust policy of a role at any time, and AWS ignores an
external ID that the policy does not ask for: another org that names the role
would then get its keys. The `key_provider_check` task repeats the check of
step 2 for every `Active` provider with a role, where the signing pod runs,
since the check is made with its identity.

| Result | Meaning | What follows |
| ------ | ------- | ------------ |
| `Passed` | The role is assumed with its external ID only | Nothing |
| `Open` | It is assumed without it, or with a random one | No new issuer gets its key there |
| `Denied` | It is not assumed with its external ID, which does not show that it is denied to others | No new issuer gets its key there. The issuers in it may fail to sign once the credentials that a pod holds expire |

- `OrgKeyProvider.RoleCheck` and `CheckedAt` have the last result. They are
  of the credentials in the row: a verification clears them, and a check that
  started before it is not stored. A verification during which a check stored
  its result asks for the role again, so it never clears a later result. A
  result makes no new version of the row, so no signer is built again.
- The org hears of a change, once: `KeyProviderCheckFailed` for `Open` and
  `Denied`, `KeyProviderCheckPassed` when the role is in order again. The
  event is written in the transaction of the result, so several instances can
  run the task.
- No answer about the role (a timeout, a throttled request, a failure of the
  identity of the pod) is logged and changes nothing.
- When two instances check one role and their results differ, the slower one
  asks again, up to three times, and does not drop its result.
- A run checks 8 roles at once and starts checks for 10 minutes. When the cloud
  does not answer, the next run of the instance goes on with the roles that are
  left.
- An `Open` or a `Denied` provider is refused for a new or an imported issuer,
  a renewal included, as a precondition, also in a ceremony that was approved
  before and when the request names no provider: no key is made in another one
  in its place. It is not in `GetKeyProviders`. The issuers that have their key there keep signing
  certificates and CRLs, and a `Pending` one can be activated: stopping them
  would harm the org, and would not protect the keys.
- The org ends it with the external ID in the trust policy and
  `VerifyKeyProvider`, or waits for the next run.

| Approach | Trade-off | |
| -------- | --------- | - |
| Report, and refuse new issuers | The issuers that are there still sign with a role that others could use | Chosen |
| Report only | New keys are made in an account that is known to be open | No |
| Stop the provider | A mistake in a policy stops the revocation lists of the org | No |

A role that is opened and closed between two runs is not noticed, nor is a
policy that accepts a pattern of external IDs. The task checks nothing without
an `aws_principal` or while the feature is off: no org can name a role then. A
role that was verified before is refused for new issuers in such a deployment,
as an `Open` one is, since nothing would notice that it was opened; the issuers
that have their key there keep signing.

The feature is off by default (`ca.org_key_providers.enabled`). Turning it off
again stops new use: no provider is registered, verified or updated, and no
issuer is made in one. The issuers that have their key in one still sign, as
the wrapped software keys do under `ca.allow_software_keys: false`, and a
provider can still be listed and deleted.

`GetServerMetadata` reports both settings to every member of an org
(`OrgKeyProviders.Enabled`, and `Providers` with the clouds and the forms of
their credentials: a role only with an `aws_principal`; DESIGN.md section
5.6), so a console offers the registration, the clouds and the role form,
only where the deployment takes them. A cloud whose provider the server was
built without is not listed, and a provider of it is refused.

## 7. Profile catalog

| Level | What it is | Who changes it | How a request finds it |
| ----- | ---------- | -------------- | ---------------------- |
| Catalog | Templates shipped with the service: `root_ca`, `l1_ca`, `issuing_ca`, `server`, `client`, `peer`, `ocsp`, `code_sign`, `timestamp`, `data_encryption`, and the STIR/SHAKEN set | The operator, as files (`ca.profile_catalog`, a folder with one YAML profile per file) | It does not: a template signs nothing |
| Org | Profiles shared by every project of the org | An Admin of the org | By label, when the project has none |
| Project | Profiles of one project | An Admin of the project | By label, first |

- `GetProfileTemplates` (`Viewer,APIKey`, `ca:read`) returns the catalog:
  it is the deployment's and short, so it has no pages.
- `RegisterProfileRequest.Template` names a template to start from: the
  server copies it, then applies the fields the request sets (the label,
  the issuer label, any other). The copy is a row of the org and says which
  template it came from (`Template`). A later change of the catalog does
  not touch it.
- The signing pod reads the folder at its start and refuses to start with a
  template that does not validate. The catalog is not in the database: two
  versions of the service in one rollout would otherwise overwrite each
  other, and nothing refers to a template.

The org-wide and project profiles work as today (DESIGN.md section 6).

## 8. Onboarding

A new deployment has its TLS certificates, its database, its key providers
and its catalog. It has no org, no issuer and no profile.

1. **Org.** The first person signs in without an org and creates one with
   `RegisterOrg`, becoming its Owner. With `auth.require_invitations` enabled,
   a configured `trustyca-admin` performs this initial setup.
2. **People and policy.** Members, their roles, and the number of approvals.
3. **Projects**, for the tiers the org keeps here and for its uses.
4. **The CA**, one of:
   - an issuing CA under a parent elsewhere: request, the file to the parent
     tier, activation (section 3.3);
   - a root in this org, then what it signs;
   - an import of a CA whose key exists.
5. **Profiles** from the catalog, bound to the new issuer.
6. **A first certificate**, verified to the root.

The console leads through it (section 14). `trustycactl` has a command for
each step, with the request and the certificates as files, and the scripts
of section 13 chain them for development and the end-to-end test.

## 9. Upstream CAs: their certificates and CRLs (RM-012)

Built in phase 18.

A certificate that an offline root or L1 signed names where the certificate
and the CRL of its issuer are found. The instance that answers these
addresses is the online one, which has no key of that CA.

- **External issuer.** A row of `issuer` with the status `External`: the
  certificate of a CA whose key is elsewhere, no key columns. It is what an
  org has of an upstream CA: org-wide, with the label
  `upstream-<the first 16 characters of the key identifier>`, of the type
  `Root` when the certificate is self-signed and `Intermediate` otherwise.
  `ActivateIssuer` and `ImportIssuer` add one, in their transaction, for
  each CA of the verified chain above the issuer that the org does not have
  and that no issuer of the deployment has the key of. The AIA route
  `/v1/cert/{ikid}` then answers for it as for any issuer. An `External`
  issuer signs nothing and is never loaded. Its status does not change, and
  `UpdateIssuer` changes one setting of it, the CRL renewal window
  (`CrlRenewal`): the addresses and the profiles of an issuer are not
  settings of a CA that several orgs have a row of. The label prefix
  `upstream-` is reserved for these rows: `RegisterIssuer` and
  `ImportIssuer` refuse it.
- **The chain is verified up to a root that signs itself.** The root of a
  chain is the one the caller names, and verifying a chain takes its root
  as given. So `ActivateIssuer` and `ImportIssuer` take a chain only when
  its root is a CA certificate whose signature verifies with its own key,
  which only the holder of that key can make. The rows are made from the
  certificates that this verification linked: each is signed by the next
  one, up to that root. A chain that ends on anything else is refused, and
  nothing is stored for the CAs it names.
- **One certificate and one CRL for a key identifier.** The routes of the
  AIA name a CA by its key identifier alone, whatever the org. So each org
  under an upstream CA has a row of its own, with the same certificate, and
  the deployment stores one CRL for that CA. A chain that brings another
  certificate for a key identifier that is registered is refused, and the
  activation or the import with it. A row is added only for a certificate
  whose key identifier is derived from its key (the first method of RFC 5280
  section 4.2.1.2 and the methods of RFC 7093, of 32 bytes at most; the
  60-bit form of RFC 5280 is not taken, since it binds a CA to its key far
  less than the others), so that a
  certificate does not take the identifier of the key of another CA. A CA
  above the issuer whose identifier is not derived this way gets no row,
  which is logged, and its addresses do not answer. The rule is about the
  key as well as the identifier: a row has the SHA-256 of the
  SubjectPublicKeyInfo of its key (`spki_sha256`), and a certificate that
  names a registered key by an identifier of another method, as one that was
  issued again when its CA changed the method, is another certificate for
  that key and is refused as one.
- **A key is here or elsewhere.** A key, and a key identifier, belongs to an
  issuer the deployment has a key for, in any org and any status, or to
  upstream CAs, never to both: the first publishes its CRL, the others have
  theirs imported. One issuer has a key (`unique_issuer_spki`), whatever
  identifier a certificate gives it, so that no issuer loses its key when
  another one is destroyed. `RegisterIssuer`, `ImportIssuer` and
  `ActivateIssuer` refuse an issuer whose key, or whose key identifier, orgs
  have as an upstream CA, and one that
  orgs had as an upstream CA with an imported CRL: the deployment knows the
  number of that CRL but not what it revoked, so it would publish a CRL that
  starts again where the imported one was served. A hierarchy that
  lives in one deployment is made from the root down, and gets no
  `External` row. The key identifier of an issuer is the one in its
  certificate, so `ImportIssuer` and `ActivateIssuer` take a certificate
  only when that identifier is derived from the key, as for an upstream
  CA: no org takes the identifier of the key of a CA of another org.
- **Importing a CRL.** `ImportCrl` (`Admin`, `Security`, or an API key with
  `ca:write`) takes one CRL in PEM, of 2 MiB at most. It must be signed by
  an `External` issuer of the org whose certificate has not expired and
  allows CRL signing. It must be a complete CRL: no delta CRL indicator, no
  issuing distribution point, no entry of another issuer, no removal entry
  (`RemoveFromCRL`), no critical extension the service does not know. It has a number, a `thisUpdate` that
  is not in the future and a `nextUpdate` that is. And it is newer than the
  stored one: a higher number, and a `thisUpdate` that is not earlier.
  `/v1/crl/{ikid}` serves it. Any org under the CA brings the next one;
  the row of every org records the number, and `GetCRL` answers each of
  them.
- **Removing one.** `DeleteIssuer` removes the `External` row of an org
  once no `Active` or `Archived` issuer and no other upstream CA of the org
  is under it: none names its key as the key of its issuer, and none has
  its certificate in its chain. The certificate and the CRL are served
  while another org has a row of that CA, and go with the last one. The
  number, the `thisUpdate` and the digest of the last CRL stay, by key
  identifier (`last_crl`), so `ImportCrl` does not go back: a later org
  under the CA imports that same CRL or a newer one, and an older one, or
  another list with the same number and time, is refused though none is
  served. The refusal names the number and the time of the last one, which
  a tier restored from a backup has to go past.
- **Trust anchors.** An `External` root is where the chain of an issuer
  ends. What an org publishes as its trust anchors stays its own decision,
  `RegisterRoot`.
- **Who makes the CRL.** The tier that has the key: `PublishCrls` and
  `GetCRL` on an air-gapped instance, where `trustyca ca crl get --out` or
  `trustycactl ca crl get --out` writes the file; for the offline tool a CRL ceremony of `xpkitui`, which
  is still open there (its decision D6, its PLAN.md M9.9). It is carried
  over as the certificates are, and imported with `trustycactl ca crl
  import` or `trustyca ca crl import`, in PEM or DER.
- **When it is due.** The summary counts an `External` issuer whose CRL is
  missing, close to its next update or past it, as it does for the others.
  The window is that of the row (`IssuerConfig.CrlRenewal`, 30 days when
  the row is made). The `crl_renewal` task skips the row, and `PublishCrls`
  refuses it. The CRL of a root or an L1 is valid for months, not days: 6
  to 12 months is usual, with a new one within a day of revoking a CA
  certificate (section 15, row 8). The catalog templates of `root_ca` and
  `l1_ca` and the plans of the offline tiers use these values.
- **A CRL that revokes an issuer of the deployment.** It is reported, and
  nothing else changes: whether to archive the issuer is up to its org. Each
  import finds the issuers of every org that the upstream CA signed and its
  CRL lists, and that are `Active` (they still sign) or `External` (an
  upstream CA that its own root revoked). The org of each one gets a
  `CertificateRevoked` event without an actor, since another org can have
  imported the CRL, and the log a warning. The answer of `ImportCrl` does
  not mention them, but waits for the events, which are written also when
  the request is canceled: the same CRL is not imported twice. An issuer is
  reported once for a CRL that lists it, and again for a newer one, until it
  is archived or its row removed: `revocation_report` has the number of the
  last one, written with the event in one transaction. What an import did
  not report, because the process stopped or the database failed, the next
  run of the `crl_renewal` task does: `last_crl.reported_number` says which
  CRLs were reported to the end, and the task reads only the others. Only
  the current CRL of a CA is reported, which each event checks under the
  lock an import takes: when a newer one came first, that one is reported,
  and a hold it lifted is over and is not. The issuers are the
  ones whose own certificate is listed. An org under a revoked CA hears of
  it by its row of that CA; it has none when the key of the CA is in the
  deployment, with another org, or when its key identifier is not derived
  from the key, and is then not told (ROADMAP RM-016).
- **An issuer that is revoked already.** `ActivateIssuer` and
  `ImportIssuer` look the certificate of the issuer and those of the CAs
  above it up in the CRLs the deployment serves, and refuse the issuer (a
  failed precondition that names the CRL, the time and the reason) when one
  of them is listed: relying parties would refuse what it signs. The CRL
  counts also past its next update, since what it revokes stays revoked
  until a newer one says otherwise. The check runs when the request, or its
  ceremony, is prepared, so nobody approves such an issuer, and again in the
  transaction of the operation, which holds the key identifiers of the CAs
  above the issuer: an import of a CRL comes before it and is seen, or after
  it and is reported as above. A CA whose CRL is not here revokes
  nothing the deployment knows of, and a certificate that an issuer of the
  deployment revoked counts once its CRL is published.
- **OCSP.** Not for an upstream CA: the online instance has no key to sign
  an answer with. A profile of a root or an L1 gives no OCSP address.

Not built, and in ROADMAP RM-016: another certificate for the key of an
upstream CA (its renewal under the same key), the key of an upstream CA
brought into the deployment (it is refused, also after the last row went
when a CRL was imported; taking it needs the last CRL kept, its number
continued and its entries carried over), and a scheduled fetch of the CRL
where the upstream tier publishes it on a network.

## 10. An air-gapped instance

The same binary with every listener in one process, its own PostgreSQL and
its own key provider, on a network that reaches nothing.

- No identity provider can be reached, so an operator is a client
  certificate that the listener maps to a role (`identity_map.tls`), as the
  backend listener maps the services today. The `wfe` listener of such an
  instance has the mapping below. A `wfe` listener that the internet
  reaches leaves it off, so that no certificate becomes an operator there:

```yaml
identity_map:
  tls:
    enabled: true
    default_authenticated_role: user
    roles:
      trustyca-admin:
        - spiffe://trustyca/admin
```

- With `Approvals` of 2 or more each officer has a certificate of their own
  (`spiffe://trustyca/admin/<name>`), and an approval is counted by that
  identity.
- Requests and certificates come and go as files on a medium that is
  checked: `trustycactl` reads and writes them.
- The certificates its authorities sign point at the listener of the
  online instance, which serves their certificates and the CRLs carried to
  it (section 9): `ca.issuer_urls` of the instance names those addresses,
  not its own.

Built later (ROADMAP RM-014): a client certificate option of `trustycactl`,
how such an operator is a member of an org (a certificate identity has no
user row today), a certificate for each officer, and the tests of an
instance without an identity provider. Until then an offline tier is
`xpkitui`, or an instance that can reach an identity provider.

## 11. API

New and changed methods of `pb.CA`, each with its counterpart in
`privpb.Backend` that names the org (DESIGN.md section 2.1).

| Method | Roles (scopes) | Under the policy |
| ------ | -------------- | ---------------- |
| `GetKeyProviders` | `Admin` (`ca:read`) | |
| `GetProfileTemplates` | `Viewer,APIKey` (`ca:read`) | |
| `GetServerMetadata` | `Viewer,APIKey` (`ca:read`) | |
| `RegisterProfile`, with `Template` | `Admin` | |
| `RegisterIssuer` | `Admin` | Yes |
| `SignIssuerCertificate` (new) | `Admin` (no API key) | Yes |
| `ActivateIssuer`, `ImportIssuer` | `Admin` | Yes |
| `UpdateIssuer` to `Destroyed`, with `LeaveKey` too | `Admin` | Yes |
| `DeleteIssuer` (new, `Pending` only) | `Admin` | No |
| `SignCertificate` | `User,APIKey` (`certs:issue`) | Refuses a CA profile |
| `GetPolicy`, `SetPolicy` | `Viewer`; `Owner` | `SetPolicy`: yes |
| `CreateCeremony`, `ExecuteCeremony`, `CancelCeremony` | `Admin` (no API key) | |
| `ApproveCeremony`, `RejectCeremony` | `Security` (no API key) | |
| `GetCeremony`, `ListCeremonies` | `Viewer` (no API key) | |
| `ImportCrl` | `Admin,Security,APIKey` with `ca:write` | No |
| `RegisterKeyProvider`, `VerifyKeyProvider`, `UpdateKeyProvider`, `DeleteKeyProvider`, `GetOrgKeyProviders` (section 6.3) | `Owner` (no API key) | No |

`ListCeremonies` takes `Limit` and `Cursor` and answers `NextPage`, as every
list, with the approvals of each ceremony and without its request;
`GetCeremony` has both. `GetKeyProviders`, `GetProfileTemplates` and
`GetServerMetadata` return what the deployment configures, a bounded set,
whole. `GetOrgKeyProviders` returns every provider of the org, the
`Pending` ones too, with its settings and external ID and without its
credentials; the number of providers of an org is limited, so it has no pages.
The settings of an issuer (`Config` of `RegisterIssuer`,
`ImportIssuer` and `UpdateIssuer`) name the listed URL templates only when
the deployment lists them (DESIGN.md section 5.6), in a ceremony too: the
check runs when it is created and again when it is executed.

`CreateCeremonyRequest` has one field for each type of section 5.2
(`IssuerKey`, `IssuerCertificate`, `IssuerActivation`, `IssuerImport`,
`IssuerDestruction`, `PolicyChange`), each the request of the method it
wraps, and exactly one is set. `ExecuteCeremonyResponse` has the ceremony
and what it made: `Issuer`, `IssuerCertificate` or `Policy`.

## 12. Schema

In `sql/trustycadb/migrations/1_tables.up.sql`; the database is recreated,
there is no new migration (PLAN.md, Notes).

| Table | Columns | Keys and indexes |
| ----- | ------- | ---------------- |
| `ca_policy` | `org_id`, `project_id` (nullable: the policy of the org), `approvals`, `ceremony_ttl`, `created_at`, `updated_at` | `UNIQUE NULLS NOT DISTINCT (org_id, project_id)`; composite key to `project (org_id, id)` |
| `ceremony` | `org_id`, `project_id`, `type`, `status`, `label`, `description`, `request` (BYTEA: the frozen request as it was encoded; not JSONB, which rewrites the text and would change the digest), `digest`, `preview` (JSONB), `required`, `requested_by`, `requester`, `ref_id` (what it made), `error`, `expires_at`, `locked_until` (the lease of an execution that runs; empty otherwise), `executed_at`, `executed_by`, `created_at`, `updated_at` | `(org_id, id DESC)` and `(org_id, project_id, id DESC)` for the lists, which filter by status. No key to `org` or `project`: it is a record, like a certificate. `Expired` is never stored: it is the status of a row that waits past `expires_at` |
| `ceremony_approval` | `ceremony_id`, `org_id`, `principal` (who, by identity), `email`, `decision`, `comment`, `digest`, `created_at` | `UNIQUE (ceremony_id, principal)`; rows are never changed |
| `issuer` | `status` gets `External`; `key_provider` is the name of the provider. `UNIQUE (skid)` holds for the rows that are not `External`, and `UNIQUE (org_id, skid)` for those that are: one issuer of the deployment has a key, and each org has one row of an upstream CA (section 9) | `(skid)` for the lookups by key identifier |
| `key_provider` | `id`, `org_id`, `name`, `description`, `cloud`, `status` (`Pending`, `Active`), `types`, `config` (JSONB: the region or the key ring, the ARN of a role), `external_id`, `credentials` (wrapped, empty for a role), `verified_at`, `role_check` and `checked_at` (the last scheduled check of a role), `created_at`, `updated_at` | `UNIQUE (org_id, name)`, `UNIQUE (org_id, id)`. No `project_id`: a provider is for the org and all its projects |
| `issuer` (section 6.3) | `key_provider_id`, nullable: empty is a provider of the deployment. `key_provider` keeps the name | Composite key `(org_id, key_provider_id)` to `key_provider (org_id, id)`, so an issuer cannot name the provider of another org. Deleting a provider clears it on the `Destroyed` issuers, in one transaction. An index for the check of a deletion |
| `last_crl` | `ikid`, `crl_number`, `this_update`, `pem_sha256`, `created_at`, `updated_at`: the last CRL imported for an upstream CA, kept after the last `External` row of it is removed (section 9) | Primary key `ikid`. No `org_id`: the deployment has one CRL for a key identifier. Rows are never deleted |
| `certificate_profile` | No column: the name of the template a copy came from is in `config` (`CertProfile.Template`), since nothing in the database refers to a template | |
| `issuer` | `crl_sign`: the certificate has the cRLSign key usage; an issuer without it publishes no CRL (a STIR/SHAKEN CA) | |
| `issuer` | `ca_profile`: the label of the CA profile that signed the certificate of a root, or of an issuer a parent of its scope signed; empty for a certificate signed in another tier. No column for the key: `Issuer.KeySpec` is read from the certificate, or from `csr_pem`, when the row is read | No index: no query filters by it |
| `issuer` | No column for the digest of the request: `CsrSha256` is computed from `csr_pem` when the row is read | |

## 13. Development and tests

### 13.1 The files

The first column is what the repository had when this design was accepted.

| Before | Now | What it is |
| ------ | --- | ---------- |
| `etc/dev/certs/root/trustyca_root.*` | `etc/dev/infra/root/trusty_infra_root.*` | The root of the development infrastructure PKI, in the repository so that a regenerated PKI keeps its root. Made again with a subject that says what it is |
| `trustyca_l1_ca`, `trustyca_l2_ca` | `trusty_infra_ca` | One CA under the root, which issues the service certificates. Two tiers are enough: nothing else hangs from this PKI |
| `trustyca_infra_ca` | `trusty_infra_ec_ca` | The ECDSA CA of the TLS certificate of Redis and PostgreSQL, while Go leaves ML-DSA out of `signature_algorithms_cert`. The root signs it |
| `trustyca_infra` | `trustyca_store` | That certificate |
| `trustyca_cabundle.pem` | `trusty_infra_cabundle.pem` | The CAs under the root |
| `trustyca_server`, `_peer`, `_client`, `_ra`, `_aia`, `_jobs` | The same | The identities of the service |
| `etc/dev/certs/csr_profile/` | `etc/dev/infra/csr/` | The requests of the infrastructure PKI |
| `etc/dev/certs/ca-config.bootstrap.yaml` | `etc/dev/infra/ca-config.infra_root.yaml` and `ca-config.infra_ca.yaml` | One configuration for each CA, with what that CA signs |
| `etc/dev/certs/ceremony.yaml` | `etc/dev/ceremony/root/` and `etc/dev/ceremony/l1/` | The plans of the offline tiers of an authority, for `xpkitui`, one folder for each CA, as `etc/prod` of `xpkitui`. The infrastructure PKI needs no plan: `gen_certs.sh` makes it |
| `etc/dev/ca-config.local.yaml` | Gone | The platform bootstrap |
| `etc/dev/ca-config.bootstrap.yaml`, `ca-config.shaken.local.yaml` | Gone; their profiles are in the catalog, the hierarchy in `etc/dev/ceremony/shaken/` | They were read by nothing |
| `etc/dev/profiles/` | The same, larger | The catalog |
| `etc/dev/kms/aws-dev-kms.yaml`, `aws-dev-kms2.yaml` | The same: the providers `issuing` and `root` | The two KMS emulators of the stack (`kms1`, `kms2`) |
| The SoftHSM of the compose service `softhsm` | A third provider, `hsm`, in a configuration of its own (`etc/dev/trustyca-config.hsm.yaml`) | The PKCS#11 path, for those who install the token with `make hsmconfig` |

`gen_certs.sh` keeps making the infrastructure PKI with `hsm-tool`, with
`--root`, `--ca`, `--ec-ca` and `--store` in the place of `--ca1`, `--ca2`
and `--infra`, a CA configuration for the root (`--root-ca-config`) and one
for the CAs (`--ca-config`), and each certificate file ending with the
certificate of its CA alone. `etc/dev/infra/README.md` has the hierarchy.

### 13.2 An authority for development

`make dev-ca` runs a script against the local service that is the playbook
of a hierarchy held in the service, with files between the tiers:

| Org | Project | Issuer | Provider |
| --- | ------- | ------ | -------- |
| `dev-root` | `root-certs` | The root | `root` |
| `dev-root` | `l1-certs` | The L1: request, signed by the root, activated | `root` |
| `dev` | none (org-wide) | The issuing CA: request, signed by the L1, activated; the catalog profiles | `issuing` |

It has both cases: two tiers as projects of one org, and a tier in another
org. Each arrow is a request file and a certificate file in a folder of the
developer (`~/.trustyca/dev-ca`). The issuing CA is org-wide, so every
project of `dev` signs with it. The script (`.project/dev_ca.sh`) finds what
an earlier run made: it changes nothing the second time, and continues from
the request of a `Pending` issuer.

`etc/dev/ceremony/README.md` says the same three tiers with `xpkitui` for
the root and the L1 (the plans of 13.1, on the emulator of `root`) and the
service for the issuing CA. The two ways meet at the same files.

### 13.3 Tests

- The end-to-end suites of the packages register the root and the issuing
  CA of an org of their own through the service, in the place of the
  platform issuers `trusty.l1` and `trusty.svc`; no fixture is shared, so
  each run is also a test of the onboarding.
- The container suite (`make docker-citest`, `tests/integration`) runs two
  instances on two networks, with a database, a KMS and secrets each: one
  with the root and the L1 CA, one with the org of a tenant. Only the test
  runner reaches both. The first is under a policy of two approvals, and
  its two operators run the root, the L1 CA and the signing step as
  ceremonies. A request goes from the second to the first as a file and
  the certificate, the chain and the root back; a server certificate a
  tenant signs through the `wfe` verifies to the root with `openssl
  verify`, and the AIA answers for it. The second instance runs as a web
  pod and a signing pod, so every call of a tenant and every OCSP request
  crosses from one process to the other.

## 14. What the console needs

`trustyca-ui` has these pages (its PLAN.md, phase 11; its DESIGN.md, sections
8.1, 8.3 and 8.7 to 8.10). It asks for every key operation as a ceremony
(section 5), and its setup guide reads the steps of section 8 from what the
org has.

| Page | Server |
| ---- | ------ |
| First sign-in without an org: create one, members, policy, projects | `RegisterOrg`, `AddMember`, `GetPolicy` and a ceremony of `PolicyChange`, `RegisterProject` |
| CA setup: request, the packet for the parent tier, activation | Ceremonies of `IssuerKey` and `IssuerActivation`; `DeleteIssuer` to start again |
| Sign a CA request (the parent tier, when it is an org here) | A ceremony of `IssuerCertificate`, with its preview |
| Ceremonies: the list, the review with the preview and the digests, approve, reject, execute, the record | `ListCeremonies`, `GetCeremony`, `ApproveCeremony`, `RejectCeremony`, `ExecuteCeremony` |
| Key provider of a new issuer | `GetKeyProviders` |
| Key providers of the org: register, the trust policy to install, verify, replace the credentials, delete | `GetOrgKeyProviders`, `RegisterKeyProvider`, `VerifyKeyProvider`, `UpdateKeyProvider`, `DeleteKeyProvider`; `GetServerMetadata` (`OrgKeyProviders`) says whether to offer the page, and the role form |
| Renewal of an issuer: the CA profile and the key to start from, and the addresses the new issuer has to name | `Issuer.CAProfile`, `KeySpec` (with `KeySpecUnsupported` for a key the service does not generate), `UninheritedURLs`; the preview of the key of a Pending issuer names the Active one (`ActiveID`) |
| AIA, OCSP and CRL addresses of a new issuer: the template to offer, the ones to choose from, or a free field | `GetServerMetadata` (`IssuerURLs`, by `Mode`) |
| Profiles: the catalog, and adopting a template | `GetProfileTemplates`, `RegisterProfile` with `Template` |
| Upstream CAs and their CRLs | `ListIssuers` with the status `External`, `ImportCrl`, `GetCRL`, `DeleteIssuer` |

## 15. Checked against outside practice

The pages were read on 2026-12-16. A row says what the source states, then
what it means here.

| # | Topic | What the sources say | Here |
| - | ----- | -------------------- | ---- |
| 1 | A subordinate CA under a parent elsewhere | AWS Private CA: a CA waits in `PENDING_CERTIFICATE`, gives its request, takes the certificate and the chain, becomes `ACTIVE` [1]. Google CAS: `AWAITING_USER_ACTIVATION`, then activation with the chain [2]. EJBCA: "Waiting for Certificate Response", then "Active" [3]. Vault has no such state: a key without an issuer, then `set-signed` [4] | The same three steps: `Pending`, the request out, `ActivateIssuer` (section 3.3) |
| 2 | What activation checks | EJBCA: the subject is the one of the CA, the chain verifies, the public key is the one of the CA [5]. AWS: not self-signed, basic constraints critical, the chain ends at the root [1]. Google: what the request asked for (the path length) must be in the certificate [2] | `ActivateIssuer` checks the key and the chain; the people compare subject, path length and validity (section 4.3) |
| 3 | Giving up a CA that waits | Google deletes one that is not activated in 30 days, and one deleted while it waits cannot be restored [2] [6]. AWS keeps a deleted CA 7 to 30 days [7] | `DeleteIssuer` destroys the key at once. Nothing is deleted by a timer (section 4.1) |
| 4 | A key that exists | Google takes a Cloud KMS key version by its resource name [8]; Vault a managed key by name, or a PKCS#11 label [9]; EJBCA imports an HSM CA from the command line [10]. AWS has no key import [11]. Google advises against importing a CA that has issued certificates [12] | `ImportIssuer` by key URI, for a CA that has issued nothing (section 4.1) |
| 5 | Where a root is | CA/B Forum network rules: root CA systems are on networks physically apart from the rest, and physical access to them needs several people [13]. The STI-GA policy recommends an offline root [14], and the UK NCSC says a root must be kept offline [35]. AWS: a root signs intermediates only, in an account of its own [15]. The Baseline Requirements do not use the word offline [16] | An offline tier is a deployment, not a mode of the service: an instance of its own or `xpkitui` (section 3.2) |
| 6 | Shared profiles | AD CS: every CA of the forest shares the templates, a new one is a duplicate of an existing one, and each CA has its own list of what it issues [17]. EJBCA: the fixed profiles cannot be changed, and a clone is a hard copy [18]. AWS and Google refer to fixed templates by name [19] [20] | The catalog is fixed, an org owns a copy, and an issuer has its allowed profiles (section 7) |
| 7 | Several people | Baseline Requirements: a CA key is backed up, stored and recovered under at least dual control (5.2.2), and generated under multiple person control with a script, a witness or a recording, and a log (6.1.1.1); none of the texts read says whether the one who asks may be one of the people [16]. EJBCA: N administrators, or steps with roles; an administrator cannot approve their own request; the actions are end entities, key recovery, revocation and service activation, not making a CA [21] [22]. AWS's multi-party approval does not list Private CA [23]; Vault Enterprise puts approvals on paths [24]; the Google pages read name none [25] | The rules are about the key and the room, which is the offline tier. The policy of section 5 is a control of the service on top, for more operations than the products cover. Counting the one who asks is D3; the note in 5.1 says how it compares |
| 8 | CRLs of a CA that signs CAs | Baseline Requirements 4.9.7 and 7.2: a new CRL at least every 12 months, and within 24 hours of revoking a CA certificate; the next update at most 12 months ahead, and at most 10 days for the CRL of subscriber certificates [16]. Microsoft: the certificate of a root has no CRL and no AIA address; the addresses are set before the first certificate is issued; no delta CRL on an offline root [26] [27]; in practice a root CRL of 26 weeks to a year, copied by hand to an online server [28] | Section 9: `ImportCrl`, long validities, the addresses set before the first signing step (section 4.2) |
| 9 | Key stores apart | AWS: root and subordinate in two accounts [15]. Vault: one issuer per mount; a managed key belongs to a namespace, has its own credentials, and a mount lists the ones it may use [29] [30]. EJBCA: a cloud crypto token has its own credentials, encrypted in the database [31] | Providers by tier and org (section 6.2); the provider of an org with its own credentials (section 6.3) has precedents |
| 10 | Validity | Microsoft's example: a root of 20 years [27]. Vault: roots 2 to 10 years, intermediates 6 months to 2 years [29]. AWS: 10 years is the default of the console for a root [32]. STI-GA policy: root key 25 years, other STI-CA 12, end entity and delegated CA 3 [14] | The table of section 3.2 is a default of the templates and the plans, not a rule of the service |
| 11 | STIR/SHAKEN | A root, optional intermediates, end-entity certificates with a TNAuthList; a provider with a delegation token gets an intermediate with a TNAuthList that issues delegate certificates. A STIR/SHAKEN CA publishes no CRL of its own: the policy administrator signs one CRL, and each certificate names it with a CRL issuer [33] | The types `Shaken` and `ShakenDelegated`; the example hierarchy of `etc/dev/ceremony/shaken/` (section 13.1). The STIR/SHAKEN templates name the CRL of the policy administrator with its CRL issuer, as a profile extension `xpki` encodes (ATIS-1000080 clause 6.4.1); a CA made from them has no cRLSign key usage, and the service publishes no CRL for it (`issuer.crl_sign`) |
| 12 | End-entity and CA certificates apart | Vault signs an intermediate through an endpoint of its own, "restricted by policy to only trusted operators" [4]. AWS has one action, and the template with an IAM condition on it decides [34]. AD CS and EJBCA decide by template or profile [17] [3]. Baseline Requirements 4.3.1.1: a root issues a certificate on the direct command of an authorized person [16] | `SignIssuerCertificate` apart from `SignCertificate`, for `Admin`, never an API key (section 4.2) |

What the check changed in this design: the note on imports (row 4), no
removal by a timer (row 3), the rule on the addresses and the certificate
of a root (row 8), the CRL validities (row 8), the CRL that the
STIR/SHAKEN templates name (row 11), and the statement of what an approval
is and is not (row 7).

Not read: the WebTrust criteria (the page refused the request) and
ATIS-1000092 itself (row 11 is from ATIS-1000080). Not found in any page:
guidance on keys per tenant in a CA that several tenants share.

Sources:

1. <https://docs.aws.amazon.com/privateca/latest/APIReference/API_ImportCertificateAuthorityCertificate.html>
2. <https://docs.cloud.google.com/certificate-authority-service/docs/create-sub-ca-from-external-ca>
3. <https://docs.keyfactor.com/ejbca/latest/creating-an-issuing-ca-signed-by-an-external-root>
4. <https://developer.hashicorp.com/vault/api-docs/secret/pki>
5. <https://raw.githubusercontent.com/Keyfactor/ejbca-ce/main/modules/ejbca-ejb/src/org/ejbca/core/ejb/ca/caadmin/CAAdminSessionBean.java>
6. <https://docs.cloud.google.com/certificate-authority-service/docs/deleting-certificate-authorities>
7. <https://docs.aws.amazon.com/privateca/latest/APIReference/API_DeleteCertificateAuthority.html>
8. <https://docs.cloud.google.com/certificate-authority-service/docs/choosing-key-algorithm>
9. <https://developer.hashicorp.com/vault/api-docs/system/managed-keys>
10. <https://docs.keyfactor.com/ejbca/latest/managing-cas>
11. <https://docs.aws.amazon.com/privateca/latest/APIReference/API_Operations.html>
12. <https://docs.cloud.google.com/certificate-authority-service/docs/best-practices>
13. <https://raw.githubusercontent.com/cabforum/netsec/main/docs/NSR.md> (2.2.1, 3.2.4)
14. <https://cdn.atis.org/sti-ga.atis.org/2026/06/30120552/260423-Policy-002-CP-v1-4-3-clean.pdf>
15. <https://docs.aws.amazon.com/privateca/latest/userguide/ca-best-practices.html>
16. <https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md>
17. <https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/manage-certificate-templates>
18. <https://docs.keyfactor.com/ejbca/latest/managing-certificate-profiles>
19. <https://docs.aws.amazon.com/privateca/latest/userguide/template-varieties.html>
20. <https://docs.cloud.google.com/certificate-authority-service/docs/certificate-profile>
21. <https://docs.keyfactor.com/ejbca/latest/approvals>
22. <https://raw.githubusercontent.com/Keyfactor/ejbca-ce/main/modules/ejbca-ejb/src/org/ejbca/core/ejb/approval/ApprovalExecutionSessionBean.java>
23. <https://docs.aws.amazon.com/mpa/latest/userguide/what-is.html>
24. <https://developer.hashicorp.com/vault/docs/enterprise/control-groups>
25. <https://docs.cloud.google.com/certificate-authority-service/docs/policy-controls>
26. <https://learn.microsoft.com/en-us/windows-server/networking/core-network-guide/cncg/server-certs/prepare-the-capolicy-inf-file>
27. <https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/pki-design-considerations>
28. <https://techcommunity.microsoft.com/blog/askds/designing-and-implementing-a-pki-part-ii-implementation-phases-and-certificate-a/397198>
29. <https://developer.hashicorp.com/vault/docs/secrets/pki/considerations>
30. <https://developer.hashicorp.com/vault/docs/enterprise/managed-keys>
31. <https://docs.keyfactor.com/ejbca/latest/crypto-tokens-overview>
32. <https://docs.aws.amazon.com/privateca/latest/userguide/PCACertInstall.html>
33. <https://cdn.atis.org/sti-ga.atis.org/2026/03/31143346/ATIS-1000080.v006.pdf>
34. <https://docs.aws.amazon.com/privateca/latest/userguide/UsingTemplates.html>
35. <https://www.ncsc.gov.uk/collection/in-house-public-key-infrastructure/pki-principles/keep-the-root-ca-offline-and-be-unavailable-for-use>

## 16. Proposed, to confirm at the review

Choices made while writing this, each with what I would do.

| ID | Question | Proposal |
| -- | -------- | -------- |
| O1 | A policy for a project, or for the org only | Both: a root deserves more approvers than an issuing CA, and tiers are projects in the example of an org |
| O2 | The catalog as files in memory, or as rows the operator edits through the API | Files: reviewed and versioned with the deployment, and no rollout conflict |
| O3 | Keep `RegisterIssuer` with `ParentID` | Yes, for a parent of the same scope only |
| O4 | How a provider is limited | By authority type and by org ID, in the configuration of the server; the order of the list is the preference |
| O5 | The development authority | The three rows of 13.2: an org `dev-root` with two projects, and an org `dev` |
| O6 | Revoking the certificate of a CA under the policy | Later, with the same mechanism: it ends a hierarchy, as destroying a key does |
| O7 | Who may create an org | As today: any signed-in user, limited by who may sign in. An operator-only switch if a deployment asks for it |
| O8 | The names of 13.1 | As listed |

## 17. Phases

[PLAN.md](../PLAN.md) has them, 11 to 19, each ending green:

| Phase | Content |
| ----- | ------- |
| 11 | Key providers of the authorities, `GetKeyProviders` |
| 12 | The profile catalog and templates |
| 13 | The signing step: `SignIssuerCertificate`, `DeleteIssuer`, the files in `trustycactl` |
| 14 | Orgs only: the bootstrap and the platform scope go; `make dev-ca`; the plans of each tier |
| 15 | The infrastructure PKI apart: names, layout, `gen_certs.sh`, the stacks. After 14, which ends the use of its CAs as issuers |
| 16 | Ceremonies and the policy |
| 17 | The container suite with two instances |
| 18 | Upstream CAs: `External` issuers and `ImportCrl` (RM-012) |
| 19 | Key providers of an org (RM-013) |

Then the console, in `trustyca-ui` (section 14).
