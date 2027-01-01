# Issuer renewal under one label

Status: accepted 2026-12-24, built in PLAN.md phase 20.

## 1. Why

An issuer is renewed by a new issuer with a new key (DESIGN.md section 5.4).
Profiles name their issuer by label (`issuer_label`), and so do the clients
that send `IssuerLabel`, so the new issuer should take the label of the old
one: nothing else then changes.

Today it cannot. A label is unique in its scope in every status, and no method
changes the label of an issuer. A renewed issuer needs another label, and every
profile and client that names the old one has to change.

**Goals**

- A new issuer takes the label of the one it replaces, in one step, and at no
  moment is the label without an Active issuer.
- The replaced issuer keeps its CRL and OCSP for the certificates it signed.
- An Active issuer is never replaced by accident.
- It works for the three ways an issuer becomes Active: `RegisterIssuer`,
  `ImportIssuer` and `ActivateIssuer`, direct or in a ceremony.

**Not goals**

- A new certificate for the same key. One key has one certificate here
  (`unique_issuer_skid`, and `unique_issuer_spki` for a certificate that
  names the key by another identifier).
- Two Active issuers under one label, or a share of the signatures for each.
- A scheduled or automatic renewal, or a reminder before an issuer expires.
- Bringing an Archived issuer back (section 7).
- Signing the subordinates of a renewed CA again. Theirs stay valid under the
  Archived issuer.

## 2. Approaches

| | Approach | Trade-off |
| - | -------- | --------- |
| **A** | **The request names the issuer it replaces, and both change in one transaction (chosen)** | No gap. One optional field on three requests |
| B | Archive the old issuer, then register the new one under the free label | Smallest change: the index only. Nothing signs under the label between the two calls, and with an offline parent or a ceremony that can be days |
| C | Rename the old issuer when it is archived | Keeps the constraint. Records, events and lists then show a label the issuer never signed under, and the gap of B stays |

B remains possible with A: an Archived issuer no longer holds its label.

## 3. What a label means

In one scope (an org, or one project of it) a label has at most one Active and
at most one Pending issuer, and any number of Archived and Destroyed ones.

| The caller | Gets |
| ---------- | ---- |
| Signs (`SignCertificate`) | The Active issuer. Without one, the refusal is the one of today |
| Reads (`GetIssuer` by label) | The Active issuer, else the Pending one, else the newest of the others |
| Lists (`ListIssuers`) | Every issuer, as today. The ID, the status and the key identifier tell them apart |

The scopes resolve as today: the project first, then the org, and a project
that has the label in any status does not fall back to the org.

## 4. The request

```proto
// ReplaceID is the ID of the Active issuer with the same label, scope and
// type that this one replaces: it is Archived in the same transaction.
// Required when the label has an Active issuer
string ReplaceID
```

The field is added to `RegisterIssuerRequest`, `ImportIssuerRequest` and
`ActivateIssuerRequest`, in `ca.proto` and under the same number in
`backend.proto`. The caller needs nothing new: these methods and the archival
have the same role (Admin) and scope (`ca:write`).

| The label has | Request | Answer |
| ------------- | ------- | ------ |
| No Active issuer | no `ReplaceID` | As today |
| No Active issuer | `ReplaceID` | 409: the issuer to replace is not active |
| An Active issuer | no `ReplaceID` | 409, with the ID of the Active issuer |
| An Active issuer | its ID | Replaced |
| An Active issuer | an ID that is not visible in the scope | 404 |
| An Active issuer | the ID of another issuer of the scope | 409 |
| An Active issuer of another type | its ID | 400: archive it first |
| An Active issuer with the key of the new one | its ID | 409: a renewal needs a new key |

**A Pending issuer** is registered next to the Active one without a
`ReplaceID`, since it replaces nothing yet; one that has it is 400. The
activation names the issuer to replace. A second Pending issuer under a label
is 409 `issuer label is already registered`, as today.

**The key is a new one.** An import, or an activation, whose certificate has the
public key of the replaced issuer is refused. Destroying the replaced issuer
later would destroy the key of the new one too. The keys are compared, not their
identifiers: a certificate can name one key by several (RFC 5280, RFC 7093), and
`UNIQUE (skid)` sees only equal ones.

A renewal with a parent of another tier, start to end:

```text
trustyca ca issuer register --label issuing --type Issuing --cn "Issuing CA 2"
    issuer 102, Pending           101 signs
trustyca ca issuer request 102 --out issuing.csr
    ... the parent tier signs     101 signs
trustyca ca issuer activate 102 --certificate issuing.pem --root root.pem --replace 101
    102 Active, 101 Archived      102 signs, 101 keeps its CRL and OCSP
```

`--replace` is on `register`, `import` and `activate` of both CLIs.

### Settings

The settings (`IssuerConfig`) decide what an issuer may sign: a profile bound
to `*` needs `AllowedProfiles`. A renewal that forgets them would stop those
signatures although the label has an Active issuer.

So a registration or an import **without** a `Config`, under a label that has an
Active issuer, takes the settings of that issuer, for a Pending issuer too. A
request with a `Config` is taken as it is, not merged.

- The copy is written into the request before it is checked, or frozen by a
  ceremony, so approvers see it as the `Config` of the request. Later changes
  to the old issuer do not follow. An old issuer without settings gives an
  empty `Config`.
- The copy is checked as any settings are: an address that the deployment no
  longer allows is 400.
- A copied `AiaURL` or `CrlURL` without `:ISSUER_ID` is 400. It is one fixed
  address, and may be the one of the old issuer: the new certificates would
  then point at the CRL of another key. A request that wants it gives the
  `Config`.
- A fixed `OcspURL` is copied, since an OCSP request names its issuer and one
  responder can serve several. One that has the key identifier of the old issuer
  (`/v1/ocspi/{ikid}`) is 400: that address answers for no other issuer, and the
  addresses in issued certificates cannot be corrected.
- An Active issuer reports the addresses that are not copied as
  `Issuer.UninheritedURLs`, by the one rule of the refusal
  (`pbconv.UninheritedURLs`), so a console asks for the settings before it
  sends the request.

**The CA must be able to load the new issuer.** An issuer whose
`DelegatedOcspProfile` is missing, does not bind to it or is not the profile of a
responder is not loaded, and signs nothing. Before an issuer is replaced, the
profile is resolved in the database and checked as it is when the issuer is loaded
(`CheckResponderProfile`): for a registration and an import with the settings of
the request (400), for an activation with the ones the Pending issuer has (409,
`UpdateIssuer` corrects them). The transaction that replaces the issuer checks it
again (409), before a registration makes its key, and no profile of the org changes
until it ends. An issuer that replaces none is not checked, so its profiles may be
registered after it.

## 5. How it works

**Database.** The constraint becomes a partial unique index under the same name:

```sql
CREATE UNIQUE INDEX unique_issuer_org_project_label
    ON trustyca.issuer (org_id, project_id, label, status)
    NULLS NOT DISTINCT
    WHERE status IN (1, 2, 5); -- Pending, Active, External
```

The base migration is edited in place, as for every schema change so far, so an
existing database is created again. One that must be kept needs the constraint
dropped and this index created, with the signing pods stopped (see Versions); no
row changes.

`FindIssuer` orders its rows (Active, Pending, then the newest) and returns
the first. It names no status, so the partial index does not serve it:
`idx_issuer_org_project_label` does. A new read returns the Active and the Pending issuer of a label, for
the checks. A new statement archives an issuer on the condition that it is
Active; it reports not found otherwise.

**The operation** (`server/service/backend/operation.go`). The table of section
4 is checked in the prepare step, before a key is made. Then, in the
transaction of the operation:

1. the key and the certificate are made, for a registration;
2. the replaced issuer is archived, if it is still Active;
3. the new issuer is inserted, or activated; a violation of the label index is
   409 for the activation too;
4. the ceremony, if there is one, is completed.

The archival comes before step 3 because of the index, and after step 1 so that
its row is not locked while a key provider works. Any failure rolls back all of
it: the old issuer stays Active and a new key is destroyed, as today. Of two
renewals at the same time one wins, and the other is 409.

**Ceremonies.** `ReplaceID` is part of the frozen request, so the approvals
cover it. `CeremonyPreview` gets `ReplaceID` and `ReplaceSha256`, the
certificate of the issuer that will be archived. Copied settings are in the
frozen request too, so `binding.go` does not change. The checks run again at the
execution: when the issuer to replace was archived or replaced since, it is
refused and a new ceremony is needed. A change to the settings of the old issuer
does not matter: the approvers saw the ones the new issuer gets. The key of a
Pending issuer replaces nothing, so its preview has no `ReplaceID`: it names the
issuer that is Active under the label as `ActiveID` and `ActiveSha256`, and the
approvers of the new key see that it is a renewal. The activation still names the
issuer it replaces.

**Registry** (`internal/ca/registry.go`).

- After the commit both issuers are invalidated on the instance. A lookup that
  read the label before the commit and finishes after the invalidation does
  not put the replaced issuer back under the label: an invalidation raises
  the generation of its org, and a lookup keeps the resolution of a label
  only under the generation it read the DB with. Its request ran beside the
  renewal and signs with the issuer it read; the requests after it read the
  label again and sign with the new one. The lookups of other orgs keep what
  they read.
- The built issuers are not guarded so: the request above may build the
  replaced issuer after the invalidation, and it then stays in memory under
  its own ID, for the lookups by ID, by key identifier and by hash, until
  the TTL or an eviction. No label leads to it, and it answers for its
  certificates, as an archived issuer does.
- Another signing instance may sign with the replaced issuer until
  `ca.issuer_cache_ttl` (5 minutes) passes. Such a certificate is valid, and
  its revocation is published, because the issuer still has its CRL.
- Only an Active issuer is cached under its label. A Pending one that is cached
  would refuse signatures on that instance for the same 5 minutes after it
  becomes Active elsewhere.
- `RegisterIssuer` with a parent and `SignIssuerCertificate` have the ID of
  the signing issuer, but resolve it again by its label. With a stale cache the
  first would sign with the replaced issuer, and the second, which compares the
  IDs, would fail with an internal error. They pass the row they read instead.

**Records.** The new issuer has the event it has today, and the old one an
`IssuerUpdated` event, "archived: replaced by issuer <ID>". There is no new
column. The metrics by issuer label count both issuers together.

**Versions.** Signing pods of the version before this one must not run on the new
schema. They look a label up without an order and cache a row of any status, so
beside a Pending or an Archived issuer they may refuse signatures. The schema is
created again for this change, so one release is enough: stop the old signing
pods, change the database, start the new ones. An upgrade without a stop would
need two releases, the lookup first.

## 6. Key labels

The key of the new issuer has the same label in its provider as the old key,
`trustyca/{org}/{project}/{label}`. This service finds a key by the ID in its
URI, never by its label, and `ImportIssuer` checks the scope part only.

- **Google Cloud KMS**: the key ID has a random suffix. No conflict.
- **AWS KMS**: the key is made, but its alias is not, since the alias of the
  label exists. `xpki` logs a warning, and the alias keeps pointing at the old
  key. An operator who works in the AWS console uses the key ID. A provider
  that is confined with `AliasPrefix` needs the alias and does not make the
  key, so a renewal in it fails (RM-019 of ROADMAP.md).
- **PKCS#11**: a label is not unique, and a key is found by its ID. Confirmed
  with SoftHSM.

## 7. Limits

- **There is no way back.** Archived is final, and the certificate of an Archived
  issuer cannot be registered again. A bad renewal is repaired by another one.
  The certificate, its chain and its key are checked before the commit, as
  today; the trust of the clients in a new root is not something the CA can
  check. Distribute a new root before it replaces the old one.
- **A renewed root** adds its trust anchor and keeps the old one.
- **Destroying the replaced issuer** ends its CRL and OCSP. It stays a separate
  step, under the approval policy. Wait until its certificates have expired.

## 8. Tests

- Database: the index per status, for an org-wide and a project issuer; the
  order of `FindIssuer`; the conditional archival; `EXPLAIN` of the lookup.
- Service: every row of the table in section 4 for the three methods; a failure
  after the archival leaves the old issuer Active and destroys the new key; two
  renewals at the same time under the race detector; the copied settings, with a
  profile bound to `*`; a fixed address of each kind, with the OCSP answer for a
  certificate of the new issuer; the key of the old issuer under another
  identifier; a responder profile that does not load, after which the old issuer
  still signs.
- Ceremonies: the preview, and the copied settings in the request; an execution
  after the old issuer was archived (refused), and after its settings changed
  (the approved ones are used).
- Registry: a signature at every step of the renewal; a stale label on a second
  instance, for a certificate and for the certificate of a subordinate CA; a
  lookup that read the label before the renewal and finishes after its
  invalidation, the request after it, and lookups that race the invalidations
  under the race detector.
- Key providers: two keys under one label with `local-kms`, and with SoftHSM
  where it is available.
- Container suite: the renewal of section 4 with an offline parent; OCSP and the
  CRL of the replaced issuer after it.

## 9. Other documents and the console

The change updates DESIGN.md sections 4.2, 5.4 and 12, the codemap, the
generated references and ROADMAP.md. For trustyca-ui: a Renew action on an
Active issuer that fills the form and sends `ReplaceID`, the replaced issuer in
the ceremony view, and lists that expect more than one issuer with a label. The
form starts from `Issuer.CAProfile` and `Issuer.KeySpec`, the profile that
signed the certificate (empty when another tier signed it) and its key. An
imported or activated certificate may have a key that the service does not
generate, such as ECDSA P-521: the issuer then reports
`KeySpecUnsupported`, and the form asks for a key instead of sending one
that is refused.
