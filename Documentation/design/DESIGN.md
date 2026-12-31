# Trusty CA Design

Status: accepted design for v1. Companion documents:
[PLAN.md](../PLAN.md) (execution plan) and
[codemap.md](../codemap.md) (where the code lives).

A change is accepted and being built: [authorities.md](authorities.md)
(2026-12-16) replaced the platform issuers of a configuration file with
authorities that orgs own, tiers that exchange files, a profile catalog and
key providers of the authorities (sections 5 and 6), and adds ceremonies
with approvals. This document describes the service as it runs: each phase
of that design (PLAN.md, 11 to 18) rewrites the sections it changes.

## 1. Scope

Trusty CA is a multi-tenant Certification Authority used as a backend by other
products. These services are built from this repo:

| Service                       | Transport     | Exposure                                                                 | Purpose                                                                                     |
| ----------------------------- | ------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| CA (`pb.CA`)                  | gRPC          | `wfe`, tenants (tokens, API keys); the org is the token's                | issuers, profiles, roots, certificates, revocation, CRLs: the CA API of the tenants          |
| Admin (`privpb.Admin`) | gRPC, REST support lists | `wfe` or separate `admin` listener, operators | cross-org support and explicit-scope CA management |
| Backend (`privpb.Backend`)    | gRPC only     | `backend` network only, service identities over mTLS; the org is named   | every CA method with an explicit org, and the issuer keys: the CA of the service identities  |
| CIS (`pb.CIS`)                | gRPC and REST | HTTPS, authenticated callers of the `wfe`                                | roots, issuer chains, certificate information and status, CRLs                              |
| AIA (binary routes)           | REST only     | internet facing, plain HTTP, no authentication                           | issuer certificates (AIA), CRL Distribution Points, OCSP responder                          |

Out of scope for this repo: Registration Authority (RA) and Validation Authority
(VA). The RA authenticates end users, maps its own tenancy onto CA tenancy,
enforces product policy, and calls `privpb.Backend` on the `backend`
listener over mTLS, naming the org of every request. Tenants that manage
their own CA (the Web UI, the CLI, API keys) call `pb.CA` on the `wfe`
listener with their token, and their requests carry no org; the WFE holds
no issuer key and forwards every call to the backend with the org of the
token (section 2.1).

The access layer (login, users, orgs, projects, memberships, invites, events,
`pb.Auth` and `pb.Orgs`) is part of this repo and is the foundation the CA
features build on. Its model is described in section 3.

## 2. Architecture

```
          internet / tenant network                     backend network
 ┌────────────┐ HTTPS  ┌───────────────────────┐ gRPC/mTLS ┌───────────────────────┐
 │ Users, UI, │──────▶ │ wfe: auth, orgs, ui,  │─────────▶ │ backend:              │
 │ CLI, CTL   │ token  │ cis, ca, admin        │ every CA  │ privpb.Backend        │
 └────────────┘        └───────────┬───────────┘ call, org │                       │
 ┌────────────┐ gRPC/mTLS, privpb.Backend, org named        │                       │
 │ RA (other  │────────────────────┼─────────────────────▶ │                       │
 │ repo)      │                    │                       │                       │
 └────────────┘                    │                       │                       │
 ┌────────────┐ HTTP   ┌───────────┴───────────┐ gRPC/mTLS │                       │
 │ TLS        │──────▶ │ aia: cert, CRL, OCSP  │─────────▶ │                       │
 │ verifiers  │        └───────────┬───────────┘ SignOCSP  └─────┬─────────────┬───┘
 └────────────┘                    │ read (aia, cis)              │ read/write  │ sign
                                   ▼                              ▼             ▼
                     ┌──────────────────────────────────────────────┐ ┌─────────────────┐
                     │ PostgreSQL trustycadb (schema trustyca)      │ │ crypto providers│
                     └──────────────────────────────────────────────┘ │ KMS, PKCS#11,   │
                                                                      │ inmem (dev)     │
                                                                      └─────────────────┘
```

The services are `gserver` services in this binary (`server/service/ca`,
`server/service/backend`, `server/service/cis`, `server/service/aia`) and
are enabled per listener in `etc/dev/trustyca-config.yaml`:

- The private `backend` listener serves `status` and `backend`. Only mapped
  TLS service identities can call Backend. Anonymous probes can reach
  status, health and metrics.
- The `wfe` listener serves `status`, `auth`, `orgs`, `ui`, `cis`, `ca`, `admin`. HTTPS for
  users and API keys; a client certificate is verified when one is given,
  and the development listener maps the admin SPIFFE URI to
  `trustyca-admin`. Public deployments disable this mapping. The CIS is read-only and admits any authenticated caller; the CA
  forwards every call to the backend.
- `aia` listener: `status`, `aia`. Plain HTTP on its own port (8888 in the
  dev configuration), no TLS and no identity mapping: the AIA, CRL and OCSP
  URLs embedded in the certificates are fetched by verifiers that have not
  validated anything yet, so they cannot depend on the TLS listener or on
  its authorization, and the listener serves nothing else.

Signing is done in process with `xpki/authority`, by the `backend` service
only. Private keys live in a `cryptoprov` provider and never leave it.
Tasks (`server/tasks`) run CRL renewal and certificate status maintenance
on a schedule.

### 2.1 Signing plane

The CA runs in one place, the `backend` service, which holds the issuer
keys. Network placement alone is not an authorization boundary: a caller
inside the cluster can use the certificate of a pod. What the split buys
is that only one process holds the rights to use the issuer keys (the KMS
permissions, an HSM PIN, the data protection key of software issuer keys)
and writes the CA tables, that this process parses no input from the
internet (no JWT or DPoP, OAuth callbacks, cookies, JSON gateway or UI),
and that its listener denies by default. Public CAs expose their
management and issuance APIs the same way and keep the issuing systems in
a secure zone (the CA/B Forum Network and Certificate System Security
Requirements).

The CA exposes these APIs by caller:

| API              | Callers                                                     | Org of a request                         | Served by                                       |
| ---------------- | ----------------------------------------------------------- | ---------------------------------------- | ----------------------------------------------- |
| `pb.CA`          | the users and the API keys of an org (the Web UI, the CLI)  | the org of the token; requests carry none | the `ca` service on the `wfe`, a proxy          |
| `privpb.Admin` | operators (`trustycactl`) | explicit scope or cross-org support list | `admin` on the WFE or its own listener |
| `privpb.Backend` | the WFE, the RA, the Admin service, the AIA | `OrgID` of the request                   | the `backend` service on the `backend` listener |

The requests of `privpb.Backend` are copies of the `pb.CA` requests with
`OrgID` as field 1, which the public requests reserve; every other field
keeps its name and number, so the `ca` service converts a public request
by its encoding (`server/service/ca` TestRequests_Counterparts checks the
pairs). `SignOCSP` takes `pb.OCSPRequest` on both: an OCSP request names
its issuer by key hash and carries no tenant.

The `ca` service holds no issuer registry, loads no crypto provider and
reads no CA table. Every method copies the request into its counterpart,
sets `OrgID` to the org of the caller's token (never a value the caller
encoded in field 1), and calls `privpb.Backend` with the caller's context:
in process when the `backend` service runs in the same process (porto
discovery), else over gRPC with the service client `ca` (section 2.2),
whose certificate is the identity of the WFE (`trustyca-peer` in the dev
configuration). Over gRPC the caller's context travels in the
`x-trustyca-context` metadata that `authctx.NewTrustyCtx` adds to every
outgoing call. The backend interceptor accepts a tenant context
from `trustyca-peer`, authorizes it again with `authctx.CheckAccess` for
the `pb.CA` method of the same name (the explicit `OrgID` must be the org
of the token), and runs the method as that caller, so the service checks
(the project, the row's project, the parent of an issuer, the projects a
list or a CRL publish covers) and the actor of the audit events are the
end user's.

Admin reads the four support lists locally. For CA operations it uses the
same requests as Backend and preserves the optional org filter. On a remote
call the `trustyca-admin-proxy` certificate requires a forwarded
`trustyca-admin` identity and a matching Admin RPC and request type. The
operator's user ID drives audit events and ceremony approvals. The signing
pod owns the profile catalog and all CA mutations. RA and AIA act as
themselves. Malformed forwarded contexts fail authentication. A precondition
refusal of a remote backend comes back to the tenant as HTTP 409 conflict
(`shared.Forward`).

What the split does not do: the WFE mints the tokens, so a compromised WFE
can act as any user and drive the backend for any tenant. The backend
bounds that with what it resolves itself: the issuer, the profile and the
tenant come from the DB, the profile limits win over the request, an issuer
that is not Active does not sign, and serial numbers are its own. The
planned least-privilege items (ROADMAP.md) tighten the rest: KMS rights on
the backend's workload identity only, a data protection key for issuer keys
that the WFE does not hold, separate DB roles, name constraints on tenant
issuing CAs, and an allowlist of methods per service role in code.

Every mutation of issuers and profiles runs in the backend, which drops
the entries of its issuer registry at once; another backend instance sees
the change after `ca.issuer_cache_ttl` (section 5.1), and an invalidation
broadcast to every backend instance is planned.

### 2.2 Deployments and service clients

A pod runs the listeners of its role, and the same binary serves every
role:

| Role           | Listeners and services                                         | Holds                                                                                        | Tasks                       |
| -------------- | -------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | --------------------------- |
| web            | `wfe`: `status`, `auth`, `orgs`, `ui`, `cis`, `ca`, `admin`              | the token signing key; no key provider of the authorities, no write to the CA tables          | `cert_status`               |
| signing        | `backend`: `status`, `backend`                         | the key providers of the authorities and the issuer registry                                  | `crl_renewal`, `cert_status`, `key_provider_check` |
| AIA            | `aia`: `status`, `aia`                                          | nothing but its client certificate                                                           | none                        |
| all-in-one     | the three listeners                                            | everything; the CA calls and OCSP stay in process                                            | all                         |

The exposure differs per deployment, not the topology. When an RA is the
front end, the `wfe` is an internal dashboard and the RA calls
`privpb.Backend` on the `backend`; in a multi-tenant deployment the `wfe`
is public and tenants manage their CA through it. The `aia` is always public and the `backend`
never is.

A process that calls another one names a service client in `clients`
(`client.Config`, `client.NewFactory`): a client has a name, the
certificate it presents (`client_tls`) and the URLs of the listeners it
dials, by listener name (`server_url`). A service dials with its own
client, so that one process can hold several identities: `ca` (the WFE to
the `backend`), `admin` (operator CA calls) and `aia` (the AIA to the `backend`, `SignOCSP` only). In
production the client certificates and the roles they map to come from the
deployment (a Kubernetes CA issues the pod certificates); the dev
configuration reuses `trustyca_peer` for the WFE.

## 3. Tenancy, membership and authorization

### 3.1 Terminology and decision

An **Organization** is the tenant and administrative boundary. A **Project**
owns a collection of resources governed by a common access policy. Every
resource that is not org-wide belongs to exactly one project, and every
project belongs to exactly one org. A _Team_ (a group of users receiving
grants) is not modeled in v1.

Every tenant table carries two columns:

| Column       | Meaning                                                                            |
| ------------ | ---------------------------------------------------------------------------------- |
| `org_id`     | tenant. `NOT NULL` on the CA tables: every issuer, profile, trust anchor, certificate, revocation and CRL belongs to an org. |
| `project_id` | `NULL` means org scope; otherwise the owning project.                              |

`NULL` is the marker of the org scope because `xdb.ID` maps a zero ID to SQL
`NULL` in both directions, so Go code never special-cases a sentinel. There
is no scope above an org: a query of the CA tables names its org or, for
the support lists and the tasks of the service, every org (`AllOrgs`), and
a lookup by label or a count without an org is an error
(`query.ErrOrgRequired`) before it reaches the database. Unique keys that
include tenancy columns are declared `UNIQUE NULLS NOT DISTINCT` (PostgreSQL
15+) so a label is unique within its scope (of an issuer: among the issuers
that wait or sign, section 5.4). `membership` and `invite` carry a
composite foreign key `(org_id, project_id) REFERENCES project (org_id, id)`,
which guarantees at the database level that a project grant always points at
a project of the same org. CA data-plane tables have no FK to `org` or
`project`: certificates, revocations and issuers are audit records and must
survive tenant deactivation (orgs and projects are soft-deleted via `status`).

Why two levels and not one: a single `org_id` forces the RA to flatten
Org+Project into one CA org, which loses shared issuers across projects,
per-project grants, quotas and audit, and makes adding the column later an
expensive online migration on the `certificate` table. Why not deeper: the
enterprise hierarchies we target (org → team/account/namespace) are two
levels; unbounded depth complicates every query.

### 3.2 Roles and the role hierarchy

A membership is an explicit grant `(org_id, project_id nullable, user_id, role)`.
Roles are `Viewer`, `User`, `Support`, `Billing`, `Security`, `Admin`, `Owner`
for people and `APIKey` for machine identities. Roles are never compared
numerically. Each method declares the **minimum roles** that may call it with
`(es.api.allowed_roles)`, and a caller passes when one of its roles at the
request scope can assume one of them. The hierarchy is
`authctx.CanAssumeRoles`:

| Caller role | May assume                                             |
| ----------- | ------------------------------------------------------ |
| Owner       | Owner, Admin, Security, Support, Billing, User, Viewer |
| Admin       | Admin, Security, Support, Billing, User, Viewer        |
| Security    | Security, User, Viewer                                 |
| Support     | Support, User, Viewer                                  |
| Billing     | Billing, User, Viewer                                  |
| User        | User, Viewer                                           |
| Viewer      | Viewer                                                 |
| APIKey      | APIKey                                                 |

With `allowed_roles = "User,APIKey"` a Viewer is denied, a Security member is
allowed because Security may assume User, and an API key is allowed subject to
its scopes (section 3.5). `APIKey` is never assumed by a person's role, so a
method that lists `APIKey` opts in to machine access explicitly.

Roles at a scope are the union of the caller's grants that apply there
(`Grants.Roles`):

- org scope (no `ProjectID` in the request): the org-wide grant, or the derived
  Viewer of section 3.3;
- project scope: the org-wide grant plus the explicit grant in that project.

`Grants.HighestRole(projectID, allowedRoles)` returns the caller's role that
satisfies the method, or `None`. Grants are additive and independent: a project
grant never reduces the org-wide role, removing one grant never touches the
other, and a project Admin never becomes an org Admin because project roles
are not consulted at org scope. `Owner` and `Billing` cannot be granted per
project (`authctx.ProjectRoles`).

Examples from the spec, as implemented in `authctx.Grants`:

| User | Org grant | Project 201 grant | Effective                                                   |
| ---- | --------- | ----------------- | ----------------------------------------------------------- |
| 300  | User      | Admin             | 201: Admin; other projects: User; org scope: User           |
| 301  | none      | Admin             | 201: Admin; other projects: none; org scope: derived Viewer |
| 302  | Admin     | Viewer            | 201 keeps Admin from the org-wide grant                     |
| 303  | Viewer    | none              | Viewer in every current and future project                  |

### 3.3 Derived org Viewer

A user with project grants and no org-wide grant is classified as a derived
org Viewer. It is computed, never stored: `Grants.ResolvedOrgRole()` returns
`Viewer` with `RoleSource_Project`, and `Grants.Roles(0)` contains only
`Viewer`. That allows the org to appear in the selector, be selected, its
summary read and its projects listed; `ListProjects` returns only the granted
projects and `ListEvents` the org-wide events and those of the granted
projects (`Grants.CanListAllProjects` is false without an org-wide role).
Unlike an explicit org Viewer, the derived Viewer is not inherited by other
projects. When the last project grant is removed the derived access
disappears within the cache bound.

### 3.4 Tokens and org selection

A login names its identity provider, or an email address alone. For an
address the server chooses the provider: the one configured for the address
or its domain, else the one that receives the mail of the domain by its MX
records (Google). Only an address that may start a login is resolved: one
of `auth.allowed_domains`, a `trustyca-admin` of the listener, a user or an
invitee. This admission is not the access check, which follows. It is read
for every login by email and is not remembered, so it ends on every instance
at once when nothing admits the address any more. An instance remembers a
refusal for 30 seconds, and forgets it when it creates the invitation, the
user or a grant of the address; a database that cannot answer is unavailable
(HTTP 503), never a refusal, and is not remembered.

Login (`/v1/auth/callback`) accepts pending invitations and selects the first
accessible org. Without grants the session carries no org claims. The user
can create an org explicitly, select it and create a project. With
`auth.require_invitations` enabled, each login requires membership or a
pending invitation for the verified email, except for the listener's
`trustyca-admin` email mapping for that login method. A restricted login
must have a grant after invitation acceptance to receive a token.
`Auth.SelectOrg(OrgID)` verifies an active
org-wide or project grant and issues a new token; it is the only tenant
request that carries `OrgID`.

The Web UI may keep the token in an HttpOnly cookie instead (a login with
`response_type=cookie`): every call then carries the readable CSRF cookie in
`X-CSRF-Token`, or the cookie is ignored. Such a session never receives the
token: it switches the org with `POST /v1/auth/org`, which runs the check of
`SelectOrg` and replaces the cookies. `Auth.RevokeToken` revokes the token
of the caller in the cache every instance reads (at once on the instance
that revoked it, within minutes on the others), and `DELETE
/pb.Auth/RevokeToken` also removes the cookies. The `local` identity provider
(`local+<user>@<domain>`, no external IdP) exists only on a local instance
(`service.environment: local` in `service.cluster: local`).

Token claims:

| Claim             | Meaning                                                                                         |
| ----------------- | ----------------------------------------------------------------------------------------------- |
| `sub`             | user ID, or the API key ID                                                                      |
| `org`             | selected org (the identity mapper's tenant claim)                                               |
| `org_role`        | resolved role for display: the explicit org-wide role, `Viewer` when derived, `APIKey` for keys |
| `org_role_source` | `direct` or `project`                                                                           |
| `scope`           | scopes granted to an API key or a scoped user token; absent on regular user tokens              |
| `project`         | the project an API key is restricted to; absent for org-wide keys                               |

The token carries neither all memberships nor project roles; discovery is an
API responsibility (`Orgs.GetUserOrgs`, `Orgs.GetUserMemberships`,
`Auth.GetCallerScope`). Authorization never trusts `org_role` for people:
roles are always resolved from the grants in the database. For API keys
`org_role`, `scope` and `project` are authoritative because the key has no
membership rows.

### 3.5 Runtime authorization

Two method options drive `authctx.CheckAccess`, which runs in the gRPC
interceptor and the REST handlers:

| Option                   | Applies to                                       | Meaning                                                         |
| ------------------------ | ------------------------------------------------ | --------------------------------------------------------------- |
| `(es.api.allowed_roles)` | every caller                                     | minimum roles at the request scope, judged with `CanAssumeRole` |
| `(es.api.scopes)`        | `APIKey` callers and tokens with a `scope` claim | scopes the token must hold, all of them                         |

Methods without `allowed_roles` need an authenticated caller only. Scopes are
declared only on methods that list `APIKey`; `CreateAPIKey`, for example, has
`allowed_roles = "Admin"` and no scopes because keys cannot mint keys. The
scopes are `org:read`, `project:read`, `ca:read`, `ca:write`, `certs:read`,
`certs:issue`, `certs:revoke`; a key may hold `<area>:*` or `*`
(`authctx.HasScope`). A key created without scopes gets `org:read`,
`project:read`, `ca:read`.

`CheckAccess` proceeds as follows:

1. The WFE restricts Admin to `trustyca-admin`. Backend requires a mapped
   service certificate. Status allows anonymous probes, and `/pb.Auth/*` (login, `SelectOrg`, `RevokeToken`, discovery) is
   gated by the server's identity configuration, not by roles.
2. Service identities (`trustyca-ra`, `trustyca-aia`, ...) bypass grants: they
   pass tenant scope explicitly and authorized the end user themselves. They
   use mTLS on the backend listener. The development `wfe` also
   maps the admin certificate described in section 2.1. The backend interceptor acts as the identity the listener
   authenticated, except for a call of the WFE (`trustyca-peer`) that
   forwards its caller's context (`x-trustyca-context`): that context is
   authorized again for the same `pb.CA` method and the call runs as the
   end user (section 2.1). The Admin service forwards an operator under
   its own mTLS identity as described there.
3. The org comes from the token; an explicit `OrgID` in a request must match
   it. `ProjectID` (the `ProjectRequester` interface) selects project scope,
   and the project must belong to the org and be active.
4. User tokens: `Authorizer.CheckRole(org, project, user, allowedRoles...)`
   loads the caller's grants (cached per user for 3 minutes, invalidated after
   every membership mutation) and requires `HighestRole` at the request scope
   to be a role. A token with a `scope` claim must additionally hold the
   method's scopes.
5. API keys: the method must list `APIKey`, a project scoped key may act only
   in its project (a request without `ProjectID` defaults to it), and the key
   must hold every scope of the method. A row resolved by the service (a
   certificate by ID, for example) is authorized against its own project: a
   project scoped key reads an org-wide row as the derived org Viewer and may
   not change it.

The service layer adds the checks the interceptor cannot express: resource
ownership (a project resolved by alias is authorized after resolution with
`CheckRole(..., Viewer)`), collection filtering (`ListProjects` returns granted
projects and `ListEvents` the events of the granted projects unless the
caller has an org-wide role), and grantability
(section 3.6). Cross-org project IDs, inactive projects and unknown projects
are all reported as not found so existence is not leaked.

`Auth.GetAllowedMethods` lists the methods the caller may call at org scope,
grouped by service; `Auth.GetCallerScope` returns the resolved org role,
explicit project roles, token scopes and, per method, the required roles and
scopes with the verdict at org scope. Both are read-only views of the same
rules and back the CLI commands `auth allowed` and `auth scope`.

### 3.6 Membership administration

- `AddMember` creates an org-wide or project grant, or an invite at the same
  scope when the user does not exist yet. The caller must be allowed to grant
  the role at that scope (`Grants.CanGrantOrgRole`, `CanGrantProjectRole`): an
  Owner may grant anything org-wide; an org Admin grants any org role except
  Owner; an Admin at the project, inherited or explicit, grants project roles.
- `ChangeMemberRole` and `DeleteMember` act on the grant at the requested scope
  only and require the caller to be allowed to grant both the current and the
  new role there. The last org Owner cannot be removed or demoted.
- `DeleteInvite`, and `AddMember` for an address that has a pending invite at
  the scope, which the new one replaces, take the role of that invite away: the
  caller must be allowed to grant it, so an Admin neither withdraws nor lowers
  the invite of an Owner. The statement that changes the invite has the roles
  as its condition, so an invite that becomes the one of an Owner beside the
  call stays too. An expired invite grants nothing and is anyone's to
  replace.
- Invites carry `expires_at` (14 days by default); expired invites are skipped
  at login and rejected on acceptance. Acceptance creates the explicit grant at
  the invite's scope and deletes the invite. No synthetic org grant is created.
- Every mutation invalidates the affected user's cached grants and records an
  `event` row (`OrgMemberAdded`, `ProjectMemberRoleChanged`, ...).

### 3.7 RA mapping

| RA concept                                  | CA concept                                                                 |
| ------------------------------------------- | -------------------------------------------------------------------------- |
| tenant / enterprise                         | `org`                                                                      |
| team, cloud account, namespace, environment | `project` (alias is client chosen, e.g. the account ID)                    |
| end-user identity and product roles         | RA responsibility; `privpb.Backend` sees `OrgID`, `ProjectID` and the RA's mTLS role |

### 3.8 API keys

An API key is a machine identity owned by an org, optionally restricted to one
project. It has no user and no membership rows; its access is the `APIKey`
role plus the scopes stored with it.

- Table `apikey`: `(org_id, project_id nullable, key, secret, label, scopes[],
status, expires_at, used_at, used_count)`, composite FK
  `(org_id, project_id) -> project (org_id, id)` and an index on
  `(org_id, project_id)`. The DB layer is plain CRUD (`RegisterAPIKey`,
  `GetAPIKey`, `ListAPIKeys`, `UseAPIKey`, `DeleteAPIKey`).
- `Orgs.CreateAPIKey` (`allowed_roles = "Admin"`) validates the label, scopes
  (`authctx.IsKnownScope`), project and expiry (90 days by default), stores the
  secret protected with the server's data protection key and returns the clear
  secret once. The public key is `sk_<OrgID>_<protectedKeyID>`.
  `ListAPIKeys` never returns secrets; `DeleteAPIKey` removes the key.
  `CreateAPIKey` and `DeleteAPIKey` record `APIKeyCreated` and
  `APIKeyDeleted` events.
- `Auth.AuthenticateAPIKey` accepts the key and an HMAC-SHA256 signature of
  the method and timestamp under the secret, checks expiry and status and
  issues a one hour token with `org`, `org_role = APIKey`, `scope` and
  `project` claims (`APIKeyLogin` event). Usage (`used_at`, `used_count`) is
  bumped for a login that is accepted, never for a key that is refused. From
  there the key is an ordinary bearer token and section 3.5 applies.
- CLI: `api-key create|list|delete`.

## 4. Domain model

Schema: `sql/trustycadb/migrations/1_tables.up.sql`. IDs are flake IDs from
`xdb.IDGenerator`. All timestamps are `TIMESTAMP(3) WITH TIME ZONE`.

### 4.1 Access layer

| Table                | Purpose                                                                                                  |
| -------------------- | -------------------------------------------------------------------------------------------------------- |
| `org`                | tenant; soft-deleted via `status`; `(name, id)` index for the list by name                                                                        |
| `project`            | `(org_id, alias)` unique, `(org_id, id)` unique for composite FKs; soft-deleted via `status`; `(name, id)` index for the support list across orgs             |
| `membership`         | grant `(org_id, project_id NULL, user_id, role)`, `UNIQUE NULLS NOT DISTINCT`, composite FK to `project` |
| `invite`             | `(org_id, project_id NULL, email, role, expires_at)`, same keys as membership                            |
| `vw_membership_info` | membership joined with org, project and user names for listing                                           |
| `event`              | audit trail with nullable `org_id` and `project_id`                                                      |

### 4.2 `issuer`

One row per CA certificate that the service can sign with, or is about to be
able to sign with.

| Column group   | Columns                                                                                               | Notes                                                                                                  |
| -------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| tenancy        | `org_id, project_id, label`                                                                           | partial `UNIQUE NULLS NOT DISTINCT (org_id, project_id, label, status)` for `Pending`, `Active` and `External`: one of each for a label of a scope (section 5.4) |
| classification | `type` (`pb.AuthorityType`), `status` (`pb.IssuerStatus`), `parent_id`                                | `parent_id` points at the signing issuer inside this CA, `NULL` for roots and externally signed        |
| certificate    | `skid, ikid, serial_number, subject, issuer, sha256, not_before, not_after, pem, chain_pem, root_pem` | `UNIQUE (skid)` for the issuers that have a key: one key, one active certificate; renewal means key rotation. `UNIQUE (org_id, skid)` for the `External` rows |
| pending        | `csr_pem`                                                                                             | set while `status = Pending`                                                                           |
| key            | `key_provider, key_provider_id, key_id, key_protected`                                                | name of the key provider, its row when it is one of the org (section 5.3), and key ID; `key_protected` is dataprotection-wrapped PEM for software keys only |
| runtime        | `config` JSONB (`pb.IssuerConfig`), `crl_number`, `crl_sign`, `ca_profile`                                          | AIA/CDP/OCSP URL templates, CRL and OCSP timings, allowed profiles; `crl_sign` is set with the certificate: it has the cRLSign key usage (section 8); `ca_profile` is the label of the CA profile that signed the certificate of a root, or of an issuer that a parent of its scope signed, and empty for a certificate signed elsewhere (an activation, an import, an upstream CA): `Issuer.CAProfile`, which a renewal starts from with `Issuer.KeySpec`, the key read from the certificate or from the CSR. The key is reported as it is: a certificate signed elsewhere may have one that the service does not generate (ECDSA P-521), and `Issuer.KeySpecUnsupported` says so, by the list that checks a registration (`pbconv.KeySizes`) |

Lifecycle: `Pending -> Active -> Archived -> Destroyed`. Archived issuers do
not sign new certificates but keep producing CRLs and OCSP. Destroyed issuers
had their key removed from the provider, unless the provider removes no keys
(section 5.3); the last CRL stays published until `next_update`.

`External` is outside that lifecycle: the certificate of a CA above an
issuer of the org whose key is in another tier, with no key columns. An
activation or an import adds it, it signs nothing, and its CRL is imported
([authorities.md](authorities.md) section 9).

The key identifier of an issuer (`skid`) names it for every org: in the
AIA routes, as the IKID of its certificates and in OCSP. It is the subject
key identifier of the certificate, which must be derived from the key: the
CA derives it for the certificates it signs, and `ImportIssuer` and
`ActivateIssuer` refuse a certificate another party signed with an
identifier of its choice.

### 4.3 `root_certificate`

Trust anchors published by CIS: `org_id, skid, subject, sha256, trust, pem, validity`.
Roots created by `RegisterIssuer(Type=Root)` or imported are inserted in
the transaction of the issuer row, so a root issuer never exists without
its anchor; external anchors are added with `RegisterRoot`.

### 4.4 `certificate_profile`

`org_id, project_id, label, issuer_label, status, config JSONB, timestamps`,
`UNIQUE NULLS NOT DISTINCT (org_id, project_id, label)`. `config` is
`pb.CertProfile`, which has the same shape as the YAML `profiles:` entries of
an `xpki` CA configuration, so a YAML profile can be imported without
translation. Validation reuses `xpki/authority.CertProfile.Validate`. The
copy of a template of the profile catalog (section 6) keeps the name of the
template in `config` (`Template`): the catalog is not in the database, so
there is nothing for a column to refer to.

### 4.5 `certificate`

Immutable issuance record plus mutable `label`, `metadata`, `locations`,
`status` (`pb.CertificateStatus`). Indexes:

| Index                             | Query                                                                 |
| --------------------------------- | --------------------------------------------------------------------- |
| `UNIQUE (ikid, serial_number)`    | OCSP, CRL, `GetCertificate(IssuerSerial)`                             |
| `UNIQUE (sha256)`                 | dedupe, lookup by thumbprint                                          |
| `(org_id, id DESC)`               | `ListCertificates` of an org, newest first, keyset cursor on `id`     |
| `(org_id, project_id, id DESC)`   | `ListCertificates` of a project                                       |
| `(org_id, project_id, not_after)` | expiring certificates per tenant                                      |
| `(org_id, project_id, status, not_after)` | the counts of the tenant summary (`GetSummary`): by status, and the Active certificates expiring within a period, as index-only scans |
| `(not_after)`                     | the `cert_status` task: expiry and retention, all orgs                |
| `(org_id, ikid, id DESC)`         | list per issuer; the org leads, since an issuer belongs to one org    |
| `(skid)`                          | lookup by subject key                                                 |

Every tenant path is bounded by the rows of the tenant through these
indexes, and the lists page by keyset cursor. The 10M-row load test
([perf/load-certificates.md](../perf/load-certificates.md)) confirmed the
plans and added the two org-led list indexes: without them the planner
walked the primary key backwards for the rows of a small org (the whole
table) and mis-planned the list by issuer. Partitioning is not needed at
this volume: a path to `PARTITION BY HASH (org_id)` exists because every
unique key can carry `org_id`, and stays an open item for a tenant beyond
roughly 100M rows. A retention task removes certificates expired for longer
than a configurable period; CRLs only need revoked and unexpired entries.

### 4.6 `revoked`

`certificate_id (FK, cascade), ikid, serial_number, not_after, revoked_at, reason, reason_text`
with `UNIQUE (certificate_id)`. `ikid`, `serial_number`, `not_after` are
denormalized so a CRL is produced with one index range scan on
`(ikid, not_after)` with `not_after > now()`. Revocation also sets
`certificate.status = Revoked` in the same transaction.

### 4.7 `crl`

Current CRL per issuer, `UNIQUE (ikid)`, replaced on every publish together
with `issuer.crl_number = crl_number + 1` in one transaction. `locations`
records where the CRL was uploaded when external publishing is enabled.

`last_crl` (`ikid`, `crl_number`, `this_update`, `pem_sha256`,
`created_at`, `updated_at`, primary key `ikid`) keeps the number, the time
and the digest of the last CRL imported for an upstream CA
([authorities.md](authorities.md) section 9).
The `crl` row goes with the last issuer row of that CA and this one stays,
so an older CRL is refused when an org comes under the CA again, and so is
an issuer with the key of that CA, whose CRL would start again. It has no
`org_id`: the deployment has one CRL for a key identifier.

### 4.8 `ca_policy`, `ceremony`, `ceremony_approval`

The approval policy and the ceremonies of section 5.5.

`ca_policy`: `org_id, project_id (nullable: the policy of the org), approvals,
ceremony_ttl` with `UNIQUE NULLS NOT DISTINCT (org_id, project_id)` and the
composite key to `project`. A scope without a row has the default: one
approval, seven days.

`ceremony`: one operation on an authority with its record: `org_id,
project_id, type, status, label, description, request, digest, preview,
required, requested_by, requester, ref_id, error, expires_at, locked_until,
executed_at, executed_by`. `request` is `BYTEA` and contains the
versioned input digest and deterministic scoped protobuf described in
[authorities.md section 5.2](authorities.md#52-a-ceremony). The `digest`
column covers all stored request bytes. `preview` is the JSON of what a reviewer compares.
`required` is the number of approvals of the policy when the ceremony was
created. `locked_until` is the lease of an execution that runs. `Expired`
is never stored: it is the status of a row that waits (`Pending`,
`Approved`, `Failed`) past `expires_at`. The lists read `(org_id, id DESC)`
and `(org_id, project_id, id DESC)`. A ceremony is a record, like a
certificate: it has no key to `org` or `project` and no delete.

`ceremony_approval`: `ceremony_id, org_id, principal, email, decision,
comment, digest` with `UNIQUE (ceremony_id, principal)`: a person decides
once, and a row is never changed. `principal` is who approved by identity
(`user:<id>`), `digest` what they were shown.

## 5. Issuers and key management

### 5.1 Issuers belong to orgs

A deployment starts with no issuer, no profile and no trust anchor, and the
configuration names none: the first issuer is the root an org registers.
Every issuer is created through `pb.CA` (or `privpb.Backend`), lives in the
database with the org that owns it, and keeps its key in a key provider of
the authorities (section 5.3). An authority is the hierarchy of an org: a
root, an L1 CA that signs CA certificates only, and the issuing CAs
([authorities.md](authorities.md) section 3). Its tiers are scopes that
share no key: projects of one org, several orgs, another instance of the
service that has no network, or `xpkitui` with an HSM. A CA whose parent is
in another scope gets its certificate with files (section 5.2); the service
has no "platform" issuer that signs for every org, and the infrastructure
PKI of the service itself (the certificates of its listeners, Redis and
PostgreSQL) is no issuer of the service.

Onboarding an org is what its Admin does with the API
([authorities.md](authorities.md) section 8): the key providers the org may
use (`GetKeyProviders`), the profiles copied from the catalog
(`RegisterProfile` with `Template`, section 6), the root (`RegisterIssuer`
of the type `Root`) or a `Pending` issuer whose request another tier signs,
and the profiles of the certificates the issuing CA signs. `make dev-ca`
does it for a development instance, with the root and the L1 CA in the
projects of one org and the issuing CA in another
(`etc/dev/ceremony/README.md`).

The URL templates of an issuer (`IssuerConfig`) name the issuer as
`${ISSUER_ID}` or `:ISSUER_ID`, and the deployment says which templates it
offers and accepts (section 5.6).

The CA does not keep one `authority.Authority`: that registry is keyed by
label, and the labels of different orgs, and of different projects of one
org, collide. The issuer registry of `internal/ca` resolves the issuer and
the profile of every request in the scope of the request (section 6) and
keeps the built `authority.Issuer` per issuer row ID, which is unique across
orgs, in a cache bounded by size and by `ca.issuer_cache_ttl`; the
resolutions of a scope and label are cached under the requested scope. The
registry lives in the `backend` service (section 2.1), where every
issuer and profile mutation runs and invalidates its entries at once; one
made by another backend instance is visible after the TTL. Profiles are registered on the
issuer under a versioned name (the profile row ID and its `updated_at`), so
one issuer serves the profiles of several scopes with equal labels, and a
replaced profile is picked up without rebuilding the issuer. The profile of
the delegated OCSP responder is the exception: the issuer is built with it
and issues the certificate of its responder with it on its own, so a change
of that profile has the issuers in memory that name it as their responder
built again on the instance that made the change, by their next request;
another instance keeps the former definition until the TTL.

#### Decision: an issuer registry, not an authority per org

The single `authority.Authority` of the stand-alone CA was kept as long as
the service had no tenants. Two multi-tenant shapes were weighed:

| Option                                                                                     | Pros                                                       | Cons                                                                                                                                                          |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A: one `Authority`, issuers registered as `{org}_{label}`, every issuer loaded at startup | lookups are a map read; issuers are warm                    | startup loads and holds every tenant key; one typo in the prefix crosses a tenant boundary; no project scope; a broken tenant issuer fails the start          |
| B: an `Authority` per org, created on demand and kept in an LRU                            | explicit boundaries; only the orgs in use are in memory     | still keyed by label, so project-scoped issuers and profiles of one org collide; cannot apply project shadowing; cold orgs pay a full load                    |

The registry is option B at the granularity the data model has: the cache
key is the issuer row, the resolution follows the `(org, project, label)`
scopes of the DB, and the `authority.Issuer` is the signing object only.
The measurements of PLAN.md (phase 2a) show the warm resolution costs
about 0.3 µs against a software ECDSA P-256 signature of about 190 µs, and a
cold issuer costs the DB lookups plus about 0.2 ms of construction once per
TTL.

### 5.2 Creating a tenant issuer

| Shape                | Request                                                             | Result                                                                                                                                                                                            |
| -------------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Self-signed root     | `Type = Root`, no `ParentID`, `Profile` = a CA profile with `is_ca` | `Active`, root inserted in `root_certificate`                                                                                                                                                     |
| Signed inside the CA | `ParentID` set, `Type != Root`                                      | parent must be an Active issuer of the org, visible from the scope of the new issuer (org-wide, or of the same project); the CA profile is resolved in the scope of the parent (section 6). A parent in another project, another org or another instance signs the request of a `Pending` issuer instead (below). The chain of the parent must leave room for a subordinate CA with the profile's `max_path_len` (RFC 5280 pathLenConstraint): an issuing CA with path length zero signs no subordinate. A `Root` with a `ParentID` is refused: only a self-signed certificate is a trust anchor. |
| Externally signed    | no `ParentID`, `Type != Root`                                       | key generated, `Pending` with `Csr`, its digest `CsrSha256` and the key identifier of the key as `skid`; `ActivateIssuer` uploads the certificate and chain, which must be for that key and verify to the given root                             |

The key is made last. `RegisterIssuer` first checks the request, the scope,
the label, the settings, the key provider, the parent and the CA profile,
and then builds what it would make without a key: the certificate of a root
or of an issuer signed inside the CA, the certificate request of an
externally signed one, and the row it would store for either. A `SAN` entry
that does not parse, an extension without a value, one that does not encode
or that the CA profile does not allow, a name or a key algorithm that the CA
profile refuses, and a subject or settings that the row does not hold (a
subject without a value or longer than the row takes, a NUL character) are
answered as an invalid argument there, before anything is written and
before the key provider is asked for a key. After the key, a registration
still fails on the provider and what it says of the key, on the signature, on
a label or a key that another issuer took meanwhile, and on the commit. The
key that was made is destroyed, best effort, when the transaction is known to
be rolled back. It is kept when the commit itself failed and its outcome is
not known: the issuer may be registered, and its key cannot be made again
(section 5.3).

`ImportIssuer` covers bring-your-own-CA: certificate plus either a provider
key URI (`pkcs11:` form, as the providers export it) or a PEM key that is
stored wrapped by the `dataprotection.Provider`; the key must match the
certificate and the chain must verify to the given or the self-signed root.
The orgs share the key providers, so an org imports a provider key of its own
scope only: the label the provider has for the key starts with
`trustyca/{org_id}/{project_id}/` (section 5.3), where the project is `0` for an
org-wide issuer, and the provider admits the org and takes the authority type
of the issuer. Whoever makes the key in the HSM or KMS gives it that label. A
key of another scope, or in a provider that is not the org's, is answered as
one that does not exist. The row gets the reference that the provider reports
for the key and not the URI of the caller, which can name the key by an alias
or by a name that comes to give another key (section 5.3).

The `chain_pem` of an issuer holds the CA certificates between the issuer
and its root, never the root itself; `root_pem` holds the root, and a
self-signed issuer is its own root. Stored PEM has no trailing newline.

#### The signing step between tiers

The request of a `Pending` issuer is signed where the key of its parent
is: another project, another org, another instance of the service, or an
offline tool. Inside the service that is `SignIssuerCertificate`
([authorities.md](authorities.md) section 4.2): an `Admin` of the scope of
an `Active` issuer names the issuer by its ID, a CA profile bound to it and
the PKCS#10 request, and gets the certificate, the CA certificates between
it and the root, and the root: the three values `ActivateIssuer` takes. The
method makes no key and no issuer, so the two tiers share no row and no
`ParentID`.

- The profile is resolved in the scope of the signing issuer and must be a
  CA profile; the chain of the signing issuer must leave room for a
  subordinate with its path length, as for `ParentID`.
- The request is one PEM request, signed by its own key. `RequestSha256`,
  optional, is the SHA-256 of its DER as the people of the subordinate tier
  read it out (`CsrSha256` of their `Pending` issuer); a request with
  another digest is refused. Separators and upper case are accepted.
- A request without a subject, with the subject of the signing issuer (a
  self-issued certificate is not counted in a path length) or with the key
  of the signing issuer is refused.
- The subject and the names come from the request, within what the profile
  allows; the key usages and the path length are those of the profile,
  whatever the request asks for. `NotAfter` shortens the validity of the
  profile and never extends it, and a certificate never outlives the
  issuer that signs it.
- The certificate the signing issuer would sign is built without a
  signature first, and the row and the issue event that would be stored for
  it are validated as the database validates them: a request that is refused
  then, as one whose subject the profile does not take or the row does not
  hold, is refused before a signature, for a direct call and for a ceremony,
  at its creation and at its execution. The check runs once more in the
  transaction of the signature, and the signing issuer signs the validity of
  that check.
- The certificate and its issue event are one transaction in the scope of
  the signing issuer: it is listed there, and `RevokeCertificate` puts it on
  the CRL of the signing issuer.

`SignCertificate` signs end-entity certificates only: it refuses a CA
profile, so a `User` or an API key with `certs:issue` never signs a CA
certificate.

`DeleteIssuer` removes a `Pending` issuer whose request is given up. The
row goes first, with the status as a condition of the statement, so an
issuer activated in the meantime is kept; then the key is destroyed in its
provider, and the label is free again. A key the provider does not destroy
is logged and named in the `IssuerDeleted` event; the row is not brought
back. An issuer that was ever `Active` is never deleted: it is archived,
then destroyed.

### 5.5 Approvals and ceremonies

The operations that make, import, activate or destroy an authority, the
signing step and the policy itself are under an approval policy
([authorities.md](authorities.md) section 5). A policy belongs to an org,
and a project may have its own: `Approvals`, how many different people
approve, the one who asks included, and `CeremonyTTL`. The default is one
approval, and then `RegisterIssuer`, `ImportIssuer`, `ActivateIssuer`,
`UpdateIssuer` to `Destroyed`, `SignIssuerCertificate` and `SetPolicy` run
as direct calls. Where the policy in force asks for two or more, a direct
call is refused as a precondition for every caller, the RA and the operator
included, and the operation is a ceremony:

| Step | Method | Role at the scope |
| ---- | ------ | ----------------- |
| Ask: the request is checked as the direct call checks it, frozen and given a digest; the preview shows what would be signed | `CreateCeremony` | `Admin` |
| Approve, by the digest that was shown, or reject | `ApproveCeremony`, `RejectCeremony` | `Security` |
| Run the frozen request | `ExecuteCeremony` | `Admin` |
| Give up | `CancelCeremony` | `Admin` |
| Read | `GetCeremony`, `ListCeremonies`, `GetPolicy` | `Viewer` |
| Change the policy | `SetPolicy` | `Owner` |

- The scope of a ceremony is the scope of the issuer its operation makes,
  acts on or signs with; the policy of that scope applies and the roles are
  checked there. The operation inside is checked with its own roles when
  the ceremony is created and again when it is executed, as the caller of
  each: a `PolicyChange` is asked for and executed by an `Owner`.
- What is approved is what runs: the request is stored as the bytes that
  were hashed, with the org and the project of the ceremony written into
  it, and an execution verifies the bytes against the digest before it
  decodes them. An import in a ceremony names a key URI; a PEM key is never
  stored in one.
- Only a person moves a ceremony. A principal is the user of the token
  (`user:<id>`) and is counted once; an API key and a service identity
  without a user (the RA, a job) create, approve and execute nothing.
- An execution counts the approvals from their rows against the number the
  ceremony was created under and against the policy in force now: raising
  the policy stops the ceremonies approved under the weaker one.
- An execution takes a lease on the ceremony for 15 minutes, so of the
  calls that execute at once one runs. What the checks refuse before the
  lease changes nothing; an operation that fails once it runs leaves the
  ceremony `Failed`, to be executed again, canceled or left to expire.
- `SetPolicy` refuses more approvals than there are members who can approve
  at the scope and a `CeremonyTTL` outside one hour to 90 days.

The approvals are a control of the service and its record. They do not
replace the quorum of an HSM or the script and the witnesses of a key
ceremony, which belong to the tier that holds the key.

### 5.3 Keys

- Default `KeySpec` is ECDSA P-256. RSA 2048 to 4096, P-384 and the ML-DSA
  (FIPS 204) parameter sets 44, 65 and 87 are accepted (`Algo: ML-DSA`, or
  `MLDSA`). The ML-DSA key of a software issuer is the PKCS#8 seed form, wrapped
  like any other.
- The key of an issuer signs certificates and CRLs but no OCSP response,
  whatever its algorithm, so a CA certificate needs no `digital signature` usage
  (RFC 5280 section 4.2.1.3) and the CA key stays off the public OCSP path. An
  issuer with an `OcspURL` must name a `DelegatedOcspProfile`: the CA refuses the
  request, import, activation or settings update otherwise (`CheckOCSPSigner`),
  and `SignOCSP` answers an issuer without a responder as not found, which the
  AIA routes answer `unauthorized`. The delegated responder gets a P-256 key, so
  the responder profile must not restrict keys to `ml-dsa`. An issuer whose
  responder profile is missing, not bound to it or not the profile of a responder
  is not loaded and signs nothing, so `UpdateIssuer` refuses such settings of an
  Active or Archived issuer (400), and `RegisterProfile` and `DeleteProfile`
  refuse a change that takes the responder of an issuer (409). A change of a
  profile holds the lock of the org that the operations on issuers share, and
  both check in their transaction, so two changes at once do not take together
  what each alone would leave; the one that comes second is 409.
- `CertProfile.AllowedKeyAlgorithms` (`rsa`, `ecdsa`, `ed25519`, `ml-dsa`)
  restricts the public key algorithm of the requests a profile signs; empty
  allows every algorithm. It lets a profile issue only post-quantum, or
  only classical, certificates from an issuer of either kind.
- The usages of a profile follow one purpose. A CA has `cert sign` and
  `crl sign`; a delegated OCSP responder `digital signature` and
  `ocsp signing`; a TLS identity (`server`, `client`, `peer`) `signing` with
  `server auth` or `client auth`, for any key type. Only `data_encryption`
  enciphers (`key encipherment`, `data encipherment`), and only for an RSA key:
  RFC 5480 forbids these usages for an EC key and RFC 9881 for an ML-DSA key,
  which the CA refuses under a profile that has them. A TLS certificate
  therefore does not serve the TLS 1.2 RSA key exchange.
- JWT and DPoP keys stay classical by choice of this service: `xpki`
  supports ML-DSA in `jwt` and `jwt/dpop` (RFC 9964), but
  `trustycactl dpop-key gen` makes P-256 keys. An ML-DSA proof is 6 to 11 KB,
  and a login sends the proof in the query string (ROADMAP.md RM-010).
- The keys of the issuers live in the key providers of the authorities,
  `ca.key_providers` (authorities.md section 6), apart from the keys of the
  service itself (`crypto_provider`: a token signing key named by its URI).
  A provider has a name, a description, the authority types whose keys it
  takes and the IDs of the orgs that may use it; an empty list does not
  limit. Only a process with the backend service, or with the `crl_renewal` or the
  `key_provider_check` task,
  loads them, and one that does not load fails its start. The process that
  loaded a provider closes it as it stops, after the listeners, the tasks and
  the issuer registry: the session of a PKCS#11 token and the client of a
  cloud KMS end with it. The providers of `crypto_provider` are closed the
  same way. A provider waits for its operations in flight before it closes,
  and the process waits for the providers no longer than a listener waits
  for its requests (`timeout.shutdown`, 10 seconds without one): a provider
  that has a request without an answer is logged and left behind, and the
  DB is still closed.
- The key provider is chosen per issuer: `KeyProvider` names one, and an
  empty name is the first of the list that admits the org and takes the
  authority type, so the order of the configuration is the preference (a
  KMS for the issuing tiers, another KMS or an HSM for the tiers that sign
  CA certificates only). A provider that does not exist, one of other orgs
  and one that does not take the type are refused alike. `GetKeyProviders`
  (`Admin`, `ca:read`) returns what the org can use, optionally for one
  authority type, with the name, description, kind (`KMS`, `PKCS11`,
  `Software`) and types of each and nothing of its configuration.
- An org can bring key providers of its own: its account of AWS KMS or Google
  Cloud KMS, registered by an Owner (`RegisterKeyProvider`) and used once its
  credentials are verified ([authorities.md](authorities.md) section 6.3). They
  come before those of the deployment in the order of preference. The issuer
  row names the provider by its ID (`key_provider_id`), checked against the
  org, and a key URI never selects one. The AWS account of a provider never
  changes. A name that the org and the deployment both have is the one of the
  org. `ca.org_key_providers` turns the
  feature on. The `key_provider_check` task checks again that an AWS role
  requires its external ID, tells the org when it does not or when the role is
  denied, and no new issuer gets its key there until the check passes.
- The software provider `inmem` is for tests and development only:
  `ca.allow_software_keys` adds it after `ca.key_providers` and admits the
  keys that no provider holds (the `inmem` keys, the PEM keys of
  `ImportIssuer`), off by default and refused
  outright when `service.environment` is `prod`; the wrapped keys of
  existing rows still load.
- A key a provider holds is referenced by its key URI in `key_id`, with the
  name of its key provider in `key_provider`, and never leaves the provider.
  The URI names the crypto provider of the deployment by manufacturer and
  model, so two of its key providers are never the same crypto provider. A software
  key (generated by `inmem`, or given as PEM to `ImportIssuer`) is wrapped
  by the `dataprotection.Provider` into
  `key_protected`, with `key_provider = inmem` and the key label in
  `key_id`.
- Key labels in the provider are `trustyca/{org_id}/{project_id}/{label}`. Google
  Cloud KMS stores a label in lower case with hyphens in the place of `/`, so
  there it is `trustyca-{org_id}-{project_id}-{label}`. The label says whose key
  it is (`ImportIssuer`, section 5.2).
- The key identifier of a key is the SHA-1 of its public key bits (RFC 5280
  method 1): the SKID the CA puts in the certificates it issues, the IKID of
  the certificates the key signs, and the issuer key hash of their OCSP
  requests.
- The key that an issuer is loaded with must be the key of its certificate.
  The reference of a key in a provider can come to name another key: an alias
  that is moved, a key that gets a new version
  ([kms_isolation.md](kms_isolation.md) section 7). An issuer whose key is
  another one is not loaded and signs nothing, no certificate, no CRL and no
  OCSP response, until the reference names its key again; no other key is
  tried. A request gets `Internal`, the `crl_renewal` task counts the issuer
  as failed, and both log the ID of the issuer.
- An import stores a reference that names one key: the ID of a key of AWS
  KMS where the URI of the caller has an alias (the ARN of a key stays, since
  it names one key and its account, and it is what the ARN of an alias of a
  key of another account gives), the version of a key of Google Cloud KMS
  where it has the name of the key, and the ID of the object of a PKCS#11
  token, in the URI that the provider exports for a key it makes. The scope of the key and its match with the certificate are
  checked on the key that this reference gives.
- A CRL is verified with the certificate of its issuer before it is stored.
  An issuer in memory keeps its signer, and a signer that signs by a
  reference that moved signs with another key: such a CRL is not stored, the
  CRL number of the issuer stays, and the run counts the issuer as failed.
- `Destroyed` clears `key_protected` and removes a provider key
  (`KeyManager.DestroyKey`) before the status is committed. A provider that
  fails fails the request and the status is rolled back: the issuer stays
  `Archived` with its key. A refusal of the provider (no permission, a state
  of the key), or a provider that the deployment does not have, is a
  precondition with the code of the refusal, never its message; every other
  failure, such as no answer, is unavailable, and the request is repeated.
  Of a PKCS#11 token, the answers that last until somebody changes the key,
  the token or its PIN are a refusal (such as `CKR_ACTION_PROHIBITED`,
  `CKR_PIN_LOCKED` or `CKR_TOKEN_WRITE_PROTECTED`). A key
  that the provider has no more, or has scheduled for deletion, counts as
  removed, so a request that removed the key and did not commit completes
  when it is repeated; until then the issuer is `Archived` without a key
  and signs no CRL. Where the provider removes no keys the issuer is
  `Destroyed` and the event of the change says that the key is left with
  the provider, for its operator to remove. With
  `UpdateIssuerRequest.LeaveKey` the provider is not asked at all: the caller
  states that the key was removed there, or that the provider is out of
  reach or refuses for good. It is under the policy of any destruction, the
  approvers see it in the request, and the event says that the key is left.
  The key can still sign outside this service while the provider has it. The
  status that a request was checked with is a condition of its update, so of
  two requests at once one destroys the issuer, and its event tells what
  became of the key. A
  destruction that runs as a
  ceremony fails as any execution does: the ceremony is `Failed`, and the
  request is repeated with a new one.

### 5.4 Renewal

Renewing an issuer means making a new issuer with a new key (new SKID) under
the label of the old one, which is archived in the same transaction
([issuer-renewal.md](issuer-renewal.md)). Reusing a key would give two
certificates the same SKID and make `/v1/crl/{ikid}` ambiguous, so
`UNIQUE (skid)` forbids it. A certificate that names the key of an issuer by
another identifier is refused too, in every registration, import and
activation: the row has the SHA-256 of the SubjectPublicKeyInfo of its key
(`spki_sha256`, `unique_issuer_spki`), and destroying one issuer would
destroy the key of both.

- In one scope a label has at most one `Active` and one `Pending` issuer, and
  any number of `Archived` and `Destroyed` ones. A signature takes the
  `Active` one; a lookup by label the `Active`, else the `Pending`, else the
  newest.
- `RegisterIssuer`, `ImportIssuer` and `ActivateIssuer` name the `Active`
  issuer of the label in `ReplaceID`, directly or in a ceremony. Without it
  the request is a conflict that names the issuer, so none is replaced by
  accident. A `Pending` issuer replaces nothing: its activation does.
- A registration or an import without a `Config` takes the settings of the
  `Active` issuer of the label. An address that is only of that issuer is not
  copied: the request then needs a `Config`.
- An issuer the CA could not load for its `DelegatedOcspProfile` replaces none:
  it would sign nothing.
- The replaced issuer keeps its CRL and OCSP. Destroying its key is a
  separate step, after its certificates have expired.
- Another backend instance may sign with the replaced issuer until
  `ca.issuer_cache_ttl` has passed; such a certificate is valid, and its
  revocation is published.

### 5.6 Public addresses of an issuer

The certificates an issuer signs point at three public addresses, the URL
templates of its `IssuerConfig`: `AiaURL` (the certificate of the issuer,
AIA caIssuers), `OcspURL` (the OCSP responder) and `CrlURL` (the CRL
distribution point). A template names the issuer with `:ISSUER_ID` (the API
also takes `${ISSUER_ID}`), which the CA replaces with the Subject Key
Identifier of the issuer, in lower-case hex, in every certificate it signs
(`pbconv.ExpandIssuerURL`, as `xpki` does); a template without it is one
fixed address. The routes of the `aia` listener take that identifier
(section 9.4).

The operator configures what the deployment offers and accepts in
`ca.issuer_urls` (section 10), one section per address (`aia`, `ocsp`,
`crl`) with a `default` template and a list of `allowed` ones, and
`GetServerMetadata` returns it to the console and the CLI (`ca metadata`)
as `IssuerURLs`, one entry per address with a mode:

| Mode           | Configuration                | The server                                                     |
| -------------- | ---------------------------- | -------------------------------------------------------------- |
| `Unconfigured` | nothing                      | offers no template and accepts any                             |
| `Suggested`    | `default` only               | offers the default and accepts any other                       |
| `Restricted`   | `allowed`, with or without `default` | accepts the allowed templates only; the default is one of them |

- The answer is the configuration of the signing pod, the same for every
  org and every caller: nothing is derived from the request (`Host`,
  `X-Forwarded-*`) or from the address a listener binds, so an internal
  address is never offered. An instance that is not on the network names
  the `aia` listener of the online instance that publishes its certificates
  and the CRLs carried to it ([authorities.md](authorities.md) sections 4.2
  and 9).
- Every entry is returned, an address the operator did not configure as
  `Unconfigured`: the console tells "nothing to offer" from an answer it
  did not get.
- The default is an offer, never applied by the server: an `IssuerConfig`
  without an address has none, and the certificates then carry none (a root
  that signs no revocable certificate, an issuer without a responder).
- A `Restricted` address is enforced where the settings of an issuer are
  written, by the checks the direct call and the ceremony share
  (`checkIssuerURLs`): `RegisterIssuer`, `ImportIssuer` and `UpdateIssuer`
  with a `Config`, when a ceremony for one of them is created, and again
  when it is executed, with the list of that moment. A template that is not
  listed is `InvalidArgument` and names the field; the operator is under
  the list as an org is. The two spellings of the placeholder are one
  template; anything else is compared as written.
- An issuer registered before the list keeps its address: an update may
  repeat the address the issuer has and changes it only to a listed one, and
  the issuer signs with its settings as before. A deployment without a list
  accepts what it accepted before.
- Such an issuer is reported, not refused: a change of the configuration
  must not stop a CA that signs. `Issuer.UnlistedURLs` names the addresses
  of an `Active` or `Pending` issuer that are not in the list of the moment
  (`GetIssuer`, `ListIssuers` and the answers of the changes, with both
  CLIs). It is computed for each answer and stored nowhere. The support list
  of `privpb.Admin` reads the rows without the signing plane and asks it for
  the list: when it does not answer within 2 seconds, or half of the time
  the caller has left, `IssuersResponse.URLsUnchecked` says that the
  addresses are not known to be listed.
- `Issuer.UninheritedURLs` names the addresses of an `Active` issuer that a
  new issuer with its label does not take, by the rule of a renewal without
  a `Config` ([issuer-renewal.md](issuer-renewal.md) section 4): an AIA or
  CRL address without the issuer in it, and an OCSP address with the key
  identifier of the issuer. It is computed for each answer from the settings
  of the row alone, so the support list has it without the signing plane,
  and a console asks for the settings instead of learning the rule from a
  refusal.

The metadata also says what the deployment takes of the key providers of
the orgs (`OrgKeyProviders`, [authorities.md](authorities.md) section 6.3):
`Enabled` is `ca.org_key_providers.enabled`, and `Providers` lists what an
org can register: one option for each cloud whose provider the server was
built with, with its `Manufacturer` (`AWSKMS`, `GCPKMS`) and the `Forms` of
the credentials that the server admits for it, the one to prefer first. `Role`
is a form of AWS only where the deployment has an `aws_principal`;
`AccessKey`, and `ServiceAccountKey` for Google Cloud, need nothing more. The
list is empty while the feature is off, and a provider of a cloud that is not
listed is refused when it is registered. The entry is always returned, so a
console offers the registration of a provider, the clouds and the forms, only
where the request would be taken, and tells a server that takes none from one
that does not report it.
- A configured template is an absolute `http` or `https` URL without
  credentials once the issuer is in place; another one refuses the start
  of the signing pod, as a `default` that is not `allowed` does.

Limits, by choice until a deployment needs more:

- An address cannot be required or forbidden. An empty one is always
  accepted, and one the operator leaves `Unconfigured` accepts any: a
  deployment without an OCSP responder cannot refuse an `OcspURL`.
- A template is `http` or `https`, never `ldap`.
- The addresses are those of the deployment, the same for every org.

## 6. Profiles

Profiles are per `(org, project)`. `issuer_label` binds a profile to an issuer
of the same org; `"*"` means any issuer whose `config.allowed_profiles` lists
the profile, which is how one `ocsp` profile serves many issuers.

The **profile catalog** is where an org gets its profiles from: a folder of
the deployment (`ca.profile_catalog`) with one YAML profile per file, named
after its template (`etc/dev/profiles`, with a README of what each template
is for). The signing pod reads it when it builds the issuer registry and
refuses to start with a template that does not validate. A template belongs
to no org and signs nothing: the registry never resolves one.
`GetProfileTemplates` returns the catalog, whole and in the order of the
names. `RegisterProfile` with `Template` copies a template into the scope of
the request: the fields its `Profile` sets replace those of the template (a
list or a message whole; an empty value or a false flag sets nothing), the
label is the name of the template unless the request gives one, and a
template without an issuer label needs one from the request. The copy is a
profile like any other, validated the same way, and keeps the name of its
template (`CertProfile.Template`, which only the server sets); a later
change of the catalog does not touch it.

| Template | Purpose | Key usages | CA |
| -------- | ------- | ---------- | -- |
| `root_ca` | Self-signed root of an authority | cert sign, crl sign | path length 2 |
| `l1_ca` | Intermediate CA that signs CA certificates only | cert sign, crl sign | path length 1 |
| `issuing_ca` | CA that signs end-entity certificates | cert sign, crl sign | path length 0 |
| `server`, `client`, `peer` | TLS identities | digital signature with server and/or client auth | |
| `ocsp` | Delegated OCSP responder of any issuer that allows it | digital signature, OCSP signing | |
| `code_sign`, `timestamp` | Code signing, RFC 3161 time stamping | digital signature with the one extended usage | |
| `data_encryption` | RSA key that wraps keys and encrypts data | key and data encipherment | |
| `shaken_root_ca`, `shaken_ca`, `shaken_delegated_ca` | Root, intermediate and delegate intermediate of a STIR/SHAKEN authority | cert sign | path length 2, 1, 0 |
| `shaken`, `shaken_delegated` | STI certificate of a service provider, delegate certificate | digital signature | |

The STIR/SHAKEN templates follow ATIS-1000080 clause 6.4.1: one key usage,
P-256 or P-384 keys, and in every certificate below the root one CRL
distribution point that names the CRL of the policy administrator (STI-PA)
with its CRL issuer, and the SHAKEN certificate policy. The distribution
point is a profile extension (`2.5.29.31` with typed `content`), which
replaces the one the issuer settings would write. Their values are those of
the example of the standard: a deployment sets the ones of its policy
administrator. A CA made from them has no cRLSign key usage and publishes
no CRL (section 8).

Resolution at `SignCertificate(OrgID, ProjectID, Profile, IssuerLabel)`:

1. profile: `(org, project, Profile)` then `(org, NULL, Profile)`; not found is `NotFound`.
2. issuer label: `profile.issuer_label` unless it is `"*"`, in which case
   `IssuerLabel` from the request is required and must be in the issuer's
   `allowed_profiles`. If both are set they must match.
3. issuer: `(org, project, label)` then `(org, NULL, label)`, `status = Active`;
   a project with the label in any status does not fall back to the org.
4. the caller's role at the project scope (`User` or an API key with
   `certs:issue`), when the caller is not the RA.
5. the profile is not a CA profile: `SignCertificate` signs end-entity
   certificates only (section 5.2).

An inactive profile is not found and does not fall back to the org scope.
A request without an org resolves nothing: there is no scope above an org.
An org has the profiles it registered and no other: its Admin copies the
templates of the catalog it needs (`RegisterProfile` with `Template`, or
`trustycactl ca profile register --template`), binds each copy to an
issuer of the org, and lists a copy bound to `*` in the allowed profiles of
the issuers that sign with it, which keeps the configuration of an org
explicit and auditable.

The registry caches a resolution under the scope and label of the request,
for `ca.issuer_cache_ttl`, and only resolutions that succeed; a request for
an unknown profile queries the DB every time.

Reads and mutations by ID follow the same visibility. The interceptor
authorizes the scope a request names, but `GetIssuer`, `GetProfile`,
`UpdateIssuer`, `ActivateIssuer`, `SignIssuerCertificate`, `DeleteIssuer`
and `DeleteProfile` resolve a row whose
project the request did not name, so the service authorizes the row's
project again with the method's roles: an org-wide row is visible to every
member of the org and to every API key of the org; a project row to the
members with a grant in that project (an org-wide role is inherited) and to
the API keys restricted to it. A row of a project the caller cannot read is
not found, a row it can read but not change is forbidden. A list without a
project returns the org-wide rows and the rows of the caller's projects for
a member with project grants only (section 3.3); an org-wide role lists
every project. The parent of a new issuer must be visible from the scope of
the new issuer: org-wide or the same project.

## 7. Signing flow

```
RA ──privpb.Backend/SignCertificate(OrgID)──────────────────────▶ Backend service
UI ──pb.CA/SignCertificate──▶ CA service (wfe): OrgID of the token ─▶ Backend service
  1. authz: mTLS role trustyca-ra, or a User token / API key with certs:issue
     on the wfe, authorized again by the backend; OrgID required
  2. validate ProjectID belongs to OrgID (cached)
  3. resolve profile and issuer (section 6)
  4. build csr.SignRequest: CSR bytes (PEM/DER), SAN, Subject, NotBefore/NotAfter,
     Extensions; profile limits win over request values
  5. authority.Issuer.Preview -> the certificate without a signature; validate
     the row and the event of step 7 for it: a request that is refused ends
     here as an invalid argument, with nothing signed
  6. authority.Issuer.Sign -> x509.Certificate
  7. INSERT certificate (status Active) + INSERT event CertificateIssued  [tx]
  8. return pb.Certificate with Pem and IssuersPem
```

Step 5 builds the certificate the issuer would sign with the code that signs
it, up to the key: it has the subject, the names and the extensions of the
signed certificate, as the profile leaves them, and differs in what a
signature makes anew, the serial number. The issuer computes a validity from
the time of a call, so step 6 signs the validity of step 5 and none of its
own: the certificate that is signed has the validity that was checked. Step
5 checks a copy of the request and of its record, and step 6 signs that
copy, so no change of them after the check is signed or stored. The row of
step 7 is built for it by the function that builds the row of the signed
certificate, and validated as the database validates a row before it stores
it. A certificate whose row is not stored is therefore not signed: one
without a subject (its names in the subject alternative names only, or
a profile that does not take the subject of the request; the service issues
no certificate without a subject, though RFC 5280 section 4.1.2.6 allows an
end-entity one, and ROADMAP RM-022 has a profile that would), with a subject
longer than its column or with a NUL character, with a label or metadata
that PostgreSQL does not hold as text, with a validity that is empty once it
is encoded (a certificate keeps the seconds of its bounds), or with any
other value that the model refuses. The issue event is validated in the same
step, with the email of the caller, which is one of its columns. The step
reads nothing, makes no key and asks no signature of the key of the issuer;
the request is parsed and its own signature verified once more than the
signature alone needs.

Steps 6 and 7 are not one unit: the key of an issuer is not part of a
database transaction. After the check, step 7 fails on what the database
alone knows: a certificate that is registered already, an org or a project
that was removed since, the database or its commit. The certificate of step
6 is then signed and neither stored nor returned: the request fails, the
failure is logged with the digest of the certificate, and the client asks
again and gets a certificate with another serial number. Such a certificate
is in no hand: it left the service in no response.

`NotAfter` in the request may only shorten the profile expiry. Extensions not
in `allowed_extensions` fail the request unless the issuer has
`omit_disabled_extensions`. A profile without a list takes any extension that
the CA does not write itself; a key usage, an extended key usage, a subject
alternative name, certificate policies, authority information access, a CRL
distribution point and OCSP no-check are of a request only when the profile
lists them. Basic constraints are never an extension of a
request or of a profile: the CA constraint of the profile sets them, so that
an end-entity profile does not sign the certificate of a CA. Neither are the key
identifiers: a certificate is found for its issuer, in the CRL and by OCSP, by
the authority key identifier that the CA writes. The name patterns of the profile
(`allowed_names`, `allowed_dns`, `allowed_email`, `allowed_uri`) hold for every
name of the certificate, whether the CSR, `SAN` or `Subject` of the request, or a
listed extension gave it. `allowed_fields` limits what is copied from the CSR
only: a caller sets the subject with `Subject`. Serial numbers
are 20 random bytes (the RFC 5280 maximum) generated by `xpki/authority`.

## 8. Revocation, CRL and OCSP

- `RevokeCertificate` inserts `revoked` and updates `certificate.status` in one
  transaction, then emits `CertificateRevoked`. `CertificateHold` is
  accepted; `RemoveFromCRL` is refused, since it releases a certificate from
  hold (RFC 5280 section 5.3.1) instead of revoking it, and hold removal is a
  follow-up.
- An issuer signs CRLs when its certificate has the cRLSign key usage, or
  no key usage extension; `issuer.crl_sign` records it with the certificate
  (`pb.Issuer.CrlSign`). An issuer without it publishes no CRL, because
  another party does: the certificates of a STIR/SHAKEN authority name the
  one CRL of its policy administrator. A publishing run skips it, the
  summary does not count it among the issuers that publish CRLs, and
  `PublishCrls` for that issuer alone is refused as a failed precondition.
- `PublishCrls` builds a CRL per Active or Archived issuer whose current CRL is
  missing or within `crl_renewal` of `next_update` (or `Force`). CRL number is
  `issuer.crl_number + 1`, stored with the CRL in one transaction, so that of
  two instances publishing at once the second keeps the first's CRL. Entries
  come from `revoked WHERE ikid = ? AND not_after > now()`, with their reason
  codes; the validity is `crl_expiry`, capped at the issuer's expiry. The
  scheduled task `crl_renewal` calls the same code path
  (`internal/ca.CrlPublisher`), which reads the current CRLs of a page of
  issuers in one query and loads an issuer's key only when it signs; a
  revocation does not publish a CRL by itself.
- `ImportCrl` stores the CRL of an `External` issuer of the org, which the
  tier with its key signed: a complete CRL, signed by that CA, with a
  higher number than the stored one, and not older than the last one
  imported when none is stored. The deployment has one CRL for a key
  identifier, which every org under that CA reads and any of them renews;
  the publishing runs skip `External` issuers, and the summary counts their
  CRLs with the others ([authorities.md](authorities.md) section 9). The
  issuers of the deployment that it revokes are reported to their orgs, by
  the import or else by the next run of `crl_renewal`
  (`internal/ca.RevocationReporter`), and `ActivateIssuer` and
  `ImportIssuer` refuse an issuer that a stored CRL revokes, itself or a CA
  above it.
- The `cert_status` task marks expired Active certificates `Expired`, keeping
  a revocation that commits while the statement waits for the row, and, with
  `ca.retention.expired_after`, deletes certificates (and their revocations)
  that expired longer ago than that, in batches.
- `SignOCSP` resolves the issuer by its key identifier (`IKID`) when the
  request has one, which the AIA takes from the address of a certificate
  (`/v1/ocspi/{ikid}`), through the `skid` index. Without an `IKID` (the
  `/v1/ocsp` address) the hash itself finds the issuer: the issuers in memory
  match any algorithm, and a SHA-1 key hash is looked up through the `skid`
  index and checked against the SHA-1 key hash of the loaded issuer, since it
  is the key identifier of a CA certificate this CA issued (section 5.3). In
  every case every hash in the DER request, of any algorithm and of the key or
  the name, must be the one of that issuer, or it is not found. An issuer that
  is not in memory is not found without an `IKID` when another hash names it,
  or when its key identifier is not the SHA-1 of its key, as an imported
  issuer can have, so an `OcspURL` should have `:ISSUER_ID`. The CA then
  looks up `(ikid, serial_number)` and answers `good`, `revoked` or `unknown`
  with `ocsp_expiry` validity. The response is signed by a delegated responder
  certificate created lazily with
  `authority.Issuer.CreateDelegatedOCSPSigner`, from the
  `delegated_ocsp_profile` every issuer that answers OCSP names. The issuer
  keeps that certificate until its renewal. After a change of the profile
  (`RegisterProfile`, `DeleteProfile`, also of a project profile over an
  org-wide one) the instance that made the change builds the issuer again and
  signs its next response with a responder of the new definition; the AIA
  route keeps a response it cached until its `NextUpdate` (below), so a
  cached answer has the former responder certificate until then; another
  instance signs with the former responder until `ca.issuer_cache_ttl`
  (section 5.1).
- Neither the CIS nor the AIA holds issuer keys. The OCSP handler of the
  AIA forwards DER requests to `Backend.SignOCSP`: in process when the
  `backend` service runs in the same process, else over gRPC with the
  service client `aia` (the `trustyca-aia` identity, allowed `SignOCSP`
  only), created on the first request. It caches the signed responses by
  the `IKID` of the address and the hash of the request until their
  `NextUpdate`, so a revocation reaches a cached `good` answer when it expires
  (`ocsp_expiry`). A failure of the CA is an OCSP error response
  (malformedRequest, unauthorized for an issuer the CA does not serve,
  tryLater when the CA cannot be reached, internalError) and is not cached.

## 9. APIs

### 9.1 Orgs (`api/pb/protos/orgs.proto`)

Tenant requests carry no `OrgID`; the server takes the org from the token.

| Group     | RPCs                                                                                                                                         | allowed_roles (scopes)                                                  |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| Org       | `RegisterOrg`, `GetOrg`, `UpdateOrg`, `DeleteOrg`                                                                                            | none; `Viewer,APIKey` (`org:read`); `Admin`; `Owner`                    |
| Discovery | `GetUserOrgs` (each accessible org once with the resolved role), `GetUserMemberships` (resolved access and explicit grants in the token org) | none; `Viewer`                                                          |
| Members   | `GetMembers`; `AddMember`, `ChangeMemberRole`, `DeleteMember`, `DeleteInvite`                                                                | `Support,Security`; `Admin`, judged at org scope or at `ProjectID`      |
| Projects  | `RegisterProject`, `UpdateProject`, `DeleteProject`; `GetProject`; `ListProjects`                                                            | `Admin`; `Viewer,APIKey` (`project:read`); `Viewer,APIKey` (`org:read`) |
| API keys  | `CreateAPIKey`, `ListAPIKeys`, `DeleteAPIKey`                                                                                                | `Admin`                                                                 |
| Events    | `ListEvents` (the events of the org the caller may see, newest first; section 11)                                             | `Viewer,APIKey` (`org:read`), judged at org scope or at `ProjectID`     |

`Auth.SelectOrg(OrgID)` switches the org and returns the new token. The CLI
maps these to `auth org`, `auth allowed`, `auth scope`, `org ...`,
`member ...` (org-wide grants), `project ...` / `project member ...`,
`api-key ...` and `event list`. Its read-only `cert get|status`, `issuer get`, `crl get` and
`root list` commands read the CIS (section 9.3) with the token of the login.

### 9.2 CA (`api/pb/protos/ca.proto`)

| Group             | RPCs                                                                                                                              |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Issuers           | `RegisterIssuer`, `ImportIssuer`, `ActivateIssuer`, `GetIssuer`, `ListIssuers`, `UpdateIssuer`, `DeleteIssuer` (a `Pending` issuer, or an `External` one that no issuer of the org is under) |
| Signing step      | `SignIssuerCertificate` (`Admin`, no API key): the certificate of a subordinate CA whose key is outside the scope (section 5.2)   |
| Approval policy   | `GetPolicy` (`Viewer`), `SetPolicy` (`Owner`): the approvals an operation on an authority needs at the org or a project (section 5.5) |
| Ceremonies        | `CreateCeremony`, `ExecuteCeremony`, `CancelCeremony` (`Admin`), `ApproveCeremony`, `RejectCeremony` (`Security`), `GetCeremony`, `ListCeremonies` (`Viewer`); none takes an API key (section 5.5) |
| Key providers     | `GetKeyProviders` (`Admin` with `ca:read`): the providers the org can keep issuer keys in, in the order of preference (section 5.3); `RegisterKeyProvider`, `VerifyKeyProvider`, `UpdateKeyProvider`, `DeleteKeyProvider`, `GetOrgKeyProviders` (`Owner`, no API key): the cloud accounts the org brings |
| Roots             | `RegisterRoot`, `ListRoots`                                                                                                       |
| Profiles          | `RegisterProfile` (upsert by label; whole, or the copy of a `Template` of the catalog), `GetProfile`, `ListProfiles`, `DeleteProfile` |
| Profile catalog   | `GetProfileTemplates` (`Viewer,APIKey` with `ca:read`): the templates of the deployment, whole (section 6)                        |
| Server metadata   | `GetServerMetadata` (`Viewer,APIKey` with `ca:read`): the AIA, OCSP and CRL URL templates the deployment offers and accepts, one entry per address, and whether it takes key providers of orgs, with an AWS role or without (section 5.6) |
| Certificates      | `SignCertificate`, `GetCertificate`, `ListCertificates`, `UpdateCertificateLabel`, `RevokeCertificate`, `ListRevokedCertificates` |
| Revocation status | `GetCRL`, `PublishCrls`, `ImportCrl` (the CRL of an upstream CA), `SignOCSP`                                                      |
| Summary           | `GetSummary` (`Viewer,APIKey` with `ca:read`): the counts of the dashboard for the org or a `ProjectID`                           |

The CA has two APIs with these methods (section 2.1). `pb.CA` is the API
of the tenants on the `wfe`: its requests carry an optional `ProjectID`
and no `OrgID` (field 1 is reserved), since the org is the org of the
token. `privpb.Backend` (`privpb/protos/backend.proto`) is the API of the
service identities on the `backend` listener. The RA names the org in
`OrgID`. Admin may omit it for the lists below. The `ca` service of the `wfe`
forwards every tenant call there with the org of the token. Its requests
are the `pb.CA` requests with `OrgID`; `SignOCSP` takes `pb.OCSPRequest`,
which carries no tenant, and an empty `OrgID` of `GetCRL` and
`PublishCrls` names any issuer or every org, for a service identity. Methods declare
`allowed_roles` (`Admin` for issuer, root and profile administration,
`User,APIKey` for signing, `Viewer,APIKey` for reads, `Security` for
revocation, `Admin,Security,APIKey` for CRL publishing and import, where a project Admin
and an API key restricted to a project name their `ProjectID`) and the
matching `ca:*`/`certs:*` scopes so the
same `CheckAccess` applies when a user token or an API key reaches the CA,
on the `wfe` and again on the `backend` for a forwarded caller. Conventions: string IDs, enum wrappers,
`Limit/Cursor` plus `NextPage` on every `List` (`Limit` is 500 by default and at
most; an empty `Cursor` or `initial` is the first page, a transient token of the
previous `NextPage` the page after it, and the token of another list an invalid
argument; there is no offset pagination), no HTTP annotations.
`ListIssuers` takes `IDs` and `IKIDs` (the key identifiers the certificates
carry), `ListProfiles` `IDs` and `Labels`, at most 500 each, so a client
resolves the issuers and profiles of a page of certificates in one call
each; the identifiers narrow the list within its scope and an unknown one
is ignored.

`GetSummary` answers the tiles of the console's dashboard in one call,
exact and at one time (`At`): the issuers by lifecycle status, the
certificates by status, the Active certificates expiring within 7, 30 and
90 days (cumulative; a certificate past its `NotAfter` is expired, not
expiring, whatever its status column says), and the issuers that publish
CRLs (Active and Archived, with a valid certificate) by the state of their
current CRL: current, due within the renewal period of the issuer, overdue
(next update passed) or missing. The scope is the org, the `ProjectID` of
the request (the project of a restricted API key), or, for a member with
project grants only, the org-wide rows and those of its projects, as the
lists cover them. The counts are `count(*)` statements served by the
org-led indexes (`(org_id, project_id, status)` on `issuer`,
`(org_id, project_id, status, not_after)` on `certificate`), so a project's
counts read its own entries and an org's read every entry of the org once
per statement: milliseconds for a tenant with tens of thousands of
certificates, a few hundred milliseconds for one with millions
([perf/load-certificates.md](../perf/load-certificates.md)). They are
index-only scans, so they need a current visibility map: autovacuum keeps
it, and a bulk import is followed by a `VACUUM`. A counter table
maintained by the writers would make them constant; it is not needed at
the volumes of section 4.5 and stays an option. The reads of one
summary run on one read-only repeatable-read transaction, so the counts
and the buckets agree with each other at `At`. The CRL states come from a
projection of the issuer rows and the next update of their CRL (never a
PEM, which grows with the revocations) and load no key.

`CreateCeremonyRequest` carries exactly one operation, the request of the
method it wraps (`IssuerKey`, `IssuerCertificate`, `IssuerActivation`,
`IssuerImport`, `IssuerDestruction`, `PolicyChange`), and
`ExecuteCeremonyResponse` the ceremony with what it made: the issuer, the
signed certificate with its chain and root, or the policy. A `Ceremony`
has its approvals in every answer and the JSON view of its frozen request
in `GetCeremony` and the moves, not in the list.

The operator drives the CA with `trustycactl ca issuer|profile|root|cert|crl|ceremony|policy
...` through `privpb.Admin` with a DPoP token whose email the WFE maps to
`trustyca-admin`. The operator's login selection does not constrain lists.
`ListIssuers` and `ListCertificates` run locally. Admin forwards
`ListProfiles`, `ListRoots` and `ListCeremonies` to Backend, where only
an operator may omit the org on these methods. All five span orgs unless
filtered with `--org`. A project filter requires the owning org.
`GetKeyProviders` without an org lists the enabled providers of the
deployment; the ones an org brings are listed with the org.
`GetProfileTemplates` reads the shared catalog and `GetServerMetadata`
(`ca metadata`) the public addresses of the issuers, with or without an
org. Copying a template or setting an approval policy requires the target
org.

### 9.3 CIS (`api/pb/protos/cis.proto`)

JSON endpoints follow the repo convention `POST /pb.CIS/{Method}`: `GetRoots`,
`GetIssuer`, `GetCertificate`, `GetCertificateStatus`, `GetCRL`; the same
methods are served over gRPC. The CIS is the `cis` service of the `wfe`
listener and admits any authenticated caller (`authz.allow_any_role`): the
methods declare no roles, since the views carry no tenancy, and the
listener refuses a guest. It exposes no tenant listing: every lookup needs
an IKID, serial, SKID, SHA-256 or ID, and `GetRoots` lists the anchors of
one org: the org of `GetRootsRequest.OrgID`, or the org of the caller's
token when the request names none (the field is a lookup of public anchors,
not a tenant scope, so the CIS keeps it while the CA takes the org from the
token). A caller without an org that names none is refused: every anchor
belongs to an org. The public views carry no tenancy and no
client-owned fields: a certificate is returned without its org, project,
profile, label and metadata, a CRL without its org. `GetIssuer` returns the
AIA, CRL and OCSP URLs of the issuer with the key identifier in place of
the placeholder of the template.

### 9.4 AIA (`server/service/aia`)

The binary endpoints the issued certificates reference are hand-registered
in `aia.Service.RegisterRoute` and served by the `aia` listener over plain
HTTP to any caller; the service has no gRPC API:

| Route                                                                                                                     | Media type                  | Source                         |
| ------------------------------------------------------------------------------------------------------------------------- | --------------------------- | ------------------------------ |
| `GET /v1/cert/{ikid}`                                                                                                     | `application/pkix-cert`     | `issuer.pem` (AIA caIssuers)   |
| `GET /v1/crl/{ikid}`                                                                                                      | `application/pkix-crl`      | `crl.pem` decoded to DER (CDP) |
| `GET /v1/ocspi/{ikid}/{base64-request}`, `POST /v1/ocspi/{ikid}`, `GET /v1/ocsp/{base64-request}`, `POST /v1/ocsp`       | `application/ocsp-response` | `CA.SignOCSP`                  |

Issuer `IssuerConfig` URL templates use `${ISSUER_ID}` or `:ISSUER_ID`,
which is replaced by the issuer SKID; they name the public
URL of the `aia` listener, which the operator configures in
`ca.issuer_urls` (section 5.6): the listener does not know the name it is
reached by. The responses set `Cache-Control`, `Expires` and
`Last-Modified` from `next_update` and `this_update` (an issuer certificate
is cached for a day) with an `ETag`, so that public caches and verifiers
revalidate instead of downloading. A path the listener does not list is
refused: the AIA serves nothing but these routes and the status routes.

## 10. Configuration

```yaml
auth:
  require_invitations: false
crypto_provider: # the keys of the service itself: a token signing key named by its URI
  default: "" # empty loads none: the dev token provider derives its key from a seed
  providers: []
ca:
  key_providers: # the key providers of the authorities, in the order of preference (section 5.3)
    - name: issuing # the KeyProvider of a request and of an issuer row
      description: KMS of the issuing authorities
      config: ${TRUSTYCA_CONFIG_DIR}/kms/aws-dev-kms.yaml # the token configuration of the crypto provider
      authority_types: [Issuing, Shaken, ShakenDelegated] # authority types it takes; empty takes all
    - name: root
      description: KMS of the root and intermediate authorities
      config: ${TRUSTYCA_CONFIG_DIR}/kms/aws-dev-kms2.yaml
      authority_types: [Root, Intermediate]
      orgs: [] # IDs of the orgs that may use it; empty admits all
  org_key_providers: # the cloud KMS accounts the orgs bring (section 5.3); off when left out
    enabled: true
    aws_principal: "" # ARN the signing pods run as, for the trust policy of the role of an org; empty takes access keys only
    aws_endpoint: http://localhost:54551 # a KMS emulator; refused in prod
  pkcs11_manufacturers: [SoftHSM] # PKCS#11 tokens of key_providers
  profile_catalog: ${TRUSTYCA_CONFIG_DIR}/profiles # templates an org copies its profiles from (section 6); empty is no catalog
  issuer_urls: # the public addresses of the issuers (section 5.6); empty offers nothing and accepts any
    aia: # AiaURL: the certificate of the issuer
      default: http://localhost:8888/v1/cert/:ISSUER_ID # offered first; never applied by the server
      allowed: [] # the templates the settings of an issuer may name; empty accepts any
    ocsp: # OcspURL
      default: http://localhost:8888/v1/ocspi/:ISSUER_ID
    crl: # CrlURL
      default: http://localhost:8888/v1/crl/:ISSUER_ID
  issuer_cache_ttl: 5m # staleness bound of the cached issuers and profiles
  issuer_cache_size: 1000 # issuers kept in memory
  retention:
    expired_after: 0 # delete certificates this long after their expiry; 0 keeps them
  allow_software_keys: true # keys stored wrapped by the data protection provider; dev only, refused in prod
  # planned: crl_publish_locations
aia: # the CIS needs no configuration
  ocsp_cache_size: 10000 # OCSP responses kept in memory until their NextUpdate
clients: # the service clients a process dials other listeners with (section 2.2)
  - name: ca # the WFE to the backend: every call of pb.CA
    client_tls:
      cert: ${HOME}/.trustyca/certs/trustyca_peer.pem # spiffe://trustyca/peer
      key: ${HOME}/.trustyca/certs/trustyca_peer.key
      trusted_ca: ${HOME}/.trustyca/certs/trusty_infra_root.pem
    server_url:
      backend: https://localhost:8881
  - name: admin # operator requests
    client_tls:
      cert: ${HOME}/.trustyca/certs/trustyca_admin.pem
      key: ${HOME}/.trustyca/certs/trustyca_admin.key
      trusted_ca: ${HOME}/.trustyca/certs/trusty_infra_root.pem
    server_url:
      backend: https://localhost:8881
  - name: aia # the AIA to the backend: SignOCSP
    client_tls:
      cert: ${HOME}/.trustyca/certs/trustyca_aia.pem # spiffe://trustyca/aia
      key: ${HOME}/.trustyca/certs/trustyca_aia.key
      trusted_ca: ${HOME}/.trustyca/certs/trusty_infra_root.pem
    server_url:
      backend: https://localhost:8881
tasks:
  - name: crl_renewal # the due CRLs of every issuer, and the revoked issuers (section 8)
    schedule: "every 10 minutes"
  - name: cert_status # expired certificates and ca.retention
    schedule: "every 1 hour"
  - name: key_provider_check # the AWS roles of the orgs (section 5.3)
    schedule: "every 1 hour"
```

The backend uses only the TLS identity map. The `trustyca-peer`,
`trustyca-ra` and `trustyca-admin-proxy` roles can reach `/privpb.Backend`.
The deeper `SignOCSP` rule also admits `trustyca-aia`. The interceptor
limits Admin forwarding to its RPC subset. The listener verifies any
presented certificate (`client_cert_auth: false`) so probes can omit one.
Paths without a rule are denied.

The WFE maps operator emails under `jwt_dpop.roles.trustyca-admin` and
admits only that role to `/privpb.Admin`. A separate `admin` listener can
host the same service with the same authentication and authorization.
The WFE verifies a client certificate when one is given. The development
map gives `spiffe://trustyca/admin` the `trustyca-admin` role and other
verified certificates the `user` role. Browsers can omit a certificate.
An internet-facing listener disables this mapping. The WFE lists the pages
of the UI (`/`, `/login`, `/authenticated`) under `authz.allow_any_exact`,
which opens a path without its children, and the login, status and probe
routes under `authz.allow_any`, so it refuses a path without a rule too.
`/pb.Auth` is open at this layer, since a login has no session yet: each of
its methods checks its caller.
`/pb.CIS` and `/pb.CA` are listed under `authz.allow_any_role`, so they
admit any authenticated caller and refuse a guest (the CA methods then
require their roles), and no CIS or CA path is under
`identity_map.skip_auth`. The `aia` listener is plain HTTP without an
identity map (every caller is a guest) and lists only the AIA and status
routes under `authz.allow_any`, so every other path is refused.
`make gen_test_certs` generates the client certificates of the dev
configuration (`trustyca_peer`, `trustyca_aia`, `trustyca_ra`).

A DPoP proof is accepted once. The listeners with `jwt_dpop` and the login
endpoint record the accepted proofs in the cache of the deployment, so a
proof used on one instance is refused by every other; when the cache cannot
answer, the proof is refused. Redis therefore must not evict keys
(`maxmemory-policy noeviction`). A deployment without Redis keeps them in
the memory of its one process. A login needs no session, so each listener with
the `auth` service records a limited number of unexpired login proofs (10000)
and refuses the next one until some expire, without dropping any; the proofs of
authenticated requests are not limited. A login whose proof cannot be recorded,
for the limit or a cache that fails, is 503, and an invalid or repeated proof
400.
Two settings of `identity_map.jwt_dpop` bind
a proof further: `external_url` is the origin a proof has to name, whatever
host the request has, and each deployment sets its own; `require_ath`
demands the hash of the access token the proof is sent with, which the
clients of this repository send and an older release of the CLIs may not.

The `wfe` and `backend` listeners bound every request, gRPC and gRPC-Web
calls included, with `timeouts.handler` (2 minutes): a client that sends no
deadline or a longer one gets the maximum, and a shorter one is kept. The
value stays above the longest key operation (the console allows 60 s) and
below the 15-minute lease of a ceremony that executes, so a ceremony is not
claimed again while an earlier execution can still commit. The public `aia`
listener has 30 seconds, above the 15 an OCSP request waits for the CA. A
separate `admin` listener sets the value of the `wfe`, since a listener
without one has no bound.
`timeout.shutdown` is how long a stopping listener waits for the requests in
flight; a deployment that still sets its former name, `timeout.request`,
renames it, since a listener with both does not start.

## 11. Audit and observability

Every mutating RPC writes an `event` row with `org_id`, `project_id`, `type`,
`ref_id` pointing at the org, project, user, invite, API key, issuer,
profile, certificate or CRL, `email` of the actor and `source` = the emitting
service (`auth`, `orgs`). Services build events with `internal/events` and
emit them after the action succeeds; the row is written in the background
and a failed write is logged, not returned to the caller. An invitation that
is accepted records `OrgMemberAccepted`/`ProjectMemberAccepted`, and one that
`DeleteInvite` withdraws `OrgMemberInviteDeleted`/`ProjectMemberInviteDeleted`;
a request that matches no invitation succeeds and records nothing. An
invitation that expires records no event, and neither do the pending
invitations of an org or a project that is deleted, which are deleted with it
(`OrgDeleted`, `ProjectDeleted`).

`Orgs.ListEvents` returns the events of the org selected in the token to its
members (`Viewer,APIKey` with `org:read`), newest first and paged by cursor
only: every event of the org for an org-wide role or an org-wide API key,
the org-wide events and those of the caller's projects for a member with
project grants only, and the events of one project with `ProjectID`, or of
the project an API key is restricted to; `Type`, `After` and `Before` filter
the page. The `metadata` of an event is visible to the tenant through it, so
an emitter records only values the tenant may see (none records any today).
The `trustyca event list` command, the activity panel and the audit tab of
the console read it.

The auth service records the user lifecycle: `UserSignup` on a new user's
first login, `OrgMemberAccepted`/`ProjectMemberAccepted` for the invites it
accepts,
`UserSignedIn` when a login issues a token or `SelectOrg` switches the org,
`UserSignedOut` when a user revokes the token (`TokenRevoked` for an API key
token) and `APIKeyLogin` when an API key gets a token. `UserDisabled`,
`UserEnabled`, `OrganizationDisabled` and `OrganizationEnabled` wait for the
admin APIs that disable users and orgs. The CA service records the issuer,
profile, root, certificate and revocation events, each move of a ceremony
(`CeremonyCreated`, `CeremonyApproved`, `CeremonyRejected`,
`CeremonyCanceled`, and `CeremonyExecuted` for an execution that succeeded
or failed, next to the events of the operation it ran), `PolicyChanged`,
and `CrlPublished` for
every CRL it publishes; the `crl_renewal` task records `CrlPublished` with
the task name as the source and no actor. An imported CRL that revokes an
issuer of the deployment records `CertificateRevoked` in the org of that
issuer, with no actor and no reference: the text names the issuer. The
`key_provider_check` task records `KeyProviderCheckFailed` and
`KeyProviderCheckPassed` when the result for the role of a key provider
changes, with no actor.
Metrics follow `internal/metricskey`: `ca_cert_issued{ca,profile,org}` and
`ca_fail_sign_cert{ca,profile,org}`, the `ca_sign_latency{ca,profile}`
sample of a signing (the check of the request before the signature, the
signature and the insert of the certificate with its event),
`ca_cert_revoked{ikid}`, `ca_crl_published{ca}` and
`ca_fail_publish_crl{ca}`, `ca_ocsp_signed{ikid,status}`,
`aia_cache_hit{type}` and `aia_cache_miss{type}`, the `aia_download_*`
counters of the AIA routes, `perf_db_query{method}` and `perf_task_run{task}`.

## 12. Open items

- Most recently used org on login (the first accessible org is selected today).
- Teams as grant recipients, on top of the project grants.
- API key rotation (a second secret with an overlap window) and scoped user
  tokens minted from the UI.
- Per-key rate limits and last-used reporting in `ListAPIKeys`.
- `privpb.Admin` support views across orgs: `ListMemberships` (`ListProjects`,
  `ListIssuers` and `ListCertificates` exist).
- Certificate hold removal and CRL delta support.
- Declarative partitioning of `certificate`/`revoked` once a tenant exceeds
  roughly 100M rows.
- Publishing CRLs and certificates to object storage and CDN.
- Idempotency keys on `SignCertificate` for RA retries.
- The least-privilege items of the signing plane (section 2.1): an
  invalidation broadcast of profile changes to every backend instance, a
  separate data protection key for issuer keys, DB roles per listener role,
  name constraints on tenant issuing CAs, and a method allowlist per
  service role.
