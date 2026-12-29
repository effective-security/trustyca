BEGIN;

--- WARNING:
--- ALL times must be created as TYPE TIMESTAMP(3) WITH TIME ZONE

CREATE OR REPLACE FUNCTION trustyca.create_constraint_if_not_exists (
    s_name text, t_name text, c_name text, constraint_sql text
)
RETURNS void AS
$$
BEGIN
    -- Look for our constraint
    IF NOT EXISTS (SELECT constraint_name
                   FROM information_schema.constraint_column_usage
                   WHERE table_schema = s_name AND table_name = t_name AND constraint_name = c_name) THEN
        EXECUTE constraint_sql;
    END IF;
END;
$$ LANGUAGE plpgsql;

ALTER FUNCTION trustyca.create_constraint_if_not_exists(text, text, text, text) OWNER TO trustyca;

--
-- Login
--
CREATE TABLE IF NOT EXISTS trustyca.login
(
    id BIGINT NOT NULL,
    external_id VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    provider INTEGER NOT NULL,
    email VARCHAR(160) COLLATE pg_catalog."default" NOT NULL,
    email_verified BOOLEAN NOT NULL,
    name VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    access_token TEXT COLLATE pg_catalog."default" NOT NULL,
    refresh_token TEXT COLLATE pg_catalog."default" NOT NULL,
    token_expires_at TIMESTAMP(3) WITH TIME ZONE,
    count INTEGER NOT NULL DEFAULT 0,
    last_at TIMESTAMP(3) WITH TIME ZONE,
    CONSTRAINT login_pkey PRIMARY KEY (id)
);

ALTER TABLE trustyca.login
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_login_email
    ON trustyca.login USING btree
    (email COLLATE pg_catalog."default")
    ;

CREATE INDEX IF NOT EXISTS idx_login_last_at
    ON trustyca.login USING btree
    (last_at)
    ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_login_provider_email
    ON trustyca.login USING btree
    (provider,email COLLATE pg_catalog."default")
    ;

SELECT trustyca.create_constraint_if_not_exists(
    'trustyca',
    'login',
    'unique_login_provider_email',
    'ALTER TABLE trustyca.login ADD CONSTRAINT unique_login_provider_email UNIQUE USING INDEX idx_login_provider_email;');

--
-- USERS
--
CREATE TABLE IF NOT EXISTS trustyca.user
(
    id bigint NOT NULL,
    email VARCHAR(160) COLLATE pg_catalog."default" NOT NULL,
    email_verified boolean NOT NULL,
    name VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    CONSTRAINT user_pkey PRIMARY KEY (id)
);

ALTER TABLE trustyca.user
    OWNER TO trustyca;

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_email
    ON trustyca.user USING btree
    (email COLLATE pg_catalog."default")
    ;

SELECT trustyca.create_constraint_if_not_exists(
    'trustyca',
    'user',
    'unique_user_email',
    'ALTER TABLE trustyca.user ADD CONSTRAINT unique_user_email UNIQUE USING INDEX idx_user_email;');

--
-- Orgs
--

CREATE TABLE IF NOT EXISTS trustyca.org
(
    id bigint NOT NULL,
    alias VARCHAR(32) COLLATE pg_catalog."default" NOT NULL,
    name VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    description TEXT COLLATE pg_catalog."default" NULL,
    status INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT org_pkey PRIMARY KEY (id)
);

ALTER TABLE trustyca.org
    OWNER TO trustyca;

CREATE UNIQUE INDEX IF NOT EXISTS idx_org_alias
    ON trustyca.org USING btree
    (alias);

-- the orgs listed by name, then by id: a cursor page continues past (name, id)
CREATE INDEX IF NOT EXISTS idx_org_name_id
    ON trustyca.org USING btree
    (name, id);

SELECT create_constraint_if_not_exists(
    'trustyca',
    'org',
    'unique_org_alias',
    'ALTER TABLE trustyca.org ADD CONSTRAINT unique_org_alias UNIQUE USING INDEX idx_org_alias;');

--
-- Projects
--
-- A project owns a collection of resources governed by a common access
-- policy. Membership, invite, event and CA data-plane tables carry
-- (org_id, project_id); project_id IS NULL means the row is org scope.
--
CREATE TABLE IF NOT EXISTS trustyca.project
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL REFERENCES trustyca.org ON DELETE CASCADE,
    alias VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    name VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    description TEXT COLLATE pg_catalog."default" NULL,
    status INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT project_pkey PRIMARY KEY (id),
    CONSTRAINT unique_project_org_alias UNIQUE (org_id, alias),
    -- allows composite FKs (org_id, project_id) that guarantee a project
    -- reference always belongs to the referencing row's org
    CONSTRAINT unique_project_org_id UNIQUE (org_id, id)
);

ALTER TABLE trustyca.project
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_project_org_status
    ON trustyca.project USING btree
    (org_id, status);

-- the projects of every org listed by name, then by id (the support list
-- across orgs); the projects of one org are bounded by idx_project_org_status
CREATE INDEX IF NOT EXISTS idx_project_name_id
    ON trustyca.project USING btree
    (name, id);

--
-- Memberships
--
-- An explicit role assignment (org_id, project_id, user_id, role):
-- project_id IS NULL: explicit org-wide grant, inherited by every current and
-- future project of the org.
-- project_id IS NOT NULL: explicit grant restricted to the project. Grants are
-- additive: effective project permissions are the union of the inherited
-- org-wide grant and the project grant.
-- A user has at most one row per scope, hence NULLS NOT DISTINCT.
-- The composite FK guarantees the project belongs to the membership's org.
--
CREATE TABLE IF NOT EXISTS trustyca.membership
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL REFERENCES trustyca.org ON DELETE CASCADE,
    project_id BIGINT NULL,
    user_id BIGINT NOT NULL REFERENCES trustyca.user ON DELETE CASCADE,
    role INTEGER NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT membership_pkey PRIMARY KEY (id),
    CONSTRAINT unique_membership_org_project_user UNIQUE NULLS NOT DISTINCT (org_id, project_id, user_id),
    CONSTRAINT fk_membership_project FOREIGN KEY (org_id, project_id)
        REFERENCES trustyca.project (org_id, id) ON DELETE CASCADE
);

ALTER TABLE trustyca.membership
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_membership_org_project
    ON trustyca.membership USING btree
    (org_id, project_id);

CREATE INDEX IF NOT EXISTS idx_membership_user_id
    ON trustyca.membership USING btree
    (user_id);

--
-- Invites
--
-- project_id IS NULL: org-wide invite; otherwise the invite grants a project
-- membership when accepted. Expired invites grant nothing and are skipped on
-- acceptance.
--
CREATE TABLE IF NOT EXISTS trustyca.invite
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL REFERENCES trustyca.org ON DELETE CASCADE,
    project_id BIGINT NULL,
    inviter_id BIGINT NOT NULL REFERENCES trustyca.user ON DELETE CASCADE,
    email VARCHAR(160) COLLATE pg_catalog."default" NOT NULL,
    role INTEGER NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMP(3) WITH TIME ZONE NULL,
    CONSTRAINT invite_pkey PRIMARY KEY (id),
    CONSTRAINT unique_invite_org_project_email UNIQUE NULLS NOT DISTINCT (org_id, project_id, email),
    CONSTRAINT fk_invite_project FOREIGN KEY (org_id, project_id)
        REFERENCES trustyca.project (org_id, id) ON DELETE CASCADE
);

ALTER TABLE trustyca.invite
    OWNER to trustyca;


CREATE INDEX IF NOT EXISTS idx_invite_org_project
    ON trustyca.invite USING btree
    (org_id, project_id);

CREATE INDEX IF NOT EXISTS idx_invite_email
    ON trustyca.invite USING btree
    (email);

CREATE VIEW trustyca.vw_membership_info AS
SELECT 
    m.id, 
    m.org_id, 
    m.project_id,
    o.alias AS org_alias, 
    o.name AS org_name, 
    o.status AS org_status,
    COALESCE(t.alias, '') AS project_alias,
    COALESCE(t.name, '') AS project_name,
    u.id AS user_id, 
    u.email, 
    u.name,
    m.role, 
    m.created_at
FROM trustyca.membership m
LEFT JOIN trustyca.org o ON m.org_id = o.id
LEFT JOIN trustyca.project t ON m.project_id = t.id
LEFT JOIN trustyca.user u ON m.user_id = u.id;


--
-- API Keys
--
CREATE TABLE IF NOT EXISTS trustyca.apikey
(
    id bigint NOT NULL,
    org_id bigint NOT NULL REFERENCES trustyca.org ON DELETE CASCADE,
    project_id BIGINT NULL,
    key VARCHAR(128) COLLATE pg_catalog."default" NOT NULL,
    secret VARCHAR(128) COLLATE pg_catalog."default" NOT NULL,
    label VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    scopes VARCHAR(64)[] COLLATE pg_catalog."default" NOT NULL DEFAULT '{}'::character varying[],
    metadata JSONB NULL DEFAULT '{}'::jsonb,
    status INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMP(3) WITH TIME ZONE NULL,
    used_at TIMESTAMP(3) WITH TIME ZONE NULL,
    used_count INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT apikey_pkey PRIMARY KEY (id),
    CONSTRAINT apikey_key UNIQUE (key),
    -- a project scoped key must belong to a project of the same org;
    -- deleting the project deletes its keys
    CONSTRAINT fk_apikey_project FOREIGN KEY (org_id, project_id)
        REFERENCES trustyca.project (org_id, id) ON DELETE CASCADE
);

ALTER TABLE trustyca.apikey
    OWNER to trustyca;

-- list keys of an org or a project
CREATE INDEX IF NOT EXISTS idx_apikey_org_project
    ON trustyca.apikey USING btree
    (org_id, project_id);

--
--
-- Events
--
CREATE TABLE IF NOT EXISTS trustyca.event
(
    id BIGINT NOT NULL,
    org_id BIGINT REFERENCES trustyca.org ON DELETE CASCADE,
    project_id BIGINT NULL REFERENCES trustyca.project ON DELETE CASCADE,
    type INTEGER NOT NULL,
    title VARCHAR(256) COLLATE pg_catalog."default" NOT NULL,
    description TEXT COLLATE pg_catalog."default" NULL,
    metadata JSONB NOT NULL DEFAULT '{}',
    ref_id BIGINT NULL,
    email VARCHAR(160) COLLATE pg_catalog."default" NULL,
    source VARCHAR(256) COLLATE pg_catalog."default" NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT event_pkey PRIMARY KEY (id)
);

ALTER TABLE trustyca.event
    OWNER to trustyca;

CREATE INDEX IF NOT EXISTS idx_event_org_id
    ON trustyca.event USING btree
    (org_id);

CREATE INDEX IF NOT EXISTS idx_event_org_created_id_desc
    ON trustyca.event USING btree (org_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_event_org_project_created_id_desc
    ON trustyca.event USING btree (org_id, project_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_event_type
    ON trustyca.event USING btree
    (type);

CREATE INDEX IF NOT EXISTS idx_event_email
    ON trustyca.event USING btree
    (email);

CREATE INDEX IF NOT EXISTS idx_event_org_ref_id
    ON trustyca.event USING btree
    (org_id, ref_id);



--
-- CA DATA PLANE
--
-- Tenancy: every CA table carries (org_id, project_id).
--   org_id is NOT NULL: every row belongs to an org. There is no platform
--   row; what a deployment shares with every org is its profile catalog,
--   which is files.
--   project_id IS NULL -> org scope row, governed by org-wide permissions
-- Unique keys that include tenancy columns use NULLS NOT DISTINCT so that a
-- label is unique within its scope.
-- CA tables intentionally do NOT have FK to org/project: certificates, revocations
-- and issuers are audit records and must survive tenant deletion (orgs are
-- soft-deleted via status). The service validates tenancy on write.
--

--
-- Root Certificates (trust anchors published by CIS)
--
CREATE TABLE IF NOT EXISTS trustyca.root_certificate
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    skid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    not_before TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    not_after TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    subject VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    sha256 VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    trust INTEGER NOT NULL,
    pem TEXT COLLATE pg_catalog."default" NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT root_certificate_pkey PRIMARY KEY (id),
    CONSTRAINT unique_root_certificate_sha256 UNIQUE (sha256)
);

ALTER TABLE trustyca.root_certificate
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_root_certificate_org
    ON trustyca.root_certificate USING btree
    (org_id);

CREATE INDEX IF NOT EXISTS idx_root_certificate_skid
    ON trustyca.root_certificate USING btree
    (skid COLLATE pg_catalog."default");

CREATE INDEX IF NOT EXISTS idx_root_certificate_notafter
    ON trustyca.root_certificate USING btree
    (not_after);

--
-- Key providers of the orgs: a cloud KMS account of an org that keeps the
-- keys of its issuers, for the org and all its projects (no project_id).
-- The providers of the deployment are its configuration and have no row.
-- config is JSON of model.KeyProviderConfig: the region or the key ring, the
-- ARN of a role and the public name of the credentials. credentials has the
-- secret ones wrapped by the data protection provider, bound to the id and
-- the org of the row; NULL for a role, which has no secret, and while the
-- org gave none.
-- external_id is the one the service chose for the roles of the row (AWS):
-- it never comes from the org and never changes.
-- updated_at is the version of the row: a change is stored only over the
-- version it was checked against, and each change makes a later one.
-- role_check (pb.KeyProviderCheck) is the result of the last scheduled check
-- of a role and checked_at its time: they are of the credentials in the row,
-- so a verification clears them, and storing them makes no new version.
--
CREATE TABLE IF NOT EXISTS trustyca.key_provider
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    name VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    description VARCHAR(1024) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    cloud INTEGER NOT NULL,
    status INTEGER NOT NULL,
    types BIGINT[] NOT NULL DEFAULT '{}'::bigint[],
    config JSONB NOT NULL DEFAULT '{}',
    external_id VARCHAR(64) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    credentials TEXT COLLATE pg_catalog."default" NULL,
    verified_at TIMESTAMP(3) WITH TIME ZONE NULL,
    role_check INTEGER NOT NULL DEFAULT 0,
    checked_at TIMESTAMP(3) WITH TIME ZONE NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT key_provider_pkey PRIMARY KEY (id),
    CONSTRAINT unique_key_provider_org_name UNIQUE (org_id, name),
    -- allows the composite FK of issuer, which guarantees that an issuer
    -- names a key provider of its own org
    CONSTRAINT unique_key_provider_org_id UNIQUE (org_id, id)
);

ALTER TABLE trustyca.key_provider
    OWNER TO trustyca;

--
-- Issuers (Root, Intermediate and Issuing CAs owned by a tenant)
--
-- key_provider_id is the key provider of the org that holds the key; NULL is
-- a provider of the deployment. It selects the provider, never the key URI.
-- key_provider/key_id reference the private key in a crypto provider
-- (AWS KMS, GCP KMS, PKCS#11). key_protected holds dataprotection-wrapped
-- key material only for software keys (dev/test or imported keys).
-- config is JSON of the issuer runtime settings (AIA/CRL/OCSP URLs and timings,
-- allowed profiles), see pb.IssuerConfig.
-- crl_number is the monotonic CRL number, bumped with every published CRL.
-- crl_sign says that the issuer signs CRLs: its certificate has the cRLSign
-- key usage, or no key usage extension. An issuer without it publishes no
-- CRL: another party does (the policy administrator of a STIR/SHAKEN
-- authority). It is set with the certificate, FALSE while Pending.
-- ca_profile is the label of the CA profile that signed the certificate, for
-- a root and for an issuer that a parent of its scope signed: what a request
-- that renews the issuer starts from. It is empty for a certificate that was
-- signed outside the scope (an activation, an import, an upstream CA) and
-- while Pending, and no query filters by it.
-- status 5 (External) is an upstream CA of the org: a CA above one of its
-- issuers whose key is not in the deployment. The row is the certificate
-- only: key_provider and key_id are empty, and crl_number is the number of
-- the CRL that was imported last.
-- spki_sha256 is the SHA-256 of the SubjectPublicKeyInfo of the key, in hex:
-- what names the key, before and after its certificate, while skid is the
-- identifier that a certificate gives it, by a method of its issuer. It is
-- set with the key of a Pending issuer and with every certificate.
-- skid and spki_sha256 are each unique among the issuers that have a key
-- here, and an org has one External row for a skid. Orgs under the same
-- upstream CA have a row each, with the same certificate: the service
-- refuses another certificate for a registered skid or a registered key,
-- and adds no External row for a skid or a key that has a key here.
-- label is shared by an issuer and the ones it replaced: a scope has one
-- Active (2), one Pending (1) and one External (5) issuer with a label, and
-- any number of Archived and Destroyed ones.
--
CREATE TABLE IF NOT EXISTS trustyca.issuer
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    label VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    type INTEGER NOT NULL,
    status INTEGER NOT NULL,
    parent_id BIGINT NULL,
    skid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    spki_sha256 VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    ikid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    serial_number VARCHAR(64) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    subject VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    issuer VARCHAR(260) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    sha256 VARCHAR(64) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    not_before TIMESTAMP(3) WITH TIME ZONE NULL,
    not_after TIMESTAMP(3) WITH TIME ZONE NULL,
    pem TEXT COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    chain_pem TEXT COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    root_pem TEXT COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    csr_pem TEXT COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    key_provider_id BIGINT NULL,
    key_provider VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    key_id VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    key_protected TEXT COLLATE pg_catalog."default" NULL,
    config JSONB NOT NULL DEFAULT '{}',
    crl_number BIGINT NOT NULL DEFAULT 0,
    crl_sign BOOLEAN NOT NULL DEFAULT FALSE,
    ca_profile VARCHAR(64) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT issuer_pkey PRIMARY KEY (id),
    CONSTRAINT fk_issuer_key_provider FOREIGN KEY (org_id, key_provider_id)
        REFERENCES trustyca.key_provider (org_id, id)
);

ALTER TABLE trustyca.issuer
    OWNER TO trustyca;

-- the issuers of a key provider of an org: the check of its deletion and of
-- its new credentials
CREATE INDEX IF NOT EXISTS idx_issuer_key_provider
    ON trustyca.issuer USING btree
    (org_id, key_provider_id)
    WHERE key_provider_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS unique_issuer_org_project_label
    ON trustyca.issuer USING btree
    (org_id, project_id, label COLLATE pg_catalog."default", status)
    NULLS NOT DISTINCT
    WHERE status IN (1, 2, 5);

-- the lookup of a label names no status: a retired issuer is found too, when
-- none holds the label
CREATE INDEX IF NOT EXISTS idx_issuer_org_project_label
    ON trustyca.issuer USING btree
    (org_id, project_id, label COLLATE pg_catalog."default");

CREATE UNIQUE INDEX IF NOT EXISTS unique_issuer_skid
    ON trustyca.issuer USING btree
    (skid COLLATE pg_catalog."default")
    WHERE status <> 5;

-- one issuer has a key, whatever key identifier a certificate gives it: an
-- issuer that is destroyed removes its key from the provider
CREATE UNIQUE INDEX IF NOT EXISTS unique_issuer_spki
    ON trustyca.issuer USING btree
    (spki_sha256 COLLATE pg_catalog."default")
    WHERE status <> 5;

CREATE UNIQUE INDEX IF NOT EXISTS unique_issuer_upstream
    ON trustyca.issuer USING btree
    (org_id, skid COLLATE pg_catalog."default")
    WHERE status = 5;

-- the lookups by key identifier name no status: the AIA routes find the
-- certificate of any issuer, a key here or not
CREATE INDEX IF NOT EXISTS idx_issuer_skid
    ON trustyca.issuer USING btree
    (skid COLLATE pg_catalog."default");

-- the rows of a key, whatever identifier their certificates give it: the
-- check of a registration names no status
CREATE INDEX IF NOT EXISTS idx_issuer_spki
    ON trustyca.issuer USING btree
    (spki_sha256 COLLATE pg_catalog."default");

CREATE INDEX IF NOT EXISTS idx_issuer_org_project_status
    ON trustyca.issuer USING btree
    (org_id, project_id, status);

CREATE INDEX IF NOT EXISTS idx_issuer_parent
    ON trustyca.issuer USING btree
    (parent_id);

CREATE INDEX IF NOT EXISTS idx_issuer_notafter
    ON trustyca.issuer USING btree
    (not_after);

--
-- Certificate profiles
--
-- config is JSON of pb.CertProfile (same shape as the YAML templates of the
-- profile catalog, etc/dev/profiles). issuer_label binds the profile to an issuer of
-- the same org; '*' allows any issuer that lists the profile in
-- config.allowed_profiles.
-- Resolution at sign time: (org, project, label) -> (org, 0, label).
--
CREATE TABLE IF NOT EXISTS trustyca.certificate_profile
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    label VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    issuer_label VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    status INTEGER NOT NULL,
    config JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_profile_pkey PRIMARY KEY (id),
    CONSTRAINT unique_certificate_profile_org_project_label UNIQUE NULLS NOT DISTINCT (org_id, project_id, label)
);

ALTER TABLE trustyca.certificate_profile
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_certificate_profile_org_issuer
    ON trustyca.certificate_profile USING btree
    (org_id, issuer_label COLLATE pg_catalog."default");

--
-- Certificates (issued end-entity and subordinate CA certificates)
--
-- Immutable except for label/metadata/locations/status. Rows are never
-- deleted by tenant lifecycle; retention of expired rows is a separate task.
-- High volume table: all tenant indexes lead with (org_id, project_id) so the
-- table can later be partitioned BY HASH (org_id) without changing queries.
--
CREATE TABLE IF NOT EXISTS trustyca.certificate
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    skid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    ikid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    serial_number VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    not_before TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    not_after TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    subject VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    issuer VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    sha256 VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    profile VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    label VARCHAR(260) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    locations VARCHAR(260)[] COLLATE pg_catalog."default" NOT NULL DEFAULT '{}'::character varying[],
    metadata JSONB NOT NULL DEFAULT '{}',
    pem TEXT COLLATE pg_catalog."default" NOT NULL,
    issuers_pem TEXT COLLATE pg_catalog."default" NOT NULL,
    status INTEGER NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT certificate_pkey PRIMARY KEY (id),
    CONSTRAINT unique_certificate_sha256 UNIQUE (sha256),
    CONSTRAINT unique_certificate_ikid_serial UNIQUE (ikid, serial_number)
);

ALTER TABLE trustyca.certificate
    OWNER TO trustyca;

-- listing newest first with keyset pagination on id: the org-wide list of
-- a tenant, and the list of one project. Without the org index the planner
-- walks the primary key backwards for the rows of an org, which reads the
-- whole table for a small tenant.
CREATE INDEX IF NOT EXISTS idx_certificate_org_id_desc
    ON trustyca.certificate USING btree
    (org_id, id DESC);

CREATE INDEX IF NOT EXISTS idx_certificate_org_project_id_desc
    ON trustyca.certificate USING btree
    (org_id, project_id, id DESC);

-- expiring certificates per tenant
CREATE INDEX IF NOT EXISTS idx_certificate_org_project_notafter
    ON trustyca.certificate USING btree
    (org_id, project_id, not_after);

-- the counts of the tenant summary: the certificates of an org or of a
-- project by status, and the Active ones whose validity ends within a
-- period, as index-only scans; the org-wide counts read every entry of the
-- org, a project's the entries of the project
CREATE INDEX IF NOT EXISTS idx_certificate_org_project_status_notafter
    ON trustyca.certificate USING btree
    (org_id, project_id, status, not_after);

-- listing per issuer within the org: an issuer belongs to one org, so the
-- org leads and a foreign key identifier finds nothing without a scan; the
-- support list across orgs resolves the org of the issuer first
CREATE INDEX IF NOT EXISTS idx_certificate_org_ikid_id_desc
    ON trustyca.certificate USING btree
    (org_id, ikid COLLATE pg_catalog."default", id DESC);

CREATE INDEX IF NOT EXISTS idx_certificate_skid
    ON trustyca.certificate USING btree
    (skid COLLATE pg_catalog."default");

-- the certificate status task marks expired certificates and applies the
-- retention across every tenant: status = Active AND not_after < now(), and
-- not_after < cutoff
CREATE INDEX IF NOT EXISTS idx_certificate_notafter
    ON trustyca.certificate USING btree
    (not_after);

--
-- Revoked certificates
--
-- ikid, serial_number and not_after are denormalized from certificate so a
-- CRL is built with a single index range scan: ikid = ? AND not_after > now().
--
CREATE TABLE IF NOT EXISTS trustyca.revoked
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    certificate_id BIGINT NOT NULL REFERENCES trustyca.certificate ON DELETE CASCADE,
    ikid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    serial_number VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    not_after TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    revoked_at TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    reason INTEGER NOT NULL,
    reason_text VARCHAR(260) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    CONSTRAINT revoked_pkey PRIMARY KEY (id),
    CONSTRAINT unique_revoked_certificate UNIQUE (certificate_id)
);

ALTER TABLE trustyca.revoked
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_revoked_ikid_notafter
    ON trustyca.revoked USING btree
    (ikid COLLATE pg_catalog."default", not_after);

CREATE INDEX IF NOT EXISTS idx_revoked_org_project_id_desc
    ON trustyca.revoked USING btree
    (org_id, project_id, id DESC);

-- OCSP and the revocation lookups address a revoked certificate by the key
-- identifier of its issuer and its serial number, which are unique per
-- certificate (unique_certificate_ikid_serial) and copied to the revocation.
CREATE UNIQUE INDEX IF NOT EXISTS idx_revoked_ikid_serial
    ON trustyca.revoked USING btree
    (ikid COLLATE pg_catalog."default", serial_number COLLATE pg_catalog."default");

--
-- Revoked certificates joined with their certificate rows.
--
-- id is the revocation ID (the keyset pagination key), certificate_id the
-- certificate. ListRevokedCertificates reads this view so a page of revoked
-- certificates is one query; CRL generation reads trustyca.revoked directly.
--
CREATE VIEW trustyca.vw_revoked_certificate AS
SELECT
    r.id,
    r.org_id,
    r.project_id,
    r.certificate_id,
    c.skid,
    c.ikid,
    c.serial_number,
    c.not_before,
    c.not_after,
    c.subject,
    c.issuer,
    c.sha256,
    c.profile,
    c.label,
    c.locations,
    c.metadata,
    c.pem,
    c.issuers_pem,
    c.status,
    c.created_at,
    r.revoked_at,
    r.reason,
    r.reason_text
FROM trustyca.revoked r
JOIN trustyca.certificate c ON c.id = r.certificate_id;

--
-- CRL (current CRL per issuer; replaced on every publish)
--
CREATE TABLE IF NOT EXISTS trustyca.crl
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    issuer_id BIGINT NOT NULL REFERENCES trustyca.issuer ON DELETE CASCADE,
    ikid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    crl_number BIGINT NOT NULL,
    this_update TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    next_update TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    issuer VARCHAR(260) COLLATE pg_catalog."default" NOT NULL,
    pem TEXT COLLATE pg_catalog."default" NOT NULL,
    locations VARCHAR(260)[] COLLATE pg_catalog."default" NOT NULL DEFAULT '{}'::character varying[],
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT crl_pkey PRIMARY KEY (id),
    CONSTRAINT unique_crl_ikid UNIQUE (ikid)
);

ALTER TABLE trustyca.crl
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_crl_next_update
    ON trustyca.crl USING btree
    (next_update);

--
-- Last CRL imported for an upstream CA, by its key identifier
-- The CRL of an upstream CA goes with the last External row orgs have of
-- it. This row stays, so that an org that comes under the CA again cannot
-- import an older CRL, one from before a revocation. It is written in the
-- transaction that imports a CRL and is never deleted.
-- pem_sha256 is the SHA-256 of the PEM text in crl.pem: that same CRL can be
-- imported again, and another list with its number and its time cannot.
-- reported_number is the number of the last CRL whose revoked issuers were
-- all reported to their orgs (revocation_report), and 0 after an import:
-- the crl_renewal task reads only the CRLs with a greater number.
-- Global by design, without org_id: the deployment has one CRL for a key
-- identifier, whichever org imports it. One small row per upstream CA.
--
CREATE TABLE IF NOT EXISTS trustyca.last_crl
(
    ikid VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    crl_number BIGINT NOT NULL,
    this_update TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    pem_sha256 VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    reported_number BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT last_crl_pkey PRIMARY KEY (ikid)
);

ALTER TABLE trustyca.last_crl
    OWNER TO trustyca;

--
-- Revocation reports: the last report to the org of an issuer that the CRL
-- of the CA above it lists. crl_number is the number of that CRL: the issuer
-- is reported once for each CRL that lists it, while it is in use, by the
-- import of the CRL or, when that was cut off, by the crl_renewal task. The
-- row is written with the event of the report, in one transaction, and goes
-- with the issuer.
--
CREATE TABLE IF NOT EXISTS trustyca.revocation_report
(
    issuer_id BIGINT NOT NULL REFERENCES trustyca.issuer ON DELETE CASCADE,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    crl_number BIGINT NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT revocation_report_pkey PRIMARY KEY (issuer_id),
    CONSTRAINT fk_revocation_report_project FOREIGN KEY (org_id, project_id)
        REFERENCES trustyca.project (org_id, id) ON DELETE CASCADE
);

ALTER TABLE trustyca.revocation_report
    OWNER TO trustyca;

--
-- Approval policy (dual control of the ceremonies)
-- project_id IS NULL: the policy of the org, which applies to the org-wide
-- authorities and to the projects that set none.
-- approvals is the number of different people who approve a ceremony; the
-- one who asks is one of them. ceremony_ttl is in seconds.
-- A scope without a row has the default policy: one approval.
--
CREATE TABLE IF NOT EXISTS trustyca.ca_policy
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL REFERENCES trustyca.org ON DELETE CASCADE,
    project_id BIGINT NULL,
    approvals INTEGER NOT NULL,
    ceremony_ttl BIGINT NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT ca_policy_pkey PRIMARY KEY (id),
    CONSTRAINT unique_ca_policy_org_project UNIQUE NULLS NOT DISTINCT (org_id, project_id),
    CONSTRAINT fk_ca_policy_project FOREIGN KEY (org_id, project_id)
        REFERENCES trustyca.project (org_id, id) ON DELETE CASCADE,
    CONSTRAINT check_ca_policy_approvals CHECK (approvals >= 1),
    CONSTRAINT check_ca_policy_ceremony_ttl CHECK (ceremony_ttl > 0)
);

ALTER TABLE trustyca.ca_policy
    OWNER TO trustyca;

--
-- Ceremonies: one operation on an authority with its approvals and its
-- record. It is a record, like a certificate: no key to org or project.
-- request is the frozen request as it was encoded (protobuf), and digest the
-- SHA-256 of those bytes in hex: what is approved is what is executed. It is
-- BYTEA, not JSONB, which rewrites the text and would change the digest.
-- required is the number of approvals the policy asked for at creation.
-- A row past expires_at that was not executed is Expired: the status column
-- is not rewritten, every move checks the time.
-- locked_until is the lease of the execution that runs: only one call
-- executes a ceremony, and a lease that lapsed (a process that died) lets
-- it be executed again.
-- ref_id is what the execution made or changed: an issuer, or the
-- certificate record of a signing step.
--
CREATE TABLE IF NOT EXISTS trustyca.ceremony
(
    id BIGINT NOT NULL,
    org_id BIGINT NOT NULL,
    project_id BIGINT NULL,
    type INTEGER NOT NULL,
    status INTEGER NOT NULL,
    label VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    description VARCHAR(1024) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    request BYTEA NOT NULL,
    digest VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    preview JSONB NOT NULL DEFAULT '{}',
    required INTEGER NOT NULL,
    requested_by BIGINT NOT NULL,
    requester VARCHAR(160) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    ref_id BIGINT NULL,
    error VARCHAR(1024) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    expires_at TIMESTAMP(3) WITH TIME ZONE NOT NULL,
    locked_until TIMESTAMP(3) WITH TIME ZONE NULL,
    executed_at TIMESTAMP(3) WITH TIME ZONE NULL,
    executed_by VARCHAR(160) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT ceremony_pkey PRIMARY KEY (id)
);

ALTER TABLE trustyca.ceremony
    OWNER TO trustyca;

CREATE INDEX IF NOT EXISTS idx_ceremony_org_id
    ON trustyca.ceremony USING btree
    (org_id, id DESC);

CREATE INDEX IF NOT EXISTS idx_ceremony_org_project_id
    ON trustyca.ceremony USING btree
    (org_id, project_id, id DESC);

--
-- Decisions about a ceremony: one row per person, never changed.
-- principal is who decided, by identity ("user:{id}"), so that a person
-- counts once; email is the one of that time, for the record.
-- digest is the digest of the request the person decided about.
--
CREATE TABLE IF NOT EXISTS trustyca.ceremony_approval
(
    id BIGINT NOT NULL,
    ceremony_id BIGINT NOT NULL REFERENCES trustyca.ceremony ON DELETE CASCADE,
    org_id BIGINT NOT NULL,
    principal VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    email VARCHAR(160) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    decision INTEGER NOT NULL,
    comment VARCHAR(1024) COLLATE pg_catalog."default" NOT NULL DEFAULT '',
    digest VARCHAR(64) COLLATE pg_catalog."default" NOT NULL,
    created_at TIMESTAMP(3) WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT ceremony_approval_pkey PRIMARY KEY (id),
    CONSTRAINT unique_ceremony_approval_principal UNIQUE (ceremony_id, principal)
);

ALTER TABLE trustyca.ceremony_approval
    OWNER TO trustyca;

COMMIT;
