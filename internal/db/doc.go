// Package db defines the database interfaces of the service and constructs
// the PostgreSQL provider that implements them.
//
// OrgsReadonlyDb and OrgsDb own the access layer (users, logins, orgs,
// projects, memberships, invites, API keys, events); CaReadonlyDb and CaDb
// own the CA data plane (issuers, trust anchors, profiles, certificates,
// revocations, CRLs, the approval policies and the ceremonies). Provider
// implements all of them:
//
//	p, err := db.New(cfg.SQL.DataSource, os.DirFS(cfg.SQL.MigrationsDir), 0, 0, flake.DefaultIDGenerator)
//	if err != nil {
//		return err
//	}
//	defer p.Close()
//	issuer, err := p.FindIssuer(ctx, orgID, projectID, "L2_CA")
//
// New runs the SQL migrations in the root of the file system it is given. The DB layer is
// plain CRUD: it never imports the authorization code, and the caller
// verifies that a row returned by ID belongs to the caller's org and
// project. The sentinel errors of the CA tables (ErrAlreadyRevoked,
// ErrStaleCrlNumber, ErrRootConflict, ErrCeremonyState, ErrOrgScopeRequired,
// ErrOrgRequired, ErrUpstreamCertificate, ErrIssuerKeyConflict,
// ErrFormerUpstream, ErrIssuerInUse, ErrKeyProviderChanged,
// ErrKeyProviderInUse, ErrTooManyKeyProviders) are compared with errors.Is, and
// so is ErrInviteRole of CreateInvite.
//
// A ceremony changes only through moves that carry their condition in the
// statement: DecideCeremony counts the approvals of a pending ceremony in a
// transaction that locks its row, ClaimCeremony takes the lease of an
// execution and CompleteCeremony ends it by that lease. A move that finds
// the ceremony in another state fails with ErrCeremonyState, and a second
// decision of the same person with a violation of UniqueCeremonyApproval.
//
// The key providers of an org change under a lock of the org that an authority
// operation shares (WithAuthorityTx), so none changes while an issuer is
// registered under it. UpdateKeyProvider stores credentials over the version
// of the row, and with the issuer, they were checked against. The profiles of an
// org change under the same exclusive lock, in the transaction that checks the
// issuers they serve (ListResponderIssuers).
//
// An issuer row with the status External is what an org has of an upstream
// CA: a CA above one of its issuers whose key is in another tier. The
// deployment serves one certificate and one CRL for a key identifier, and
// has one certificate for a key (spki_sha256, the SHA-256 of its
// SubjectPublicKeyInfo) under every identifier that a certificate gives it,
// so the statements that decide between an issuer with a key and the
// upstream CAs of orgs run under a lock of that key identifier and one of
// that key: RegisterUpstreamIssuers (ErrUpstreamCertificate for another
// certificate of a registered key or key identifier), RegisterIssuer and
// ActivateIssuer (ErrIssuerKeyConflict), ImportCrl (ErrStaleCrlNumber for a CRL that is
// not newer, as a StaleCrlError that names the last one) and DeleteUpstreamIssuer (ErrIssuerInUse while an issuer of
// the org is under the CA). The CRL goes with the last row orgs have of the
// CA and a record of it stays: ImportCrl then takes that same CRL again,
// once, or a newer one, and an older or a different one is stale. The key
// of that CA is not taken into the deployment then (ErrFormerUpstream): the
// record has no revocations, so the CRL cannot be continued.
package db
