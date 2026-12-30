package db

import (
	"context"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/pkg/flake"

	// register Postgres driver
	_ "github.com/lib/pq"
	// register file driver for migration
	_ "github.com/golang-migrate/migrate/v4/source/file"
)

//go:generate mockgen -source=trustycadb.go -destination=../../mocks/mocktrustycadb/trustycadb_mock.gen.go -package mocktrustycadb

// OrgsReadonlyDb defines an interface for Read operations on Orgs
type OrgsReadonlyDb interface {
	xdb.IDGenerator

	// GetUser returns User
	GetUser(ctx context.Context, id uint64) (*model.User, error)
	// GetUserByEmail returns User
	GetUserByEmail(ctx context.Context, email string) (*model.User, error)
	// IsEmailAdmitted tells whether the address is the one of a user or of
	// an invite that is not expired, in one statement and without their
	// rows: what admits an address to the login by email
	IsEmailAdmitted(ctx context.Context, email string) (bool, error)
	// GetLogin returns a login by ID
	GetLogin(ctx context.Context, id uint64) (*model.Login, error)
	// GetLoginsByEmail returns Logins
	GetLoginsByEmail(ctx context.Context, email string) (model.LoginSlice, error)

	// GetOrg returns Org
	GetOrg(ctx context.Context, id uint64) (*model.Org, error)
	// FindOrg returns Org by alias
	FindOrg(ctx context.Context, alias string) (*model.Org, error)
	// ListOrgs lists orgs
	ListOrgs(ctx context.Context, req *query.ListOrgsRequest) (*model.OrgResult, error)
	// GetUserOrgs gets the orgs for a user
	GetUserOrgs(ctx context.Context, userID uint64) (model.OrgSlice, error)

	// GetProject returns Project by ID
	GetProject(ctx context.Context, id uint64) (*model.Project, error)
	// FindProject returns Project by org and alias
	FindProject(ctx context.Context, orgID uint64, alias string) (*model.Project, error)
	// ListProjects lists projects of an org
	ListProjects(ctx context.Context, req *query.ListProjectsRequest) (*model.ProjectResult, error)

	// GetUserMemberships returns all grants of a user in active orgs
	GetUserMemberships(ctx context.Context, userID uint64) (model.MembershipInfoSlice, error)
	// ListMemberships lists memberships of the requested scope
	ListMemberships(ctx context.Context, req *query.ListMembershipsRequest) (model.MembershipInfoSlice, error)
	// CountMembers counts the different users with one of the roles at a
	// scope of an org: org-wide and, with a project, in the project
	CountMembers(ctx context.Context, req *query.CountMembersRequest) (uint32, error)

	// GetInvite returns an invite by ID
	GetInvite(ctx context.Context, id uint64) (*model.Invite, error)
	// GetInviteByOrgAndEmail returns an invite by org, scope and email;
	// projectID 0 returns the org-wide invite
	GetInviteByOrgAndEmail(ctx context.Context, orgID, projectID uint64, email string) (*model.Invite, error)
	// GetOrgInvites returns invites of all scopes for an org
	GetOrgInvites(ctx context.Context, orgID uint64) (model.InviteSlice, error)
	// GetUserInvites returns invites for a user's email
	GetUserInvites(ctx context.Context, email string) (model.InviteSlice, error)

	// ListEvents returns events
	ListEvents(ctx context.Context, r *query.ListEventsRequest) (*model.EventResult, error)
	// GetEvent returns Event
	GetEvent(ctx context.Context, id uint64) (*model.Event, error)

	// ListAPIKeys lists API keys
	ListAPIKeys(ctx context.Context, req *query.ListAPIKeysRequest) (*model.APIKeyResult, error)
	// GetAPIKey returns an API key of the org by ID, whatever its status and
	// expiry are, and counts nothing
	GetAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error)
}

// OrgsDb defines an interface for CRUD operations on Orgs
type OrgsDb interface {
	OrgsReadonlyDb

	// LoginUser registers the login and its user. Only the first login of a
	// new user returns the login and the user with the same ID.
	LoginUser(ctx context.Context, login *model.Login) (*model.Login, *model.User, error)
	// DeleteUserByEmail deletes user and logins
	DeleteUserByEmail(ctx context.Context, email string) (map[string]int64, error)
	// DeleteUser deletes user and logins by user ID
	DeleteUser(ctx context.Context, id uint64) (map[string]int64, error)
	// UpdateUser updates a user's profile
	UpdateUser(ctx context.Context, id uint64, name string, emailVerified bool) (*model.User, error)
	// DeleteLogin deletes a single login by ID
	DeleteLogin(ctx context.Context, id uint64) (int64, error)

	// RegisterOrg registers a new org
	RegisterOrg(ctx context.Context, org *model.Org, ownerID uint64) (*model.Org, error)
	// UpdateOrg updates an org
	UpdateOrg(ctx context.Context, req *query.UpdateOrgRequest) (*model.Org, error)
	// DeactivateOrg sets the status of an org Inactive and deletes the
	// pending invitations of the org and of its projects, in one
	// transaction: an invitation ends with its org
	DeactivateOrg(ctx context.Context, id uint64) (*model.Org, error)
	// DeleteOrg deletes an org and all its projects and members
	DeleteOrg(ctx context.Context, id uint64) (map[string]int64, error)

	// RegisterProject creates a project in an org
	RegisterProject(ctx context.Context, project *model.Project) (*model.Project, error)
	// UpdateProject updates a project's name, description or status
	UpdateProject(ctx context.Context, req *query.UpdateProjectRequest) (*model.Project, error)
	// DeactivateProject sets the status of a project of the org Inactive and
	// deletes its pending invitations, in one transaction. A project of
	// another org is not found.
	DeactivateProject(ctx context.Context, orgID, id uint64) (*model.Project, error)

	// AddMember adds a member to an org (empty ProjectID) or to a project
	AddMember(ctx context.Context, member *model.Membership) (*model.Membership, error)
	// UpdateMemberRole updates the role of a membership at the given scope
	UpdateMemberRole(ctx context.Context, req *query.UpdateMemberRoleRequest) (*model.Membership, error)
	// DeleteMember deletes memberships at the requested scope
	DeleteMember(ctx context.Context, r *query.DeleteMemberRequest) (int64, error)

	// CreateInvite creates or updates an invite for a user to join an org
	// (empty ProjectID) or a project. The org must not be Inactive, and the
	// project must be Active and of the org: otherwise the error is not
	// found (IsNotFound) and nothing is stored, also when the scope is
	// deleted beside the call (DeactivateOrg, DeactivateProject).
	// A pending invite of the address at the scope is replaced when its role
	// is one of replaces (nil: any role) or it has expired, and otherwise
	// stays as it is, with ErrInviteRole.
	CreateInvite(ctx context.Context, invite *model.Invite, replaces []pb.Role_Enum) (*model.Invite, error)
	// DeleteInviteByID deletes an invite by ID
	DeleteInviteByID(ctx context.Context, id uint64) (int64, error)
	// DeleteInvite deletes invites at the requested scope and returns the
	// deleted rows; the result is empty, without an error, when none matched,
	// also when an invite is there with a role the request does not name
	DeleteInvite(ctx context.Context, r *query.DeleteInviteRequest) (model.InviteSlice, error)
	// AcceptInvite accepts an org invite for a user
	AcceptInvite(ctx context.Context, inviteID, userID uint64) (*model.Membership, error)
	// AcceptInvites moves the pending invites for a user's email to grants
	// and returns the grants it created; each invite is accepted in a
	// transaction of its own
	AcceptInvites(ctx context.Context, user *model.User) (model.MembershipSlice, error)

	// CreateEvent returns new Event
	CreateEvent(ctx context.Context, m *model.Event) (*model.Event, error)
	// TryCreateEvent creates the event asynchronously and logs failures
	TryCreateEvent(evt *model.Event)

	// UseAPIKey counts a use of an API key of the org that is active and has
	// not expired: it increments the used count, sets the used at time and
	// returns the row. A key that is not there, is not active or has expired,
	// by the clock of the DB once the row is locked, is not found, and
	// nothing is counted. The caller verifies the key that GetAPIKey returns
	// before it counts.
	UseAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error)
	// RegisterAPIKey inserts a new API key into the database
	RegisterAPIKey(ctx context.Context, m *model.APIKey) (*model.APIKey, error)
	// UpdateAPIKey updates an API key
	// DeleteAPIKey deletes an API key
	DeleteAPIKey(ctx context.Context, orgID, id uint64) (int64, error)
	// TODO: implement UpdateAPIKey: label, scopes, metadata, expires_at
	// for now delete and create new
	// UpdateAPIKey(ctx context.Context, req *query.UpdateAPIKeyRequest) (*model.APIKey, error)
}

// CaReadonlyDb defines an interface for Read operations on the CA tables:
// issuers, trust anchors, profiles, certificates, revocations and CRLs.
// Every row belongs to an org (org_id is NOT NULL). A Get by ID returns
// the row of any scope and the caller verifies its org and project; a Find
// by label requires the org (ErrOrgRequired); a List names its org scope
// (OrgID or AllOrgs) or fails with ErrOrgScopeRequired.
type CaReadonlyDb interface {
	xdb.IDGenerator

	// GetIssuer returns an issuer by ID
	GetIssuer(ctx context.Context, id uint64) (*model.Issuer, error)
	// FindIssuer returns the issuer of the exact scope and label: the org
	// is required, a zero projectID is the org scope. Issuers share a label
	// after a renewal: it is the Active one, else the Pending one, else the
	// newest
	FindIssuer(ctx context.Context, orgID, projectID uint64, label string) (*model.Issuer, error)
	// GetLabelIssuers returns the issuers that hold the label in the exact
	// scope, at most two: the Active one, then the Pending one
	GetLabelIssuers(ctx context.Context, orgID, projectID uint64, label string) (model.IssuerSlice, error)
	// ListResponderIssuers lists the issuers with a key that have the
	// profile of the scope and label of the request as their delegated OCSP
	// responder, newest first; a zero ProjectID is the org scope, whose
	// profile the projects without one of the label have too
	ListResponderIssuers(ctx context.Context, req *query.ListResponderIssuersRequest) (*model.ResponderIssuerResult, error)
	// GetIssuerBySKID returns the issuer by its Subject Key Identifier, which
	// is the IKID of the certificates and CRLs it issued: the issuer that
	// has the key in the deployment, or else the oldest row of an upstream
	// CA, which every org under it has with the same certificate
	GetIssuerBySKID(ctx context.Context, skid string) (*model.Issuer, error)
	// GetOrgIssuerBySKID returns the issuer of the org with the Subject Key
	// Identifier: the issuer with the key, or the row the org has of an
	// upstream CA
	GetOrgIssuerBySKID(ctx context.Context, orgID uint64, skid string) (*model.Issuer, error)
	// ListSignedIssuers lists the issuers of every org that name the CA of
	// the request, newest first, by the serial numbers of their certificates:
	// the ones a CRL of that CA lists and that were not reported for it
	// (ReportRevokedIssuer). A name is not proof of who signed a
	// certificate: the caller verifies that
	ListSignedIssuers(ctx context.Context, req *query.ListSignedIssuersRequest) (*model.SignedIssuerResult, error)
	// ListIssuers lists issuers, newest first
	ListIssuers(ctx context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error)
	// CountIssuers counts the issuers of an org by lifecycle status, for the
	// org, one of its projects or the visible projects of the request; a
	// status without issuers has no entry
	CountIssuers(ctx context.Context, req *query.CountIssuersRequest) (model.IssuerCounts, error)

	// GetKeyProvider returns a key provider of the org, by ID
	GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error)
	// GetOrgKeyProviders returns the key providers of the org, oldest first,
	// at most model.MaxKeyProviders
	GetOrgKeyProviders(ctx context.Context, orgID uint64) (model.KeyProviderSlice, error)
	// GetKeyProviderIssuer returns the issuer whose key proves that
	// credentials reach the account of the key provider: the newest Active
	// one, else the newest one that is not Destroyed
	GetKeyProviderIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error)
	// ListRoleKeyProviders lists the Active key providers of every org whose
	// credentials are a role, newest first
	ListRoleKeyProviders(ctx context.Context, req *query.ListRoleKeyProvidersRequest) (*model.KeyProviderResult, error)

	// GetRoot returns a trust anchor by ID
	GetRoot(ctx context.Context, id uint64) (*model.RootCertificate, error)
	// ListRoots lists trust anchors, newest first
	ListRoots(ctx context.Context, req *query.ListRootsRequest) (*model.RootCertificateResult, error)

	// GetProfile returns a certificate profile by ID
	GetProfile(ctx context.Context, id uint64) (*model.CertificateProfile, error)
	// FindProfile returns the profile of the exact scope and label: the
	// org is required, a zero projectID is the org scope
	FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error)
	// ListProfiles lists certificate profiles, newest first
	ListProfiles(ctx context.Context, req *query.ListProfilesRequest) (*model.CertificateProfileResult, error)

	// GetCertificate returns a certificate by ID
	GetCertificate(ctx context.Context, id uint64) (*model.Certificate, error)
	// GetCertificateBySha256 returns a certificate by its hex encoded
	// SHA-256 thumbprint
	GetCertificateBySha256(ctx context.Context, sha256 string) (*model.Certificate, error)
	// GetCertificateByIssuerSerial returns a certificate by the key
	// identifier of its issuer and its serial number
	GetCertificateByIssuerSerial(ctx context.Context, ikid, serial string) (*model.Certificate, error)
	// ListCertificates lists certificates, newest first
	ListCertificates(ctx context.Context, req *query.ListCertificatesRequest) (*model.CertificateResult, error)
	// CountCertificates counts the certificates of an org by status, and the
	// Active ones whose validity ends within the periods of the request,
	// for the org, one of its projects or the visible projects of the
	// request
	CountCertificates(ctx context.Context, req *query.CountCertificatesRequest) (*model.CertificateCounts, error)

	// GetRevoked returns the revocation of a certificate by its ID, or by the
	// key identifier of its issuer and its serial number
	GetRevoked(ctx context.Context, req *query.GetRevokedRequest) (*model.Revoked, error)
	// ListRevoked lists revocations, newest first; a CRL is built from the
	// revocations of an issuer that are still valid
	ListRevoked(ctx context.Context, req *query.ListRevokedRequest) (*model.RevokedResult, error)
	// ListRevokedCertificates lists revoked certificates with their
	// certificate columns, newest revocation first
	ListRevokedCertificates(ctx context.Context, req *query.ListRevokedCertificatesRequest) (*model.RevokedCertificateResult, error)

	// GetCrl returns the current CRL of the issuer with the key identifier
	GetCrl(ctx context.Context, ikid string) (*model.Crl, error)
	// GetCrls returns the current CRLs of the issuers with the key
	// identifiers, in any order; an issuer without a CRL has none in the
	// result. The list is bounded by the caller: a page of issuers.
	GetCrls(ctx context.Context, ikids []string) ([]*model.Crl, error)
	// ListUnreportedCrls lists the stored CRLs of the upstream CAs of every
	// org whose report is not complete, newest first: the issuers they
	// revoke, if any, may not have been reported to their orgs
	ListUnreportedCrls(ctx context.Context, req *query.ListUnreportedCrlsRequest) (*model.UnreportedCrlResult, error)
	// ListCrls lists the current CRLs, newest first
	ListCrls(ctx context.Context, req *query.ListCrlsRequest) (*model.CrlResult, error)
	// ListCrlStates lists the issuers of an org with the lifecycle statuses
	// of the request, newest first, with the state of their current CRL:
	// the key identifier, the end of the validity, the settings and the
	// next update of the CRL, never a PEM (the tenant summary)
	ListCrlStates(ctx context.Context, req *query.ListCrlStatesRequest) (*model.CrlStateResult, error)

	// GetSummaryCounts reads the counts of the tenant summary at one
	// snapshot: a read-only REPEATABLE READ transaction runs the issuer
	// counts, the certificate counts and the pages of the CRL states, so
	// they agree with each other
	GetSummaryCounts(ctx context.Context, req *query.SummaryRequest) (*model.SummaryCounts, error)

	// GetPolicy returns the approval policy that applies to a scope: the
	// row of the project when it has one, else the row of the org; not
	// found when neither is set (model.DefaultPolicy). The org is
	// required, a zero projectID is the org scope.
	GetPolicy(ctx context.Context, orgID, projectID uint64) (*model.CaPolicy, error)
	// GetCeremony returns a ceremony by ID
	GetCeremony(ctx context.Context, id uint64) (*model.Ceremony, error)
	// GetCeremonyApprovals returns the decisions for selected ceremonies,
	// oldest first. The list is bounded by the caller: a ceremony,
	// or a page of them.
	GetCeremonyApprovals(ctx context.Context, req *query.GetCeremonyApprovalsRequest) (model.CeremonyApprovalSlice, error)
	// ListCeremonies lists ceremonies, newest first
	ListCeremonies(ctx context.Context, req *query.ListCeremoniesRequest) (*model.CeremonyResult, error)
}

// AuthorityTx exposes the writes that can commit with a ceremony result.
type AuthorityTx = pgsql.AuthorityTx

// StaleCrlError is the ErrStaleCrlNumber of ImportCrl, with the number and
// the time of the last CRL that was imported for the upstream CA
type StaleCrlError = pgsql.StaleCrlError

// CaDb defines an interface for CRUD operations on the CA tables.
// Every mutation of an existing row names the org of the row, so a row of
// another org is not found or not deleted. State changes that must agree are one transaction: a
// certificate and its issue event, a root issuer and its trust anchor, a
// revocation and the certificate status, a CRL and the issuer's CRL number.
type CaDb interface {
	// WithAuthorityTx holds the lock of the org through the operation and its
	// result. Operations share it; a change of what they check, the approval
	// policy or a profile, is exclusive.
	WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(pgsql.AuthorityTx) error) error
	CaReadonlyDb

	// RegisterIssuer inserts an issuer: a Pending one with its CSR, any
	// other status with its certificate. A root issuer requires its anchor,
	// its certificate as a trust anchor of its org, registered in the same
	// transaction as RegisterRoot does; any other issuer takes nil. The key
	// or the key identifier of an upstream CA fails with
	// ErrIssuerKeyConflict, the key identifier of a former upstream CA with
	// an imported CRL with ErrFormerUpstream, and a key that an issuer has,
	// under any key identifier, with a violation of UniqueIssuerSkid or
	// UniqueIssuerSpki.
	RegisterIssuer(ctx context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error)
	// UpdateIssuer changes the lifecycle status or the runtime settings of
	// an issuer; Destroyed also clears the protected key material
	UpdateIssuer(ctx context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error)
	// ArchiveIssuer moves an Active issuer of the org to Archived, for the
	// issuer that replaces it; an issuer that is not Active is not found
	ArchiveIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error)
	// ActivateIssuer sets the certificate of a Pending issuer of the model's
	// org, clears its CSR and makes it Active; an issuer that is not
	// Pending is not found. It refuses the key identifiers that
	// RegisterIssuer refuses
	ActivateIssuer(ctx context.Context, m *model.Issuer) (*model.Issuer, error)
	// DeletePendingIssuer deletes an issuer of the org that is still
	// Pending and returns its row; an issuer that is not Pending is not
	// found, so one activated in the meantime is kept
	DeletePendingIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error)
	// DeleteIssuer deletes an issuer and its current CRL; the certificates
	// it issued are kept
	DeleteIssuer(ctx context.Context, orgID, id uint64) (int64, error)
	// LockIssuerKeys holds, until the transaction of WithAuthorityTx ends,
	// the locks of the key identifiers and of the keys of the rows: an
	// operation that registers an issuer and its upstream CAs calls it
	// first with all of them, so that two operations that need the same
	// keys take the locks in one order and do not wait for each other. It
	// fails outside a transaction
	LockIssuerKeys(ctx context.Context, rows []*model.Issuer) error
	// RegisterUpstreamIssuers stores the upstream CAs of an org, the CAs
	// above one of its issuers whose keys are not in the deployment, as
	// External rows, and returns the ones it inserted; inside
	// WithAuthorityTx they commit with the issuer. A CA the org has, or
	// whose key an issuer of the deployment has, is skipped; another
	// certificate for a registered key or key identifier fails with
	// ErrUpstreamCertificate
	RegisterUpstreamIssuers(ctx context.Context, rows []*model.Issuer) ([]*model.Issuer, error)
	// DeleteUpstreamIssuer deletes the row an org has of an upstream CA
	// and returns it; a row that is not External is not found, and one an
	// issuer of the org is under fails with ErrIssuerInUse. The CRL stays
	// while another org has the upstream CA
	DeleteUpstreamIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error)

	// RegisterKeyProvider inserts a key provider of an org; one more than
	// model.MaxKeyProviders fails with ErrTooManyKeyProviders
	RegisterKeyProvider(ctx context.Context, m *model.KeyProvider) (*model.KeyProvider, error)
	// UpdateKeyProvider stores the verified credentials of a key provider and
	// makes it Active; it fails with ErrKeyProviderChanged when the row or
	// the issuer they were checked against is not the current one, or when
	// its role was checked since
	UpdateKeyProvider(ctx context.Context, req *query.UpdateKeyProviderRequest) (*model.KeyProvider, error)
	// SetKeyProviderCheck stores the result of a repeated check of the role
	// of a key provider with the event for its org, which can be nil, in one
	// transaction. False is returned, and nothing stored, when the row
	// changed or was checked again since it was read
	SetKeyProviderCheck(ctx context.Context, req *query.SetKeyProviderCheckRequest, evt *model.Event) (bool, error)
	// DeleteKeyProvider deletes a key provider and returns its row; it fails
	// with ErrKeyProviderInUse while an issuer that is not Destroyed names it
	DeleteKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error)

	// RegisterRoot registers a trust anchor; the same certificate in the
	// same scope updates its trust, in another scope fails with
	// ErrRootConflict
	RegisterRoot(ctx context.Context, m *model.RootCertificate) (*model.RootCertificate, error)
	// DeleteRoot deletes a trust anchor
	DeleteRoot(ctx context.Context, orgID, id uint64) (int64, error)

	// RegisterProfile creates a certificate profile, or replaces the
	// profile with the same label in the same scope, whose updated_at it
	// raises
	RegisterProfile(ctx context.Context, m *model.CertificateProfile) (*model.CertificateProfile, error)
	// DeleteProfile deletes a certificate profile
	DeleteProfile(ctx context.Context, orgID, id uint64) (int64, error)

	// RegisterCertificate inserts the issuance record of a certificate and,
	// when an event is given, records it in the same transaction with the
	// certificate as its reference
	RegisterCertificate(ctx context.Context, m *model.Certificate, evt *model.Event) (*model.Certificate, error)
	// UpdateCertificate replaces the label, the client metadata or the
	// published locations of a certificate; values the row does not hold
	// are refused before the statement (model.ValidateCertificateUpdate)
	UpdateCertificate(ctx context.Context, req *query.UpdateCertificateRequest) (*model.Certificate, error)
	// RevokeCertificate records the revocation and sets the certificate
	// status to Revoked in one transaction; a revoked certificate fails
	// with ErrAlreadyRevoked
	RevokeCertificate(ctx context.Context, req *query.RevokeCertificateRequest) (*model.RevokedCertificate, error)
	// DeleteCertificate deletes a certificate and its revocation
	DeleteCertificate(ctx context.Context, orgID, id uint64) (int64, error)
	// ExpireCertificates sets a batch of Active certificates that expired
	// before the time to Expired, lowest IDs first, and returns how many it
	// changed; the certificate status task repeats it until a batch is
	// smaller than the limit
	ExpireCertificates(ctx context.Context, req *query.ExpireCertificatesRequest) (int64, error)
	// DeleteExpiredCertificates deletes a batch of certificates of any
	// status that expired before the time, with their revocations, lowest
	// IDs first, and returns how many it deleted (retention)
	DeleteExpiredCertificates(ctx context.Context, req *query.DeleteExpiredCertificatesRequest) (int64, error)

	// PublishCrl stores the current CRL of an issuer and records its number
	// on the issuer in one transaction; the CRL's IKID must be the issuer's
	// SKID, and a number that is not greater than the issuer's fails with
	// ErrStaleCrlNumber. The tenancy and issuer name come from the issuer.
	PublishCrl(ctx context.Context, m *model.Crl) (*model.Crl, error)
	// ImportCrl stores the CRL of an upstream CA as the CRL of its key
	// identifier and records its number on the row every org has of that
	// CA, in one transaction; the model names the External row of the org
	// that imports it. A CRL that is not newer than the stored one, by its
	// number and its time, fails with ErrStaleCrlNumber (a StaleCrlError
	// with the number and the time of the last one), as does one that is
	// older than the last one imported, when that one went with the last row
	// of the CA. The CRL of a CA whose key the deployment has fails with
	// ErrIssuerKeyConflict
	ImportCrl(ctx context.Context, m *model.Crl) (*model.Crl, error)
	// ReportRevokedIssuer records the event that tells the org of an issuer
	// that the CRL of the CA above it lists the issuer, once for a CRL
	// number, in one transaction. False is returned, and nothing recorded,
	// when the issuer was reported for that CRL or a later one, or left the
	// statuses of the request, or another import replaced the CRL
	ReportRevokedIssuer(ctx context.Context, req *query.ReportRevokedIssuerRequest, evt *model.Event) (bool, error)
	// SetCrlReported records that the report of a CRL of an upstream CA is
	// complete, which takes it out of ListUnreportedCrls; nothing is
	// recorded when another import replaced the CRL
	SetCrlReported(ctx context.Context, crl query.StoredCrl) error
	// DeleteCrl deletes the current CRL of the issuer with the key identifier
	DeleteCrl(ctx context.Context, orgID uint64, ikid string) (int64, error)

	// SetPolicy sets the approval policy of an org, or of a project: the
	// row of the scope is created or replaced
	SetPolicy(ctx context.Context, m *model.CaPolicy) (*model.CaPolicy, error)
	// RegisterCeremony inserts a ceremony with the decision of the one who
	// asked for it, in one transaction
	RegisterCeremony(ctx context.Context, m *model.Ceremony, approval *model.CeremonyApproval) (*model.Ceremony, error)
	// DecideCeremony records the decision of a person about a Pending
	// ceremony and moves it in one transaction that locks the ceremony: a
	// refusal makes it Rejected, the approval that reaches the required
	// number Approved. A ceremony that is not Pending, that has expired or
	// that has another digest fails with ErrCeremonyState; a person who
	// already decided, with a violation of UniqueCeremonyApproval.
	DecideCeremony(ctx context.Context, m *model.CeremonyApproval) (*model.Ceremony, error)
	// UpdateCeremonyStatus moves a ceremony that waits and that no
	// execution holds from one of the statuses of the request to another,
	// or fails with ErrCeremonyState
	UpdateCeremonyStatus(ctx context.Context, req *query.UpdateCeremonyStatusRequest) (*model.Ceremony, error)
	// ClaimCeremony takes the lease of the execution of a ceremony: of the
	// calls that ask at once one gets the row, the others fail with
	// ErrCeremonyState; a lease that lapsed lets it be claimed again
	ClaimCeremony(ctx context.Context, req *query.ClaimCeremonyRequest) (*model.Ceremony, error)
	// CompleteCeremony records the result of the execution of a claimed
	// ceremony and releases its lease. A result is recorded only while the
	// lease is the claim's, else it fails with ErrCeremonyState.
	CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error)
}

// The unique constraints of the CA tables, as PostgreSQL names them in a
// violation: the label of an issuer in its scope, the key identifier and the
// key of an issuer, and the prefix of the certificate constraints
const (
	UniqueIssuerLabel       = pgsql.UniqueIssuerLabel
	UniqueIssuerSkid        = pgsql.UniqueIssuerSkid
	UniqueIssuerSpki        = pgsql.UniqueIssuerSpki
	UniqueCertificatePrefix = pgsql.UniqueCertificatePrefix
	// UniqueKeyProviderName is the name of a key provider in its org
	UniqueKeyProviderName = pgsql.UniqueKeyProviderName
	// UniqueCeremonyApproval is the decision of a person about a ceremony
	UniqueCeremonyApproval = pgsql.UniqueCeremonyApproval
	// UniqueProjectAlias is the alias of a project in its org
	UniqueProjectAlias = pgsql.UniqueProjectAlias
)

// IsUniqueViolation reports whether the error is a unique constraint
// violation of a constraint whose name starts with the prefix (empty for
// any), so that a caller maps a conflict without parsing the message
func IsUniqueViolation(err error, prefix string) bool {
	return pgsql.IsUniqueViolation(err, prefix)
}

// InvalidValue marks the error of a write as a value of the caller that the DB
// does not store; nil stays nil. The DB marks what it refuses: only a fake of
// the DB calls it.
func InvalidValue(err error) error {
	return pgsql.InvalidValue(err)
}

// IsInvalidValue reports whether the DB refused a value of the caller: the
// model does not take it, or it is a text the encoding of the DB does not have
func IsInvalidValue(err error) bool {
	return pgsql.IsInvalidValue(err)
}

// NotFound returns the error of a read of one row as the provider returns it:
// the not-found error of the table and the ID for sql.ErrNoRows, and any other
// error as it is, whatever its text says; nil stays nil. A service that reads
// a list for one row makes the error of a row that is not there with it.
func NotFound(err error, table string, id any) error {
	return query.NotFound(err, table, id)
}

// IsNotFound reports whether the DB has no such row, by the type of its error
// and never by its text, as xdb.IsNotFoundError does
func IsNotFound(err error) bool {
	return query.IsNotFound(err)
}

// IsCanceled reports whether the call of the DB failed because its context
// ended, canceled or past its deadline; ctx is the one of the call. A failure
// of the DB after the context ended is not, nor is a statement that the DB
// canceled on its own.
func IsCanceled(ctx context.Context, err error) bool {
	return pgsql.IsCanceled(ctx, err)
}

// ErrInviteRole is returned by CreateInvite when the scope has a pending invite
// of the address with a role that the caller may not take away
var ErrInviteRole = pgsql.ErrInviteRole

// Errors of the CA mutations that the caller resolves from the current state
var (
	// ErrAlreadyRevoked is returned by RevokeCertificate for a certificate
	// whose status is Revoked
	ErrAlreadyRevoked = pgsql.ErrAlreadyRevoked
	// ErrStaleCrlNumber is returned by PublishCrl when the CRL number is not
	// greater than the issuer's current one
	ErrStaleCrlNumber = pgsql.ErrStaleCrlNumber
	// ErrRootConflict is returned by RegisterRoot when the certificate is
	// registered in another scope
	ErrRootConflict = pgsql.ErrRootConflict
	// ErrUpstreamCertificate is returned by RegisterUpstreamIssuers when
	// an org has the upstream CA with another certificate, also one that
	// names its key by another key identifier
	ErrUpstreamCertificate = pgsql.ErrUpstreamCertificate
	// ErrIssuerKeyConflict is returned when a key, or a key identifier,
	// would be both the one of an issuer with its key in the deployment and
	// the one of an upstream CA
	ErrIssuerKeyConflict = pgsql.ErrIssuerKeyConflict
	// ErrFormerUpstream is returned by RegisterIssuer and ActivateIssuer
	// when the key identifier was the one of an upstream CA with an imported
	// CRL
	ErrFormerUpstream = pgsql.ErrFormerUpstream
	// ErrIssuerInUse is returned by DeleteUpstreamIssuer when an issuer of
	// the org is under the upstream CA
	ErrIssuerInUse = pgsql.ErrIssuerInUse
	// ErrKeyProviderChanged is returned by UpdateKeyProvider when the
	// credentials were checked against another state of the key provider
	ErrKeyProviderChanged = pgsql.ErrKeyProviderChanged
	// ErrKeyProviderInUse is returned by DeleteKeyProvider when an issuer
	// that is not Destroyed names the key provider
	ErrKeyProviderInUse = pgsql.ErrKeyProviderInUse
	// ErrTooManyKeyProviders is returned by RegisterKeyProvider when the org
	// has model.MaxKeyProviders of them
	ErrTooManyKeyProviders = pgsql.ErrTooManyKeyProviders
	// ErrCeremonyState is returned by a move of a ceremony that is not in
	// the state the move starts from
	ErrCeremonyState = pgsql.ErrCeremonyState
	// ErrOrgScopeRequired is returned by a List of CA rows whose request
	// names neither an org nor every org
	ErrOrgScopeRequired = query.ErrOrgScopeRequired
	// ErrOrgRequired is returned by a Find by label or a count of CA rows
	// whose request names no org
	ErrOrgRequired = query.ErrOrgRequired
)

// Provider provides complete DB access
type Provider interface {
	xdb.Provider

	OrgsDb
	CaDb
}

// New creates a Provider instance
func New(dataSourceName, migrationsDir string, forceVersion, migrateVersion int, idGen flake.IDGenerator) (Provider, error) {
	var migrateCfg *xdb.MigrationConfig
	if migrationsDir != "" {
		migrateCfg = &xdb.MigrationConfig{
			ForceVersion:   forceVersion,
			MigrateVersion: migrateVersion,
			Source:         migrationsDir,
		}
	}

	p, err := xdb.NewProvider(dataSourceName, "", idGen, migrateCfg)
	if err != nil {
		return nil, err
	}

	return pgsql.New(p)
}
