package backend

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// test fixtures: org 1 with projects 201 and 202 (active) and 203
// (inactive); project 301 belongs to org 2
var (
	testOrg = &model.Org{
		ID:     xdb.NewID(1),
		Alias:  "cp_test",
		Name:   "Test Org",
		Status: pb.ItemStatus_Active,
	}
	inactiveOrg = &model.Org{
		ID:     xdb.NewID(3),
		Alias:  "cp_gone",
		Name:   "Gone Org",
		Status: pb.ItemStatus_Inactive,
	}
	testProject = &model.Project{
		ID:     xdb.NewID(201),
		OrgID:  xdb.NewID(1),
		Alias:  "test",
		Name:   "Test",
		Status: pb.ItemStatus_Active,
	}
	siblingProject = &model.Project{
		ID:     xdb.NewID(202),
		OrgID:  xdb.NewID(1),
		Alias:  "sibling",
		Name:   "Sibling",
		Status: pb.ItemStatus_Active,
	}
	inactiveProject = &model.Project{
		ID:     xdb.NewID(203),
		OrgID:  xdb.NewID(1),
		Alias:  "old",
		Name:   "Old",
		Status: pb.ItemStatus_Inactive,
	}
	foreignProject = &model.Project{
		ID:     xdb.NewID(301),
		OrgID:  xdb.NewID(2),
		Alias:  "foreign",
		Name:   "Foreign",
		Status: pb.ItemStatus_Active,
	}
)

// testCallerEmail is the email in the token of every testCtx caller
const testCallerEmail = "caller@example.com"

// Users of the tests, as the fake authorizer grants them: an Owner, two
// Admins, a Security officer and a User of every org, a Viewer and an Admin
// of project 201 only, and one without grants
const (
	orgOwnerUser      = "41"
	orgAdminUser      = "42"
	orgUserUser       = "43"
	orgSecurityUser   = "44"
	orgAdmin2User     = "45"
	projectViewerUser = "77"
	projectAdminUser  = "78"
	strangerUser      = "99"
)

// Labels of the CA of the tests: org 1 has the root testRootLabel, which
// signs CAs with testCAProfile, and the issuing CA testIssuerLabel, which
// serves the end-entity profile testProfile and allows testOCSPProfile
const (
	testRootLabel   = "ROOT"
	testRootProfile = "ROOT"
	testCAProfile   = "CA"
	testIssuerLabel = "L2_CA"
	testProfile     = "peer"
	testOCSPProfile = "ocsp"
	testDPSeed      = "service-test-seed"
)

// testOrgID returns the org of the CA of the tests. It is a new ID on every
// call: xdb.ID caches its string form without synchronization, so parallel
// tests never share one.
func testOrgID() xdb.ID {
	return xdb.NewID(1)
}

func notFoundErr(table string, id any) error {
	return xdb.CheckNotFoundError(sql.ErrNoRows, table, id)
}

// fakeAuthorizer resolves projects and grants from a fixed set: the
// interceptor authorizes the scope of a request, and the service the rows
// it resolves by ID (Scope.RowAccess) and the projects a list covers
type fakeAuthorizer struct {
	projects map[uint64]*model.Project
}

func newFakeAuthorizer() *fakeAuthorizer {
	return &fakeAuthorizer{
		projects: map[uint64]*model.Project{
			testProject.ID.UInt64():     testProject,
			siblingProject.ID.UInt64():  siblingProject,
			inactiveProject.ID.UInt64(): inactiveProject,
			foreignProject.ID.UInt64():  foreignProject,
		},
	}
}

func (f *fakeAuthorizer) Grants(_ context.Context, orgID, userID xdb.ID) (*authctx.Grants, error) {
	if orgID.UInt64() == 0 {
		return nil, authctx.ErrOrgNotSelected
	}
	g := &authctx.Grants{
		OrgID:        orgID,
		UserID:       userID,
		ProjectRoles: map[uint64]pb.Role_Enum{},
	}
	switch xdb.IDString(userID.UInt64()) {
	case orgOwnerUser:
		g.OrgRole = pb.Role_Owner
	case orgSecurityUser:
		g.OrgRole = pb.Role_Security
	case orgAdminUser, orgAdmin2User:
		g.OrgRole = pb.Role_Admin
	case orgUserUser:
		g.OrgRole = pb.Role_User
	case projectViewerUser:
		g.ProjectRoles[testProject.ID.UInt64()] = pb.Role_Viewer
	case projectAdminUser:
		g.ProjectRoles[testProject.ID.UInt64()] = pb.Role_Admin
	}
	return g, nil
}

func (f *fakeAuthorizer) Project(_ context.Context, orgID, projectID xdb.ID) (*model.Project, error) {
	p, ok := f.projects[projectID.UInt64()]
	if !ok || p.OrgID.UInt64() != orgID.UInt64() || p.Status != pb.ItemStatus_Active {
		return nil, authctx.ErrAccessDenied
	}
	return p, nil
}

func (f *fakeAuthorizer) CheckRole(ctx context.Context, orgID, projectID, userID xdb.ID, allowedRoles ...string) (pb.Role_Enum, *authctx.Grants, error) {
	if projectID.UInt64() != 0 {
		if _, err := f.Project(ctx, orgID, projectID); err != nil {
			return pb.Role_None, nil, err
		}
	}
	g, err := f.Grants(ctx, orgID, userID)
	if err != nil {
		return pb.Role_None, nil, err
	}
	role := g.HighestRole(projectID.UInt64(), allowedRoles)
	if role == pb.Role_None {
		return pb.Role_None, g, authctx.ErrInsufficientRole
	}
	return role, g, nil
}

func (f *fakeAuthorizer) InvalidateUser(context.Context, string) {}

func (f *fakeAuthorizer) InvalidateProject(context.Context, string) {}

// testCtx returns a request context for the user with the org selected in
// the token. An empty orgID means no org is selected.
func testCtx(userID, orgID string) context.Context {
	claims := map[string]any{
		"sub":   userID,
		"email": testCallerEmail,
		"name":  "Caller",
	}
	if orgID != "" {
		claims[authctx.ClaimOrg] = orgID
	}
	uid := identity.NewIdentity("user", userID, orgID, claims, "tok", "Bearer", identity.MethodJWT)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// apiKeyCtx returns a request context of an API key of the org with the
// read and issue scopes, restricted to the project when one is given
func apiKeyCtx(orgID, projectID string) context.Context {
	return apiKeyScopedCtx(orgID, projectID, "ca:read", "certs:issue")
}

// apiKeyScopedCtx returns a request context of an API key of the org with
// the scopes, restricted to the project when one is given
func apiKeyScopedCtx(orgID, projectID string, scopes ...string) context.Context {
	claims := map[string]any{
		"sub":                "key-1",
		authctx.ClaimOrg:     orgID,
		authctx.ClaimOrgRole: pb.Role_APIKey.String(),
		authctx.ClaimScope:   scopes,
	}
	if projectID != "" {
		claims[authctx.ClaimProject] = projectID
	}
	uid := identity.NewIdentity("apikey", "key-1", orgID, claims, "tok", "Bearer", identity.MethodJWT)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// serviceCtx returns a request context of a trusted service caller over
// mTLS, which has no org in its identity
func serviceCtx(role string) context.Context {
	uid := identity.NewIdentity(role, role, "", map[string]any{}, "", "", identity.MethodCertificate)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// operatorCtx returns a request context of the operator (trustyca-admin)
// signed in with DPoP: its token selected the org, which is not the scope of
// its requests
func operatorCtx(orgID string) context.Context {
	claims := map[string]any{
		"sub":            "7",
		"email":          "operator@trustyca.io",
		authctx.ClaimOrg: orgID,
	}
	uid := identity.NewIdentity("trustyca-admin", "7", orgID, claims, "tok", "DPoP", identity.MethodDPoP)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// eventRecorder captures the events the service emits
type eventRecorder struct {
	mu     sync.Mutex
	events []*model.Event
	// createErr fails the events the org createErrOrg waits for
	createErr    error
	createErrOrg uint64
}

func (r *eventRecorder) record(evt *model.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, evt)
}

// create records an event as a write that ends with its context
func (r *eventRecorder) create(ctx context.Context, evt *model.Event) (*model.Event, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createErr != nil && evt.OrgID.UInt64() == r.createErrOrg {
		return nil, r.createErr
	}
	r.events = append(r.events, evt)
	return evt, nil
}

// orgs returns the orgs of the events of the type
func (r *eventRecorder) orgs(typ pb.EventType_Enum) []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var res []uint64
	for _, evt := range r.events {
		if evt.Type == typ {
			res = append(res, evt.OrgID.UInt64())
		}
	}
	return res
}

// count returns the number of events of the type
func (r *eventRecorder) count(typ pb.EventType_Enum) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, evt := range r.events {
		if evt.Type == typ {
			n++
		}
	}
	return n
}

// last returns the last event of the type, or nil
func (r *eventRecorder) last(typ pb.EventType_Enum) *model.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.events) - 1; i >= 0; i-- {
		if r.events[i].Type == typ {
			return r.events[i]
		}
	}
	return nil
}

// caRows are the issuer and profile rows the mock DB serves to the
// registry; tests add rows and the mutation expectations update them
type caRows struct {
	mu       sync.Mutex
	nextID   uint64
	issuers  map[uint64]*model.Issuer
	profiles map[uint64]*model.CertificateProfile
	// upstreamErr fails the registration of upstream CAs
	upstreamErr error
	// respondersErr fails the lookup of the issuers of a responder profile
	respondersErr error
	// responderPage limits a page of that lookup, as the request does when 0
	responderPage int
	// serialErr fails the lookup of the issuers a CRL lists
	serialErr error
	// readCrls reads the CRLs the deployment serves, none when nil
	readCrls func(ctx context.Context, ikids []string) ([]*model.Crl, error)
	// lockedKeys are the key identifiers whose locks were taken together,
	// of issuers and of their upstream CAs (lockIssuerKeys)
	lockedKeys map[string]bool
	// onRegisterUpstream runs when upstream CAs are registered, which waits
	// for the locks of their key identifiers: an import that held one is done
	onRegisterUpstream func()
	// onArchive runs before an issuer is archived for the one that replaces it
	onArchive func()
	// reports are the numbers of the CRLs the issuers were reported for
	reports map[uint64]int64
}

func newCARows() *caRows {
	return &caRows{
		nextID:   5000,
		issuers:  map[uint64]*model.Issuer{},
		profiles: map[uint64]*model.CertificateProfile{},
		reports:  map[uint64]int64{},
	}
}

// getCrls serves the CRLs of the store of the test, when it has one
func (r *caRows) getCrls(ctx context.Context, ikids []string) ([]*model.Crl, error) {
	r.mu.Lock()
	read := r.readCrls
	r.mu.Unlock()
	if read == nil {
		return nil, nil
	}
	return read(ctx, ikids)
}

// serveCrls sets the reader of the CRLs
func (r *caRows) serveCrls(read func(ctx context.Context, ikids []string) ([]*model.Crl, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readCrls = read
}

func (r *caRows) id() xdb.ID {
	r.nextID++
	return xdb.NewID(r.nextID)
}

// ownID returns an ID of the same value that shares no string cache with
// the fixtures of the package, which parallel tests share
func ownID(id xdb.ID) xdb.ID {
	return xdb.NewID(id.UInt64())
}

// addIssuer stores the row, assigning an ID and timestamps when it has none
// setIssuerConfig replaces the stored settings of an issuer row
func (r *caRows) setIssuerConfig(id xdb.ID, config string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.issuers[id.UInt64()].Config = model.JSON(config)
}

func (r *caRows) addIssuer(m *model.Issuer) *model.Issuer {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := *m
	if row.ID.IsZero() {
		row.ID = r.id()
	}
	row.OrgID = ownID(row.OrgID)
	row.ProjectID = ownID(row.ProjectID)
	row.ParentID = ownID(row.ParentID)
	if row.CreatedAt.IsZero() {
		row.CreatedAt = xdb.UTC(time.Now())
		row.UpdatedAt = row.CreatedAt
	}
	r.issuers[row.ID.UInt64()] = &row
	res := row
	return &res
}

// addProfile stores the row, replacing the one with its label in its scope
func (r *caRows) addProfile(m *model.CertificateProfile) *model.CertificateProfile {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := *m
	row.OrgID = ownID(row.OrgID)
	row.ProjectID = ownID(row.ProjectID)
	for _, cur := range r.profiles {
		if cur.OrgID.UInt64() == row.OrgID.UInt64() && cur.ProjectID.UInt64() == row.ProjectID.UInt64() && cur.Label == row.Label {
			row.ID = cur.ID
			row.CreatedAt = cur.CreatedAt
			row.UpdatedAt = xdb.UTC(cur.UpdatedAt.UTC().Add(time.Millisecond))
		}
	}
	if row.ID.IsZero() {
		row.ID = r.id()
		row.CreatedAt = xdb.UTC(time.Now())
		row.UpdatedAt = row.CreatedAt
	}
	if row.Status == pb.ItemStatus_Unknown {
		row.Status = pb.ItemStatus_Active
	}
	r.profiles[row.ID.UInt64()] = &row
	res := row
	return &res
}

// deletePending removes the stored issuer row of the org when it is
// Pending and returns it, as the DB does
func (r *caRows) deletePending(_ context.Context, orgID, id uint64) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.issuers[id]
	if m == nil || m.OrgID.UInt64() != orgID || m.Status != pb.IssuerStatus_Pending {
		return nil, notFoundErr("issuer", id)
	}
	delete(r.issuers, id)
	res := *m
	return &res, nil
}

// update applies a change to the stored issuer row and returns the copy
func (r *caRows) update(id xdb.ID, mod func(m *model.Issuer)) *model.Issuer {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.issuers[id.UInt64()]
	mod(m)
	m.UpdatedAt = xdb.UTC(m.UpdatedAt.UTC().Add(time.Millisecond))
	res := *m
	return &res
}

func (r *caRows) getIssuer(_ context.Context, id uint64) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.issuers[id]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFoundErr("issuer", id)
}

func (r *caRows) findIssuer(_ context.Context, orgID, projectID uint64, label string) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// the Active issuer, else the Pending one, else the newest, as the DB
	var found *model.Issuer
	for _, m := range r.issuers {
		if m.OrgID.UInt64() == orgID && m.ProjectID.UInt64() == projectID && m.Label == label &&
			(found == nil || cmp.Or(
				cmp.Compare(labelRank(m), labelRank(found)),
				cmp.Compare(m.ID.UInt64(), found.ID.UInt64())) > 0) {
			found = m
		}
	}
	if found == nil {
		return nil, notFoundErr("issuer", fmt.Sprintf("%d/%d/%s", orgID, projectID, label))
	}
	res := *found
	return &res, nil
}

// getLabelIssuers returns the Active and the Pending issuer of the label, as
// the DB does
func (r *caRows) getLabelIssuers(_ context.Context, orgID, projectID uint64, label string) (model.IssuerSlice, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list model.IssuerSlice
	for _, m := range r.issuers {
		if m.OrgID.UInt64() == orgID && m.ProjectID.UInt64() == projectID && m.Label == label && labelRank(m) > 0 {
			res := *m
			list = append(list, &res)
		}
	}
	slices.SortFunc(list, func(a, b *model.Issuer) int { return cmp.Compare(labelRank(b), labelRank(a)) })
	return list, nil
}

// archiveIssuer archives an Active issuer of the org, as the DB does
func (r *caRows) archiveIssuer(_ context.Context, orgID, id uint64) (*model.Issuer, error) {
	if r.onArchive != nil {
		r.onArchive()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.issuers[id]
	if m == nil || m.OrgID.UInt64() != orgID || m.Status != pb.IssuerStatus_Active {
		return nil, notFoundErr("issuer", id)
	}
	m.Status = pb.IssuerStatus_Archived
	res := *m
	return &res, nil
}

// registerIssuer stores the row under the unique index of the labels, when
// it is one the DB stores (validRegistration)
func (r *caRows) registerIssuer(_ context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error) {
	err := validRegistration(m, anchor)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	for _, cur := range r.issuers {
		if cur.OrgID.UInt64() == m.OrgID.UInt64() && cur.ProjectID.UInt64() == m.ProjectID.UInt64() &&
			cur.Label == m.Label && cur.Status == m.Status && labelRank(cur) > 0 {
			r.mu.Unlock()
			return nil, uniqueViolation("unique_issuer_org_project_label")
		}
	}
	r.mu.Unlock()
	return r.addIssuer(m), nil
}

// validRegistration refuses the rows the DB refuses before it stores an
// issuer (pgsql.Provider.RegisterIssuer): a row or an anchor that is not
// valid for its model, an upstream CA, and an anchor without a root or a root
// without one
func validRegistration(m *model.Issuer, anchor *model.RootCertificate) error {
	if m.Status == pb.IssuerStatus_External {
		return errors.New("invalid issuer status: an upstream CA is stored with the issuer under it")
	}
	err := xdb.Validate(m)
	if err != nil {
		return errors.WithStack(err)
	}
	isRoot := m.Type == pb.AuthorityType_Root
	switch {
	case !isRoot && anchor != nil:
		return errors.New("only a root issuer has an anchor")
	case isRoot && anchor == nil:
		return errors.New("a root issuer requires its anchor")
	case isRoot:
		err = xdb.Validate(anchor)
		if err != nil {
			return errors.WithStack(err)
		}
	}
	return nil
}

// activateIssuer stores the certificate of a Pending issuer under the unique
// index of the labels
func (r *caRows) activateIssuer(_ context.Context, m *model.Issuer) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.issuers[m.ID.UInt64()]
	if cur == nil || cur.Status != pb.IssuerStatus_Pending {
		return nil, notFoundErr("issuer", m.ID)
	}
	for _, other := range r.issuers {
		if other.OrgID.UInt64() == m.OrgID.UInt64() && other.ProjectID.UInt64() == m.ProjectID.UInt64() &&
			other.Label == m.Label && other.Status == pb.IssuerStatus_Active {
			return nil, uniqueViolation("unique_issuer_org_project_label")
		}
	}
	*cur = *m
	cur.Status = pb.IssuerStatus_Active
	cur.CsrPem = ""
	res := *cur
	return &res, nil
}

// labelRank orders the issuers that share a label
func labelRank(m *model.Issuer) int {
	switch m.Status {
	case pb.IssuerStatus_Active:
		return 2
	case pb.IssuerStatus_Pending:
		return 1
	}
	return 0
}

// getIssuerBySKID returns the issuer with the key identifier as the DB
// does: the one with the key, or else the oldest row of an upstream CA
func (r *caRows) getIssuerBySKID(_ context.Context, skid string) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found *model.Issuer
	for _, m := range r.issuers {
		if m.Skid != skid {
			continue
		}
		if m.Status != pb.IssuerStatus_External {
			res := *m
			return &res, nil
		}
		if found == nil || m.ID.UInt64() < found.ID.UInt64() {
			found = m
		}
	}
	if found == nil {
		return nil, notFoundErr("issuer", skid)
	}
	res := *found
	return &res, nil
}

// listSignedIssuers returns a page of the issuers whose certificates name
// the issuer and have one of the serial numbers, newest first
func (r *caRows) listSignedIssuers(ctx context.Context, req *query.ListSignedIssuersRequest) (*model.SignedIssuerResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmp.Or(ctx.Err(), r.serialErr, req.Validate()); err != nil {
		return nil, err
	}
	var rows []*model.SignedIssuer
	last := req.Cursor.LastID()
	for _, id := range slices.Backward(slices.Sorted(maps.Keys(r.issuers))) {
		m := r.issuers[id]
		if m.Issuer != req.Issuer || !slices.Contains(req.SerialNumbers, m.SerialNumber) ||
			!slices.Contains(req.Statuses, m.Status) || (last != 0 && id >= last) || r.reports[id] >= req.CrlNumber {
			continue
		}
		rows = append(rows, &model.SignedIssuer{
			ID:           m.ID,
			OrgID:        m.OrgID,
			ProjectID:    m.ProjectID,
			Label:        m.Label,
			Status:       m.Status,
			SerialNumber: m.SerialNumber,
			Pem:          m.Pem,
		})
	}
	hasNextPage := len(rows) > int(req.Limit)
	res := &model.SignedIssuerResult{}
	res.SetResultWithCursor(rows[:min(len(rows), int(req.Limit))], hasNextPage, func(row *model.SignedIssuer) string {
		return query.EncodeCursor(row.ID)
	})
	return res, nil
}

// reportRevoked records the event of a report and the number of its CRL as
// the DB does: once for a number, while the issuer has one of the statuses
func (r *caRows) reportRevoked(ctx context.Context, req *query.ReportRevokedIssuerRequest, evt *model.Event, events *eventRecorder) (bool, error) {
	if err := req.Validate(); err != nil {
		return false, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.issuers[req.IssuerID]
	if !ok || !slices.Contains(req.Statuses, m.Status) || r.reports[req.IssuerID] >= req.Crl.CrlNumber {
		return false, nil
	}
	if _, err := events.create(ctx, evt); err != nil {
		return false, err
	}
	r.reports[req.IssuerID] = req.Crl.CrlNumber
	return true, nil
}

// getOrgIssuerBySKID returns the issuer of the org with the key identifier
func (r *caRows) getOrgIssuerBySKID(_ context.Context, orgID uint64, skid string) (*model.Issuer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.issuers {
		if m.OrgID.UInt64() == orgID && m.Skid == skid {
			res := *m
			return &res, nil
		}
	}
	return nil, notFoundErr("issuer", skid)
}

// lockIssuerKeys takes the locks of the keys of an issuer and of its upstream
// CAs as the DB does. An operation asks for them together, or two operations
// that need the same keys could wait for each other: the rows are the issuer
// and then the CAs above it
func (r *caRows) lockIssuerKeys(_ context.Context, rows []*model.Issuer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(rows) < 2 {
		return errors.New("an issuer with no upstream CA takes its locks when it is registered")
	}
	if rows[0].Status == pb.IssuerStatus_External {
		return errors.New("the first row is the issuer")
	}
	for _, m := range rows[1:] {
		if m.Status != pb.IssuerStatus_External {
			return errors.New("the rows after the issuer are its upstream CAs")
		}
	}
	if r.lockedKeys == nil {
		r.lockedKeys = make(map[string]bool)
	}
	for _, m := range rows {
		r.lockedKeys[m.Skid] = true
	}
	return nil
}

// keysLocked says whether the locks of all the key identifiers were taken
func (r *caRows) keysLocked(skids ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, skid := range skids {
		if !r.lockedKeys[skid] {
			return false
		}
	}
	return true
}

// registerLockedUpstream is registerUpstream for an operation, which took
// the locks of the keys of the rows with the ones of its issuer
func (r *caRows) registerLockedUpstream(ctx context.Context, rows []*model.Issuer) ([]*model.Issuer, error) {
	r.mu.Lock()
	for _, m := range rows {
		if !r.lockedKeys[m.Skid] {
			r.mu.Unlock()
			return nil, errors.Errorf("upstream CA %s is registered without the lock of its key", m.Skid)
		}
	}
	r.mu.Unlock()
	return r.registerUpstream(ctx, rows)
}

// registerUpstream stores the rows of the upstream CAs of an org as the DB
// does, and returns the ones it inserted: a CA the org has, or whose key an
// issuer has, is skipped, and another certificate for a registered key
// identifier is refused
func (r *caRows) registerUpstream(_ context.Context, rows []*model.Issuer) ([]*model.Issuer, error) {
	if r.onRegisterUpstream != nil {
		r.onRegisterUpstream()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.upstreamErr != nil {
		return nil, r.upstreamErr
	}
	var add []*model.Issuer
	for _, row := range rows {
		if row.Status != pb.IssuerStatus_External {
			return nil, errors.New("invalid issuer status: an upstream CA is External")
		}
		skip := false
		for _, m := range r.issuers {
			if m.Skid != row.Skid {
				continue
			}
			if m.Status == pb.IssuerStatus_External && m.Sha256 != row.Sha256 {
				return nil, errors.WithStack(db.ErrUpstreamCertificate)
			}
			if m.Status != pb.IssuerStatus_External || m.OrgID.UInt64() == row.OrgID.UInt64() {
				skip = true
			}
		}
		if !skip {
			add = append(add, row)
		}
	}
	res := make([]*model.Issuer, len(add))
	for i, m := range add {
		row := *m
		row.ID = r.id()
		row.OrgID = ownID(row.OrgID)
		row.CreatedAt = xdb.UTC(time.Now())
		row.UpdatedAt = row.CreatedAt
		r.issuers[row.ID.UInt64()] = &row
		stored := row
		res[i] = &stored
	}
	return res, nil
}

// failUpstream makes the registration of upstream CAs fail with the error;
// nil ends it
func (r *caRows) failUpstream(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.upstreamErr = err
}

// upstream returns the rows the org has of its upstream CAs, by ID
func (r *caRows) upstream(orgID xdb.ID) []*model.Issuer {
	r.mu.Lock()
	defer r.mu.Unlock()
	var res []*model.Issuer
	for _, m := range r.issuers {
		if m.OrgID.UInt64() == orgID.UInt64() && m.Status == pb.IssuerStatus_External {
			row := *m
			res = append(res, &row)
		}
	}
	slices.SortFunc(res, func(a, b *model.Issuer) int {
		return cmp.Compare(a.ID.UInt64(), b.ID.UInt64())
	})
	return res
}

// failResponders makes the lookup of the issuers of a responder profile fail
// with the error
func (r *caRows) failResponders(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.respondersErr = err
}

// pageResponders limits a page of the issuers of a responder profile
func (r *caRows) pageResponders(size int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.responderPage = size
}

// listResponderIssuers returns a page of the issuers of the responder profile
// of a scope as the DB does, newest first
func (r *caRows) listResponderIssuers(_ context.Context, req *query.ListResponderIssuersRequest) (*model.ResponderIssuerResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmp.Or(r.respondersErr, req.Validate()); err != nil {
		return nil, err
	}
	var rows []*model.ResponderIssuer
	last := req.Cursor.LastID()
	for _, id := range slices.Backward(slices.Sorted(maps.Keys(r.issuers))) {
		m := r.issuers[id]
		cfg, err := m.GetConfig()
		if err != nil {
			return nil, err
		}
		if m.OrgID.UInt64() != req.OrgID || cfg.DelegatedOcspProfile != req.Profile || (last != 0 && id >= last) ||
			m.Status == pb.IssuerStatus_Destroyed || m.Status == pb.IssuerStatus_External {
			continue
		}
		own := false
		for _, p := range r.profiles {
			own = own || p.OrgID.UInt64() == req.OrgID && !m.ProjectID.IsZero() &&
				p.ProjectID.UInt64() == m.ProjectID.UInt64() && p.Label == req.Profile
		}
		if m.ProjectID.UInt64() != req.ProjectID && (req.ProjectID != 0 || own) {
			continue
		}
		rows = append(rows, &model.ResponderIssuer{
			ID:     ownID(m.ID),
			Label:  m.Label,
			Config: m.Config,
		})
	}
	limit := cmp.Or(r.responderPage, int(query.Limit(req.Limit)))
	res := &model.ResponderIssuerResult{}
	res.SetResultWithCursor(rows[:min(len(rows), limit)], len(rows) > limit, func(row *model.ResponderIssuer) string {
		return query.EncodeCursor(row.ID)
	})
	return res, nil
}

func (r *caRows) getProfile(_ context.Context, id uint64) (*model.CertificateProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.profiles[id]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFoundErr("certificate_profile", id)
}

func (r *caRows) findProfile(_ context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range r.profiles {
		if m.OrgID.UInt64() == orgID && m.ProjectID.UInt64() == projectID && m.Label == label {
			res := *m
			return &res, nil
		}
	}
	return nil, notFoundErr("certificate_profile", fmt.Sprintf("%d/%d/%s", orgID, projectID, label))
}

func (r *caRows) deleteProfile(_ context.Context, orgID, id uint64) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.profiles[id]; ok && m.OrgID.UInt64() == orgID {
		delete(r.profiles, id)
		return 1, nil
	}
	return 0, nil
}

// testCA is the CA of the service tests: the issuer registry over the
// mock DB, whose reads serve the rows, with the root, the issuing CA and
// the profiles of org 1 created through internal/ca with the inmem crypto
// provider. The mutations of the mock DB are expected by each test.
type testCA struct {
	ctx  context.Context
	prov cryptoprov.Provider
	// software is the key provider of prov
	software   *core.KeyProvider
	keys       *core.Keys
	registry   *core.Registry
	cadb       *mocktrustycadb.MockCaDb
	orgsdb     *mocktrustycadb.MockOrgsDb
	events     *eventRecorder
	rows       *caRows
	ceremonies *ceremonyStore
	root       *model.Issuer
	issuer     *model.Issuer
	issuerCert *x509.Certificate
	peer       *model.CertificateProfile
}

// rootProfileDef is a self-signing CA profile
func rootProfileDef(label string) *pb.CertProfile {
	return &pb.CertProfile{
		Label:       label,
		IssuerLabel: model.AnyIssuerLabel,
		Expiry:      "43800h",
		Backdate:    "30m",
		Usages:      []string{"cert sign", "crl sign"},
		CAConstraint: &pb.CAConstraint{
			IsCA:       true,
			MaxPathLen: -1,
		},
	}
}

// caProfileDef is the profile a parent signs issuing CAs with: the CAs get
// path length zero and sign no subordinate CA
func caProfileDef(label, issuerLabel string) *pb.CertProfile {
	return caProfileDefWithPathLen(label, issuerLabel, 0)
}

// caProfileDefWithPathLen is the profile a parent signs subordinate CAs
// with the path length: the number of CAs they may sign in turn
func caProfileDefWithPathLen(label, issuerLabel string, maxPathLen int32) *pb.CertProfile {
	return &pb.CertProfile{
		Label:       label,
		IssuerLabel: issuerLabel,
		Expiry:      "8760h",
		Backdate:    "30m",
		Usages:      []string{"cert sign", "crl sign"},
		CAConstraint: &pb.CAConstraint{
			IsCA:       true,
			MaxPathLen: maxPathLen,
		},
	}
}

// peerProfileDef is an end-entity profile
func peerProfileDef(label, issuerLabel, expiry string) *pb.CertProfile {
	return &pb.CertProfile{
		Label:       label,
		IssuerLabel: issuerLabel,
		Expiry:      expiry,
		Backdate:    "30m",
		Usages:      []string{"signing", "server auth", "client auth"},
		AllowedExtensions: []string{
			"2.5.29.17",
		},
	}
}

// ocspProfileDef is a delegated OCSP responder profile for any issuer
func ocspProfileDef(label string) *pb.CertProfile {
	return &pb.CertProfile{
		Label:       label,
		IssuerLabel: model.AnyIssuerLabel,
		Expiry:      "168h",
		Backdate:    "30m",
		Usages:      []string{"digital signature", "ocsp signing"},
		OcspNoCheck: true,
	}
}

// newTestCA builds the CA of the tests
func newTestCA(t testing.TB, ctrl *gomock.Controller) *testCA {
	t.Helper()
	ctx := context.Background()
	prov := inmemcrypto.NewProvider()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)

	rows := newCARows()
	cadb := mocktrustycadb.NewMockCaDb(ctrl)
	cadb.EXPECT().GetIssuer(gomock.Any(), gomock.Any()).DoAndReturn(rows.getIssuer).AnyTimes()
	cadb.EXPECT().FindIssuer(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(rows.findIssuer).AnyTimes()
	cadb.EXPECT().GetLabelIssuers(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(rows.getLabelIssuers).AnyTimes()
	cadb.EXPECT().ListResponderIssuers(gomock.Any(), gomock.Any()).DoAndReturn(rows.listResponderIssuers).AnyTimes()
	cadb.EXPECT().ArchiveIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(rows.archiveIssuer).AnyTimes()
	cadb.EXPECT().GetIssuerBySKID(gomock.Any(), gomock.Any()).DoAndReturn(rows.getIssuerBySKID).AnyTimes()
	cadb.EXPECT().GetOrgIssuerBySKID(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(rows.getOrgIssuerBySKID).AnyTimes()
	cadb.EXPECT().ListSignedIssuers(gomock.Any(), gomock.Any()).DoAndReturn(rows.listSignedIssuers).AnyTimes()
	cadb.EXPECT().GetCrls(gomock.Any(), gomock.Any()).DoAndReturn(rows.getCrls).AnyTimes()
	// the CAs above an imported or activated issuer whose keys the rows do
	// not have become the upstream CAs of its org
	cadb.EXPECT().LockIssuerKeys(gomock.Any(), gomock.Any()).DoAndReturn(rows.lockIssuerKeys).AnyTimes()
	cadb.EXPECT().RegisterUpstreamIssuers(gomock.Any(), gomock.Any()).DoAndReturn(rows.registerLockedUpstream).AnyTimes()
	cadb.EXPECT().SetCrlReported(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	cadb.EXPECT().GetProfile(gomock.Any(), gomock.Any()).DoAndReturn(rows.getProfile).AnyTimes()
	cadb.EXPECT().FindProfile(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(rows.findProfile).AnyTimes()
	orgsdb := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := &eventRecorder{}
	orgsdb.EXPECT().TryCreateEvent(gomock.Any()).Do(events.record).AnyTimes()
	cadb.EXPECT().ReportRevokedIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, req *query.ReportRevokedIssuerRequest, evt *model.Event) (bool, error) {
			return rows.reportRevoked(ctx, req, evt, events)
		}).AnyTimes()
	ceremonies := newCeremonyStore()
	ceremonies.expect(cadb, orgsdb)

	software, err := core.NewKeyProvider(core.SoftwareKeyProvider, "software keys", prov, nil, nil)
	require.NoError(t, err)
	keys, err := core.NewKeys([]*core.KeyProvider{software}, dp)
	require.NoError(t, err)
	registry := NewTestRegistry(t, cadb, keys, core.Options{})
	tca := &testCA{
		ctx:        ctx,
		prov:       prov,
		software:   software,
		keys:       keys,
		registry:   registry,
		cadb:       cadb,
		orgsdb:     orgsdb,
		events:     events,
		rows:       rows,
		ceremonies: ceremonies,
	}

	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDef(testCAProfile, testRootLabel))
	tca.addProfile(testOrgID(), xdb.ID(0), ocspProfileDef(testOCSPProfile))
	tca.root = tca.newRoot(t, testOrgID(), xdb.ID(0), testRootLabel)
	tca.issuer = tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), testIssuerLabel, pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
		OcspExpiry:           "8h",
	})
	tca.issuerCert, err = certutil.ParseFromPEM([]byte(tca.issuer.Pem))
	require.NoError(t, err)
	tca.peer = tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef(testProfile, testIssuerLabel, "168h"))
	return tca
}

// service returns the backend service of the tests over the CA
func (tca *testCA) service() *Service {
	return New(tca.cadb, tca.orgsdb, newFakeAuthorizer(), tca.registry)
}

// noCA returns a backend service without an issuer registry, over the DB of
// the CA: the methods that use a key are Unavailable
func (tca *testCA) noCA() *Service {
	return New(tca.cadb, tca.orgsdb, newFakeAuthorizer(), nil)
}

// addProfile stores a profile of the scope
func (tca *testCA) addProfile(orgID, projectID xdb.ID, def *pb.CertProfile) *model.CertificateProfile {
	m, err := model.NewCertificateProfile(orgID, projectID, def)
	if err != nil {
		panic(err)
	}
	return tca.rows.addProfile(m)
}

// newRoot creates and stores a self-signed root of the scope
func (tca *testCA) newRoot(t testing.TB, orgID, projectID xdb.ID, label string) *model.Issuer {
	t.Helper()
	profile, err := pbconv.ProfileFromPb(rootProfileDef(testRootProfile))
	require.NoError(t, err)
	m, err := tca.keys.NewRootIssuer(tca.ctx, &core.IssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
		Type:      pb.AuthorityType_Root,
		Subject:   &csr.X509Subject{CommonName: label + " Root"},
		Provider:  tca.software,
	}, testRootProfile, profile)
	require.NoError(t, err)
	return tca.rows.addIssuer(m)
}

// newMLDSARoot creates and stores a self-signed root with an ML-DSA-44 key
func (tca *testCA) newMLDSARoot(t testing.TB, orgID, projectID xdb.ID, label string) *model.Issuer {
	t.Helper()
	profile, err := pbconv.ProfileFromPb(rootProfileDef(testRootProfile))
	require.NoError(t, err)
	m, err := tca.keys.NewRootIssuer(tca.ctx, &core.IssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
		Type:      pb.AuthorityType_Root,
		Subject:   &csr.X509Subject{CommonName: label + " Root"},
		KeySpec:   &pb.KeySpec{Algo: core.KeyAlgoMLDSA, Size: csr.MLDSA44},
		Provider:  tca.software,
	}, testRootProfile, profile)
	require.NoError(t, err)
	return tca.rows.addIssuer(m)
}

// newChild creates and stores an issuer signed by the parent with the CA
// profile of the parent's scope
func (tca *testCA) newChild(t testing.TB, parent *model.Issuer, caProfile string, orgID, projectID xdb.ID, label string, typ pb.AuthorityType_Enum, cfg *pb.IssuerConfig) *model.Issuer {
	t.Helper()
	res, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{
		OrgID:       parent.OrgID,
		ProjectID:   parent.ProjectID,
		Profile:     caProfile,
		IssuerLabel: parent.Label,
	})
	require.NoError(t, err)
	m, err := tca.keys.NewSignedIssuer(tca.ctx, &core.IssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
		Type:      typ,
		Subject:   &csr.X509Subject{CommonName: label + " CA"},
		Provider:  tca.software,
		Config:    cfg,
	}, res)
	require.NoError(t, err)
	return tca.rows.addIssuer(m)
}

// newPending creates and stores a Pending issuer of the scope
func (tca *testCA) newPending(t testing.TB, orgID, projectID xdb.ID, label string) *model.Issuer {
	t.Helper()
	m, err := tca.keys.NewPendingIssuer(tca.ctx, &core.IssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
		Type:      pb.AuthorityType_Issuing,
		Subject:   &csr.X509Subject{CommonName: label + " CA"},
		Provider:  tca.software,
	})
	require.NoError(t, err)
	return tca.rows.addIssuer(m)
}

// sign issues an end-entity certificate with the issuing CA and the peer
// profile, outside the service
func (tca *testCA) sign(t testing.TB, cn string) *x509.Certificate {
	t.Helper()
	res, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), Profile: testProfile})
	require.NoError(t, err)
	_, csrPEM := newCSR(t, cn)
	crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: string(csrPEM),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
	return crt
}

// newCSR returns the DER and PEM encodings of a certificate request for
// a new key
func newCSR(t testing.TB, cn string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	require.NoError(t, err)
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// keyPEM returns the PEM encoding of the key
func keyPEM(t testing.TB, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}
