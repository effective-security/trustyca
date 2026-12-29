package backend

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// offlineTier is the CAs of another tier, whose keys the deployment of the
// tests does not have: a root and the intermediate CA that signs the
// issuing CAs of the orgs
type offlineTier struct {
	root *testutils.TestCA
	l1   *testutils.TestCA
}

func newOfflineTier(t *testing.T, name string) *offlineTier {
	t.Helper()
	root := testutils.NewTestCA(t, name+" Root", nil)
	return &offlineTier{
		root: root,
		l1:   testutils.NewTestCA(t, name+" L1", root),
	}
}

// activation returns the request that gives a pending issuer the
// certificate the intermediate CA of the tier signs for its request
func (o *offlineTier) activation(t *testing.T, pending *model.Issuer) *privpb.ActivateIssuerRequest {
	t.Helper()
	return &privpb.ActivateIssuerRequest{
		ID:            pending.ID.String(),
		Certificate:   testutils.CertPEM(o.l1.SignCA(t, pending.CsrPem)),
		Intermediates: testutils.CertPEM(o.l1.Cert),
		Root:          testutils.CertPEM(o.root.Cert),
	}
}

// addUpstream gives the org the rows of the CAs of the tier, as the
// activation of an issuer under it does, and returns them: the
// intermediate CA and the root
func (tca *testCA) addUpstream(t *testing.T, orgID xdb.ID, tier *offlineTier) (*model.Issuer, *model.Issuer) {
	t.Helper()
	issuing := testutils.NewTestCA(t, "Under The Tier", tier.l1)
	row := &model.Issuer{
		OrgID:  orgID,
		Label:  "issuing",
		Type:   pb.AuthorityType_Issuing,
		Status: pb.IssuerStatus_Active,
	}
	row.SetCertificate(issuing.Cert, testutils.CertPEM(issuing.Cert), testutils.CertPEM(tier.l1.Cert), testutils.CertPEM(tier.root.Cert))
	rows, skipped, err := core.UpstreamIssuers(row)
	require.NoError(t, err)
	require.Empty(t, skipped)
	require.Len(t, rows, 2)
	inserted, err := tca.rows.registerUpstream(tca.ctx, rows)
	require.NoError(t, err)
	require.Len(t, inserted, 2)
	return inserted[0], inserted[1]
}

// expectActivate is the ActivateIssuer expectation of the DB: the stored
// row gets the certificate
func expectActivate(tca *testCA, times int) {
	tca.cadb.EXPECT().ActivateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, m *model.Issuer) (*model.Issuer, error) {
			return tca.rows.update(m.ID, func(r *model.Issuer) {
				*r = *m
				r.Status = pb.IssuerStatus_Active
				r.CsrPem = ""
			}), nil
		}).Times(times)
}

// TestService_Upstream_KeysLockedFirst covers the order of an operation that
// registers an issuer under the CAs of another tier: the locks of the keys of
// the issuer and of those CAs are taken together, before the issuer is
// stored. Taken by each registration apart, the locks of two operations that
// need the same keys are asked for in two orders.
func TestService_Upstream_KeysLockedFirst(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	// locked checks the locks when the issuer under the tier is stored
	locked := func(tier *offlineTier) func(m *model.Issuer) {
		return func(m *model.Issuer) {
			assert.True(t, tca.rows.keysLocked(
				m.Skid,
				certutil.GetSubjectKeyID(tier.l1.Cert),
				certutil.GetSubjectKeyID(tier.root.Cert),
			), "the keys of %s and of the CAs above it are locked", m.Label)
		}
	}

	activated := newOfflineTier(t, "Locked Activation")
	check := locked(activated)
	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "LOCKED")
	tca.cadb.EXPECT().ActivateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, m *model.Issuer) (*model.Issuer, error) {
			check(m)
			return tca.rows.update(m.ID, func(r *model.Issuer) {
				*r = *m
				r.Status = pb.IssuerStatus_Active
				r.CsrPem = ""
			}), nil
		})
	_, err := svc.ActivateIssuer(admin, activated.activation(t, pending))
	require.NoError(t, err)
	assert.Len(t, tca.rows.upstream(testOrgID()), 2)

	imported := newOfflineTier(t, "Locked Import")
	issuing := testutils.NewTestCA(t, "Locked Import Issuing", imported.l1)
	storeIssuer(tca, locked(imported))
	_, err = svc.ImportIssuer(admin, &privpb.ImportIssuerRequest{
		Label:         "LOCKED_BYO",
		Type:          pb.AuthorityType_Issuing,
		Certificate:   testutils.CertPEM(issuing.Cert),
		Intermediates: testutils.CertPEM(imported.l1.Cert),
		Root:          testutils.CertPEM(imported.root.Cert),
		KeyPem:        keyPEM(t, issuing.Key),
	})
	require.NoError(t, err)
	assert.Len(t, tca.rows.upstream(testOrgID()), 4)
}

// TestService_Upstream_Activate covers the upstream CAs of an org: the CAs
// above an issuer it activates whose keys the deployment does not have are
// registered with it, once for the org, and orgs under the same CA have a
// row each
func TestService_Upstream_Activate(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Offline")
	l1Skid := certutil.GetSubjectKeyID(tier.l1.Cert)
	rootSkid := certutil.GetSubjectKeyID(tier.root.Cert)

	// an issuer of a project: its upstream CAs are of the org
	pending := tca.newPending(t, testOrgID(), testProject.ID, "ONLINE")
	registered := tca.events.count(pb.EventType_IssuerRegistered)
	expectActivate(tca, 1)
	activated, err := svc.ActivateIssuer(admin, tier.activation(t, pending))
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, activated.Status)
	assert.Equal(t, l1Skid, activated.IKID)

	rows := tca.rows.upstream(testOrgID())
	require.Len(t, rows, 2)
	l1, root := rows[0], rows[1]
	assert.Equal(t, l1Skid, l1.Skid)
	assert.Equal(t, "upstream-"+l1Skid[:16], l1.Label)
	assert.Equal(t, pb.AuthorityType_Intermediate, l1.Type)
	assert.Equal(t, pb.IssuerStatus_External, l1.Status)
	assert.True(t, l1.ProjectID.IsZero())
	assert.Empty(t, l1.KeyProvider)
	assert.Empty(t, l1.KeyID)
	assert.Empty(t, l1.KeyProtected)
	assert.Equal(t, rootSkid, l1.Ikid)
	assert.Equal(t, certutil.SHA256Hex(tier.l1.Cert.Raw), l1.Sha256)
	assert.JSONEq(t, `{"CrlRenewal":"720h"}`, string(l1.Config))
	assert.Equal(t, rootSkid, root.Skid)
	assert.Equal(t, pb.AuthorityType_Root, root.Type)
	assert.Equal(t, pb.IssuerStatus_External, root.Status)
	assert.Equal(t, registered+2, tca.events.count(pb.EventType_IssuerRegistered))
	evt := tca.events.last(pb.EventType_IssuerRegistered)
	require.NotNil(t, evt)
	assert.Equal(t, root.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Equal(t, uint64(1), evt.OrgID.UInt64())
	assert.Equal(t, `upstream CA "`+tier.root.Cert.Subject.String()+`" registered: issuer "ONLINE" is under it`, evt.Description.String())

	// the org reads them as its issuers, by ID and by key identifier
	got, err := svc.GetIssuer(admin, &privpb.GetIssuerRequest{IKID: l1Skid})
	require.NoError(t, err)
	assert.Equal(t, l1.ID.String(), got.ID)
	assert.Equal(t, pb.IssuerStatus_External, got.Status)
	assert.Empty(t, got.KeyProvider)
	assert.Equal(t, core.UpstreamCrlRenewal, got.Config.CrlRenewal)
	got, err = svc.GetIssuer(admin, &privpb.GetIssuerRequest{ID: root.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, rootSkid, got.SKID)

	// another issuer of the org under the same CAs: nothing to register
	second := tca.newPending(t, testOrgID(), xdb.ID(0), "ONLINE2")
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin, tier.activation(t, second))
	require.NoError(t, err)
	assert.Len(t, tca.rows.upstream(testOrgID()), 2)
	assert.Equal(t, registered+2, tca.events.count(pb.EventType_IssuerRegistered))

	// another org under the same CAs has rows of its own
	admin2 := testCtx(orgAdminUser, "2")
	other := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "ONLINE")
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin2, tier.activation(t, other))
	require.NoError(t, err)
	rows2 := tca.rows.upstream(xdb.NewID(2))
	require.Len(t, rows2, 2)
	assert.Equal(t, l1Skid, rows2[0].Skid)
	assert.NotEqual(t, l1.ID.UInt64(), rows2[0].ID.UInt64())
	assert.Equal(t, registered+4, tca.events.count(pb.EventType_IssuerRegistered))
	got, err = svc.GetIssuer(admin2, &privpb.GetIssuerRequest{IKID: l1Skid})
	require.NoError(t, err)
	assert.Equal(t, rows2[0].ID.String(), got.ID, "each org reads its own row")
	_, err = svc.GetIssuer(testCtx(orgAdminUser, "3"), &privpb.GetIssuerRequest{IKID: l1Skid})
	assert.EqualError(t, err, "not_found: issuer not found", "an org that is not under the CA")
	_, err = svc.GetIssuer(admin2, &privpb.GetIssuerRequest{ID: l1.ID.String()})
	assert.EqualError(t, err, "not_found: issuer not found", "the row of another org")

	// the deployment serves one certificate for a key identifier: an issuer
	// under another certificate of the same CA is refused
	renewed := &offlineTier{
		root: tier.root,
		l1:   tier.l1.Renew(t),
	}
	third := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "ONLINE3")
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin2, renewed.activation(t, third))
	assert.EqualError(t, err, "conflict: another certificate is registered for the key of a CA above the issuer: the deployment serves one certificate for a key and for a key identifier")

	// a failure of the DB
	fourth := tca.newPending(t, xdb.NewID(3), xdb.ID(0), "ONLINE")
	tca.rows.failUpstream(errors.New("db down"))
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(testCtx(orgAdminUser, "3"), tier.activation(t, fourth))
	assert.EqualError(t, err, "unexpected: failed to register the upstream CAs")
	tca.rows.failUpstream(nil)
	assert.Empty(t, tca.rows.upstream(xdb.NewID(3)))

	// the settings of an upstream CA are the org's: how early its CRL is
	// reported as due. It has no lifecycle: it is removed, not archived.
	tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
			assert.Equal(t, l1.ID.UInt64(), req.ID)
			assert.Equal(t, pb.IssuerStatus_Unknown, req.Status)
			return tca.rows.update(l1.ID, func(r *model.Issuer) {
				r.Config = model.JSON(req.Config)
			}), nil
		})
	updated, err := svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{
		ID: l1.ID.String(),
		Config: &pb.IssuerConfig{
			CrlRenewal: "240h",
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "240h", updated.Config.CrlRenewal)
	assert.Equal(t, pb.IssuerStatus_External, updated.Status)
	// the addresses and the profiles of an issuer are not settings of an
	// upstream CA: every org under it is answered with its row
	for _, cfg := range []*pb.IssuerConfig{
		{CrlRenewal: "240h", CrlURL: "https://elsewhere.example/crl"},
		{AiaURL: "https://elsewhere.example/cert"},
		{OcspURL: "https://elsewhere.example/ocsp", DelegatedOcspProfile: "ocsp"},
		{AllowedProfiles: []string{"server"}},
		{CrlExpiry: "12h"},
	} {
		_, err = svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{ID: l1.ID.String(), Config: cfg})
		assert.EqualError(t, err, "bad_request: invalid config: an upstream CA has one setting, CrlRenewal")
	}
	_, err = svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{ID: l1.ID.String(), Status: pb.IssuerStatus_Archived})
	assert.EqualError(t, err, "conflict: issuer status External cannot change to Archived")

	// it signs nothing: a profile that names it resolves to no issuer
	tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("upstream-peer", l1.Label, "1h"))
	_, csrPEM := newCSR(t, "leaf.example.com")
	_, err = svc.SignCertificate(admin, &privpb.SignCertificateRequest{Profile: "upstream-peer", Request: csrPEM})
	assert.EqualError(t, err, "conflict: issuer is not active")
	_, err = svc.PublishCrls(admin, &privpb.PublishCrlsRequest{IKID: l1Skid})
	assert.EqualError(t, err, "conflict: issuer is external: the tier that has its key signs its CRL, which is imported")
}

// TestService_Upstream_ForgedRoot covers an org under the intermediate CA of
// another tier that names, as its root, a certificate it wrote with the name
// and the public key of that CA. The signatures below it verify, and nothing
// verifies the certificate itself, so it is refused: it would otherwise be
// the certificate the deployment has for that key, for the other orgs under
// the CA too.
func TestService_Upstream_ForgedRoot(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	tier := newOfflineTier(t, "Shared")
	attacker := testutils.NewTestCA(t, "Attacker", nil)

	template := *tier.l1.Cert
	template.SerialNumber = big.NewInt(4242)
	template.KeyUsage = x509.KeyUsageCertSign
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(2 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, &template, attacker.Cert, &tier.l1.Key.PublicKey, attacker.Key)
	require.NoError(t, err)
	forged, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.True(t, core.KeyIDDerived(forged), "the forged certificate has the key of the CA, so its identifier too")

	const refused = "bad_request: failed to activate issuer: the root of the chain is not a self-signed CA certificate"
	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "FORGER")
	signed := testutils.CertPEM(tier.l1.SignCA(t, pending.CsrPem))
	_, err = svc.ActivateIssuer(testCtx(orgAdminUser, "1"), &privpb.ActivateIssuerRequest{
		ID:          pending.ID.String(),
		Certificate: signed,
		Root:        testutils.CertPEM(forged),
	})
	assert.EqualError(t, err, refused)
	// the real CA as the root is refused too: the root above it is missing
	_, err = svc.ActivateIssuer(testCtx(orgAdminUser, "1"), &privpb.ActivateIssuerRequest{
		ID:          pending.ID.String(),
		Certificate: signed,
		Root:        testutils.CertPEM(tier.l1.Cert),
	})
	assert.EqualError(t, err, refused)
	assert.Empty(t, tca.rows.upstream(testOrgID()), "nothing is registered for the key of the CA")

	// the same request as a ceremony is refused when it is asked for
	_, err = svc.CreateCeremony(testCtx(orgAdminUser, "1"), &privpb.CreateCeremonyRequest{
		IssuerActivation: &privpb.ActivateIssuerRequest{
			ID:          pending.ID.String(),
			Certificate: signed,
			Root:        testutils.CertPEM(forged),
		},
	})
	assert.EqualError(t, err, refused)

	// another org under the same CA gets its rows, with the certificate
	// the root signed, and the CRL of the CA is taken
	victim := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "VICTIM")
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(testCtx(orgAdminUser, "2"), tier.activation(t, victim))
	require.NoError(t, err)
	rows := tca.rows.upstream(xdb.NewID(2))
	require.Len(t, rows, 2)
	l1Skid := certutil.GetSubjectKeyID(tier.l1.Cert)
	for _, row := range rows {
		if row.Skid == l1Skid {
			assert.Equal(t, strings.TrimSpace(testutils.CertPEM(tier.l1.Cert)), strings.TrimSpace(row.Pem))
		}
	}
	crls := newUpstreamCrls()
	crls.serve(tca)
	_, err = svc.ImportCrl(testCtx(orgAdminUser, "2"), &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 1)})
	require.NoError(t, err)
}

// TestService_Upstream_KeyID covers a CA above an issuer whose key
// identifier is not derived from its key: the deployment does not answer
// for it, and the issuer is activated all the same
func TestService_Upstream_KeyID(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Chosen")

	// the intermediate CA gets a certificate with an identifier its signer
	// chose
	template := *tier.l1.Cert
	template.SubjectKeyId = []byte("0123456789abcdefghij")
	template.SerialNumber = big.NewInt(77)
	der, err := x509.CreateCertificate(rand.Reader, &template, tier.root.Cert, &tier.l1.Key.PublicKey, tier.root.Key)
	require.NoError(t, err)
	tier.l1.Cert, err = x509.ParseCertificate(der)
	require.NoError(t, err)
	require.False(t, core.KeyIDDerived(tier.l1.Cert))

	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "ONLINE")
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin, tier.activation(t, pending))
	require.NoError(t, err)
	rows := tca.rows.upstream(testOrgID())
	require.Len(t, rows, 1, "the root only")
	assert.Equal(t, certutil.GetSubjectKeyID(tier.root.Cert), rows[0].Skid)

	// the issuer itself is known by the identifier of its own key: a
	// certificate that gives it the identifier of another CA is refused,
	// and nothing is written
	claimed := tca.newPending(t, testOrgID(), xdb.ID(0), "CLAIMED")
	request, err := csr.ParsePEM([]byte(claimed.CsrPem))
	require.NoError(t, err)
	der, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(78),
		Subject:               request.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          tier.root.Cert.SubjectKeyId,
	}, tier.root.Cert, request.PublicKey, tier.root.Key)
	require.NoError(t, err)
	_, err = svc.ActivateIssuer(admin, &privpb.ActivateIssuerRequest{
		ID:          claimed.ID.String(),
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Root:        testutils.CertPEM(tier.root.Cert),
	})
	assert.EqualError(t, err, "bad_request: failed to activate issuer: the subject key identifier of the certificate is not derived from its key")
	assert.Len(t, tca.rows.upstream(testOrgID()), 1)
}

// crlPEMOf returns the PEM of the DER of a CRL
func crlPEMOf(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: core.CrlPEMType, Bytes: der}))
}

// upstreamCrls are the CRLs of the upstream CAs the mock DB keeps: one for
// a key identifier, which the first import creates
type upstreamCrls struct {
	mu     sync.Mutex
	nextID uint64
	crls   map[string]*model.Crl
	// err fails the next import
	err error
	// stored is called after an import stored its CRL
	stored func()
}

func newUpstreamCrls() *upstreamCrls {
	return &upstreamCrls{
		nextID: 7000,
		crls:   map[string]*model.Crl{},
	}
}

func (s *upstreamCrls) serve(tca *testCA) {
	tca.cadb.EXPECT().GetCrl(gomock.Any(), gomock.Any()).DoAndReturn(s.get).AnyTimes()
	tca.cadb.EXPECT().ImportCrl(gomock.Any(), gomock.Any()).DoAndReturn(s.importCrl).AnyTimes()
	tca.rows.serveCrls(s.getMany)
}

func (s *upstreamCrls) getMany(ctx context.Context, ikids []string) ([]*model.Crl, error) {
	var res []*model.Crl
	for _, ikid := range ikids {
		crl, err := s.get(ctx, ikid)
		if err == nil {
			res = append(res, crl)
		}
	}
	return res, nil
}

func (s *upstreamCrls) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *upstreamCrls) get(_ context.Context, ikid string) (*model.Crl, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if row, ok := s.crls[ikid]; ok {
		res := *row
		return &res, nil
	}
	return nil, notFoundErr("crl", ikid)
}

func (s *upstreamCrls) importCrl(_ context.Context, m *model.Crl) (*model.Crl, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		err := s.err
		s.err = nil
		return nil, err
	}
	row := *m
	if current, ok := s.crls[m.Ikid]; ok {
		// the row of the deployment keeps its ID and the org that made it
		row.ID = current.ID
		row.OrgID = current.OrgID
		row.IssuerID = current.IssuerID
	} else {
		s.nextID++
		row.ID = xdb.NewID(s.nextID)
		row.OrgID = ownID(row.OrgID)
		row.IssuerID = ownID(row.IssuerID)
	}
	row.CreatedAt = xdb.UTC(time.Now())
	s.crls[m.Ikid] = &row
	if s.stored != nil {
		s.stored()
	}
	res := row
	return &res, nil
}

func TestService_ImportCrl(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	admin2 := testCtx(orgAdminUser, "2")
	tier := newOfflineTier(t, "CRL Tier")
	foreign := newOfflineTier(t, "CRL Foreign Tier")
	l1, _ := tca.addUpstream(t, testOrgID(), tier)
	l1Org2, _ := tca.addUpstream(t, xdb.NewID(2), tier)
	tca.addUpstream(t, xdb.NewID(2), foreign)
	crls := newUpstreamCrls()
	crls.serve(tca)

	_, err := svc.ImportCrl(admin, nil)
	assert.EqualError(t, err, "bad_request: missing CRL")
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: "  \n"})
	assert.EqualError(t, err, "bad_request: missing CRL")
	valid := tier.l1.SignCRL(t, 5, big.NewInt(1001))
	_, err = svc.ImportCrl(testCtx(orgAdminUser, ""), &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: "junk"})
	assert.EqualError(t, err, `bad_request: invalid CRL: the CRL is not a PEM "X509 CRL" block`)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: valid + valid})
	assert.EqualError(t, err, "bad_request: invalid CRL: the PEM has more than one block: a CRL is imported alone")

	// the CRL names its CA: an upstream CA of the org of the caller
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: testutils.NewTestCA(t, "Unknown CA", nil).SignCRL(t, 1)})
	assert.EqualError(t, err, "not_found: no upstream CA of the org signed the CRL")
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: foreign.l1.SignCRL(t, 1)})
	assert.EqualError(t, err, "not_found: no upstream CA of the org signed the CRL", "an upstream CA of another org only")
	_, err = svc.ImportCrl(testCtx(orgAdminUser, "3"), &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "not_found: no upstream CA of the org signed the CRL")

	// an upstream CA is org-wide: a role in a project does not import its
	// CRL, and a stranger does not learn that the org has it
	_, err = svc.ImportCrl(testCtx(projectAdminUser, "1"), &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.ImportCrl(apiKeyScopedCtx("1", "201", "ca:write"), &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.ImportCrl(testCtx(strangerUser, "1"), &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "not_found: issuer not found")

	// the CRL of an issuer with its key in the deployment is published
	held := testutils.NewTestCA(t, "Held CA", nil)
	heldRow := &model.Issuer{
		OrgID:       testOrgID(),
		Label:       "HELD",
		Type:        pb.AuthorityType_Root,
		Status:      pb.IssuerStatus_Active,
		KeyProvider: core.SoftwareKeyProvider,
		KeyID:       "trustyca/1/0/HELD",
	}
	heldRow.SetCertificate(held.Cert, testutils.CertPEM(held.Cert), "", testutils.CertPEM(held.Cert))
	tca.rows.addIssuer(heldRow)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: held.SignCRL(t, 1)})
	assert.EqualError(t, err, `conflict: the key of issuer "HELD" is in the deployment: its CRL is published, not imported`)

	// a CRL the CA did not sign, and one that is not current
	forged, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(9),
		ThisUpdate: time.Now().Add(-time.Hour),
		NextUpdate: time.Now().Add(time.Hour),
	}, tier.l1.Cert, foreign.l1.Key)
	require.NoError(t, err)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: crlPEMOf(forged)})
	assert.ErrorContains(t, err, "bad_request: invalid CRL: the CRL is not signed by "+l1.Subject)
	expired, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(9),
		ThisUpdate: time.Now().Add(-48 * time.Hour),
		NextUpdate: time.Now().Add(-time.Hour),
	}, tier.l1.Cert, tier.l1.Key)
	require.NoError(t, err)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: crlPEMOf(expired)})
	assert.ErrorContains(t, err, "bad_request: invalid CRL: the CRL is past its next update: ")
	_, err = crls.get(tca.ctx, l1.Skid)
	assert.Error(t, err, "nothing was stored")

	// the first CRL of the upstream CA
	imported := tca.events.count(pb.EventType_CrlImported)
	res, err := svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: valid})
	require.NoError(t, err)
	require.NotNil(t, res.Crl)
	assert.Equal(t, "5", res.Crl.Number)
	assert.Equal(t, l1.Skid, res.Crl.IKID)
	assert.Equal(t, l1.ID.String(), res.Crl.IssuerID)
	assert.Equal(t, "1", res.Crl.OrgID)
	assert.Equal(t, l1.Subject, res.Crl.Issuer)
	assert.Equal(t, valid, res.Crl.Pem)
	parsed, err := core.ParseCrl(res.Crl.Pem)
	require.NoError(t, err)
	require.NoError(t, parsed.CheckSignatureFrom(tier.l1.Cert))
	require.Len(t, parsed.RevokedCertificateEntries, 1)
	assert.Equal(t, imported+1, tca.events.count(pb.EventType_CrlImported))
	evt := tca.events.last(pb.EventType_CrlImported)
	require.NotNil(t, evt)
	assert.Equal(t, uint64(1), evt.OrgID.UInt64())
	assert.Equal(t, `CRL 5 of upstream CA "`+l1.Subject+`" imported`, evt.Description.String())

	// the CRL only moves forward
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: valid})
	assert.EqualError(t, err, "conflict: the CRL is not newer than the stored one: its number 5 is not greater than 5")
	_, err = svc.ImportCrl(admin2, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 4)})
	assert.EqualError(t, err, "conflict: the CRL is not newer than the stored one: its number 4 is not greater than 5")

	// another org under the CA imports the next one: the answer names its
	// own row of the upstream CA, the CRL is the one of the deployment
	next := tier.l1.SignCRL(t, 6, big.NewInt(1001), big.NewInt(1002))
	res, err = svc.ImportCrl(admin2, &privpb.ImportCrlRequest{Crl: next})
	require.NoError(t, err)
	assert.Equal(t, "6", res.Crl.Number)
	assert.Equal(t, "2", res.Crl.OrgID)
	assert.Equal(t, l1Org2.ID.String(), res.Crl.IssuerID)
	assert.Equal(t, next, res.Crl.Pem)
	stored, err := crls.get(tca.ctx, l1.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1.ID.UInt64(), stored.IssuerID.UInt64(), "one row for the key identifier")

	// both orgs read it, each as the CRL of its own upstream CA
	for _, c := range []struct {
		ctx context.Context
		org string
		row *model.Issuer
	}{
		{admin, "1", l1},
		{admin2, "2", l1Org2},
		{testCtx(orgSecurityUser, "2"), "2", l1Org2},
		{apiKeyCtx("2", ""), "2", l1Org2},
	} {
		got, err := svc.GetCRL(c.ctx, &privpb.GetCrlRequest{IKID: l1.Skid})
		require.NoError(t, err)
		assert.Equal(t, "6", got.Crl.Number)
		assert.Equal(t, c.org, got.Crl.OrgID)
		assert.Equal(t, c.row.ID.String(), got.Crl.IssuerID)
		assert.Equal(t, next, got.Crl.Pem)
	}
	_, err = svc.GetCRL(testCtx(orgAdminUser, "3"), &privpb.GetCrlRequest{IKID: l1.Skid})
	assert.EqualError(t, err, "not_found: CRL not found", "an org that is not under the CA")
	_, err = svc.GetCRL(testCtx(strangerUser, "2"), &privpb.GetCrlRequest{IKID: l1.Skid})
	assert.EqualError(t, err, "not_found: CRL not found")
	public, err := svc.GetCRL(serviceCtx("trustyca-cis"), &privpb.GetCrlRequest{IKID: l1.Skid})
	require.NoError(t, err)
	assert.Equal(t, "1", public.Crl.OrgID, "the row as it is stored")

	// what the DB refuses in its transaction
	newer := func(number int64) *privpb.ImportCrlRequest {
		return &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, number)}
	}
	crls.fail(errors.WithStack(&db.StaleCrlError{
		CrlNumber:  9,
		ThisUpdate: xdb.ParseTime("2026-12-01T10:20:30Z"),
	}))
	_, err = svc.ImportCrl(admin, newer(7))
	assert.EqualError(t, err, "conflict: the CRL is not newer than the last one imported for the CA: number 9, issued 2026-12-01T10:20:30Z", "another import was first, or the CRL went with the last row")
	crls.fail(errors.WithStack(db.ErrIssuerKeyConflict))
	_, err = svc.ImportCrl(admin, newer(7))
	assert.EqualError(t, err, "conflict: the key of the CA is in the deployment: its CRL is published, not imported")
	crls.fail(notFoundErr("issuer", l1.ID.UInt64()))
	_, err = svc.ImportCrl(admin, newer(7))
	assert.EqualError(t, err, "not_found: no upstream CA of the org signed the CRL", "the row was removed since")
	crls.fail(errors.New("db down"))
	_, err = svc.ImportCrl(admin, newer(7))
	assert.EqualError(t, err, "unexpected: failed to import CRL")
	assert.Equal(t, imported+2, tca.events.count(pb.EventType_CrlImported))
}

// TestService_ImportCrl_RevokedIssuer reports the issuers of the deployment
// that an imported CRL revokes, each to its own org, whichever org imported
// the CRL
func TestService_ImportCrl_RevokedIssuer(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Revoking Tier")
	tca.addUpstream(t, testOrgID(), tier)
	tca.addUpstream(t, xdb.NewID(2), tier)
	newUpstreamCrls().serve(tca)

	issuing := testutils.NewTestCA(t, "Revoked Issuing", tier.l1)
	row := &model.Issuer{
		OrgID:       xdb.NewID(2),
		ProjectID:   xdb.NewID(205),
		Label:       "ISSUING",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Active,
		KeyProvider: core.SoftwareKeyProvider,
		KeyID:       "trustyca/2/205/ISSUING",
	}
	row.SetCertificate(issuing.Cert, testutils.CertPEM(issuing.Cert), testutils.CertPEM(tier.l1.Cert), testutils.CertPEM(tier.root.Cert))
	row = tca.rows.addIssuer(row)
	serial := issuing.Cert.SerialNumber

	// a CRL that lists none of them reports nothing
	_, err := svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 1, big.NewInt(1001))})
	require.NoError(t, err)
	assert.Zero(t, tca.events.count(pb.EventType_CertificateRevoked))

	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRLAt(t, 2, at, big.NewInt(1001), serial)})
	require.NoError(t, err)
	require.Equal(t, 1, tca.events.count(pb.EventType_CertificateRevoked))
	evt := tca.events.last(pb.EventType_CertificateRevoked)
	assert.Equal(t, "Issuer revoked by the CA above it", evt.Title)
	assert.Equal(t, uint64(2), evt.OrgID.UInt64())
	assert.Equal(t, uint64(205), evt.ProjectID.UInt64())
	assert.True(t, evt.ReferenceID.IsZero(), "the event is about an issuer, not a certificate record")
	assert.Empty(t, evt.Email.String(), "who imported the CRL is of another org")
	assert.Equal(t, `issuer "ISSUING" is still Active, and CRL 2 of "`+tier.l1.Cert.Subject.String()+
		`" revokes its certificate since `+at.Add(-time.Hour).Format(time.RFC3339)+`: Unspecified`, evt.Description.String())
	stored, err := tca.rows.getIssuer(tca.ctx, row.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, stored.Status, "it is reported, not changed")

	// the next CRL reports it again while it is in use
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 3, serial)})
	require.NoError(t, err)
	assert.Equal(t, 2, tca.events.count(pb.EventType_CertificateRevoked))
	tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 4, serial)})
	require.NoError(t, err)
	assert.Equal(t, 2, tca.events.count(pb.EventType_CertificateRevoked))

	// the root revokes the intermediate CA: each org that has it is told
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.root.SignCRL(t, 1, tier.l1.Cert.SerialNumber)})
	require.NoError(t, err)
	assert.Equal(t, 4, tca.events.count(pb.EventType_CertificateRevoked))

	// the CRL is stored: a report that fails does not fail the import
	tca.rows.update(row.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Active })
	tca.rows.mu.Lock()
	tca.rows.serialErr = errors.New("db down")
	tca.rows.mu.Unlock()
	res, err := svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 5, serial)})
	require.NoError(t, err)
	assert.Equal(t, "5", res.Crl.Number)
	assert.Equal(t, 4, tca.events.count(pb.EventType_CertificateRevoked))
}

// TestService_ImportCrl_RemovalEntry refuses a complete CRL that says a
// certificate is no longer revoked: nothing is stored and no org is told
func TestService_ImportCrl_RemovalEntry(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Removing Tier")
	tca.addUpstream(t, testOrgID(), tier)
	tca.addUpstream(t, xdb.NewID(2), tier)
	crls := newUpstreamCrls()
	crls.serve(tca)

	_, err := svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: tier.root.SignCRL(t, 1)})
	require.NoError(t, err)
	require.Equal(t, 1, tca.events.count(pb.EventType_CrlImported))

	at := time.Now().Add(-time.Hour)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: at,
		NextUpdate: at.AddDate(0, 0, 30),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{
				SerialNumber:   tier.l1.Cert.SerialNumber,
				RevocationTime: at,
				ReasonCode:     int(pb.ReasonCode_RemoveFromCRL),
			},
		},
	}, tier.root.Cert, tier.root.Key)
	require.NoError(t, err)
	_, err = svc.ImportCrl(admin, &privpb.ImportCrlRequest{Crl: string(pem.EncodeToMemory(&pem.Block{Type: core.CrlPEMType, Bytes: der}))})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.EqualError(t, err, "bad_request: invalid CRL: a complete CRL has no removal entry: the entry of certificate "+
		tier.l1.Cert.SerialNumber.String()+" has the reason RemoveFromCRL")

	current, err := crls.get(tca.ctx, core.CrlIssuerKeyID(&x509.RevocationList{AuthorityKeyId: tier.root.Cert.SubjectKeyId}))
	require.NoError(t, err)
	assert.EqualValues(t, 1, current.CrlNumber, "the stored CRL stays")
	assert.Equal(t, 1, tca.events.count(pb.EventType_CrlImported))
	assert.Zero(t, tca.events.count(pb.EventType_CertificateRevoked))
}

// TestService_ImportCrl_RevokedIssuer_Canceled reports the revoked issuers
// when the request ends as soon as the CRL is stored: the same CRL is not
// imported again, so no other call would
func TestService_ImportCrl_RevokedIssuer_Canceled(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	tier := newOfflineTier(t, "Canceled Tier")
	tca.addUpstream(t, testOrgID(), tier)
	tca.addUpstream(t, xdb.NewID(2), tier)
	crls := newUpstreamCrls()
	crls.serve(tca)

	ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
	defer cancel()
	crls.stored = cancel
	_, err := svc.ImportCrl(ctx, &privpb.ImportCrlRequest{Crl: tier.root.SignCRL(t, 1, tier.l1.Cert.SerialNumber)})
	require.NoError(t, err)
	require.Error(t, ctx.Err())
	assert.ElementsMatch(t, []uint64{1, 2}, tca.events.orgs(pb.EventType_CertificateRevoked))
}

// TestService_ImportCrl_RevokedIssuer_Pages reports a CA that many orgs are
// under once to each of them, over the pages of the list, and an event that
// is not written stops none of the others
func TestService_ImportCrl_RevokedIssuer_Pages(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	tier := newOfflineTier(t, "Shared Tier")
	const orgs = 201
	const lost = 150
	var want []uint64
	for id := uint64(1); id <= orgs; id++ {
		tca.addUpstream(t, xdb.NewID(id), tier)
		if id != lost {
			want = append(want, id)
		}
	}
	newUpstreamCrls().serve(tca)
	tca.events.createErr = errors.New("db down")
	tca.events.createErrOrg = lost

	_, err := svc.ImportCrl(testCtx(orgAdminUser, "1"), &privpb.ImportCrlRequest{
		Crl: tier.root.SignCRL(t, 1, tier.l1.Cert.SerialNumber),
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, want, tca.events.orgs(pb.EventType_CertificateRevoked))
}

func TestService_ImportCrl_DbError(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "CRL Db Tier")
	l1, _ := tca.addUpstream(t, testOrgID(), tier)
	req := &privpb.ImportCrlRequest{Crl: tier.l1.SignCRL(t, 1)}

	tca.cadb.EXPECT().GetCrl(gomock.Any(), l1.Skid).Return(nil, errors.New("db down"))
	_, err := svc.ImportCrl(admin, req)
	assert.EqualError(t, err, "unexpected: unable to find CRL")

	// the row of the upstream CA does not parse: the failure is the
	// server's
	tca.rows.update(l1.ID, func(r *model.Issuer) {
		r.Pem = "not a certificate"
	})
	tca.cadb.EXPECT().GetCrl(gomock.Any(), l1.Skid).Return(nil, notFoundErr("crl", l1.Skid))
	_, err = svc.ImportCrl(admin, req)
	assert.EqualError(t, err, "unexpected: unable to verify CRL")
}

// TestService_ImportCrl_CheckAccess runs the access check of the
// interceptor on the import: an Admin or a Security officer of the org, or
// an API key with ca:write
func TestService_ImportCrl_CheckAccess(t *testing.T) {
	t.Parallel()
	authorizer := newFakeAuthorizer()
	const method = pb.CA_ImportCrl_FullMethodName
	req := &privpb.ImportCrlRequest{Crl: "crl"}

	for _, user := range []string{orgOwnerUser, orgAdminUser, orgSecurityUser} {
		err := authctx.CheckAccess(testCtx(user, "1"), authorizer, req, method)
		require.NoError(t, err, user)
	}
	for _, user := range []string{orgUserUser, projectViewerUser, projectAdminUser, strangerUser} {
		err := authctx.CheckAccess(testCtx(user, "1"), authorizer, req, method)
		assert.ErrorContains(t, err, "forbidden: ", user)
	}
	err := authctx.CheckAccess(apiKeyCtx("1", ""), authorizer, req, method)
	assert.ErrorContains(t, err, "forbidden: insufficient scope", "a key without ca:write")
	err = authctx.CheckAccess(apiKeyScopedCtx("1", "", "ca:write"), authorizer, req, method)
	require.NoError(t, err)
}

// TestService_DeleteIssuer_Upstream covers the removal of the row an org
// has of an upstream CA
func TestService_DeleteIssuer_Upstream(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Delete Tier")
	l1, root := tca.addUpstream(t, testOrgID(), tier)
	l1Org2, _ := tca.addUpstream(t, xdb.NewID(2), tier)

	_, err := svc.DeleteIssuer(admin, &privpb.DeleteIssuerRequest{ID: l1Org2.ID.String()})
	assert.EqualError(t, err, "not_found: issuer not found", "the row of another org")
	_, err = svc.DeleteIssuer(testCtx(projectAdminUser, "1"), &privpb.DeleteIssuerRequest{ID: l1.ID.String()})
	assert.EqualError(t, err, "forbidden: access denied", "an org-wide row and a role in a project")

	// while an issuer of the org is under it, it stays
	tca.cadb.EXPECT().DeleteUpstreamIssuer(gomock.Any(), uint64(1), root.ID.UInt64()).Return(nil, errors.WithStack(db.ErrIssuerInUse))
	_, err = svc.DeleteIssuer(admin, &privpb.DeleteIssuerRequest{ID: root.ID.String()})
	assert.EqualError(t, err, "conflict: an issuer of the org is under the upstream CA: it is removed after them")
	tca.cadb.EXPECT().DeleteUpstreamIssuer(gomock.Any(), uint64(1), l1.ID.UInt64()).Return(nil, notFoundErr("issuer", l1.ID.UInt64()))
	_, err = svc.DeleteIssuer(admin, &privpb.DeleteIssuerRequest{ID: l1.ID.String()})
	assert.EqualError(t, err, "not_found: issuer not found", "removed by another request")
	tca.cadb.EXPECT().DeleteUpstreamIssuer(gomock.Any(), uint64(1), l1.ID.UInt64()).Return(nil, errors.New("db down"))
	_, err = svc.DeleteIssuer(admin, &privpb.DeleteIssuerRequest{ID: l1.ID.String()})
	assert.EqualError(t, err, "unexpected: failed to delete issuer")

	// no key is destroyed: the row has none
	deleted := tca.events.count(pb.EventType_IssuerDeleted)
	tca.cadb.EXPECT().DeleteUpstreamIssuer(gomock.Any(), uint64(1), l1.ID.UInt64()).Return(l1, nil)
	_, err = svc.DeleteIssuer(admin, &privpb.DeleteIssuerRequest{ID: l1.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, deleted+1, tca.events.count(pb.EventType_IssuerDeleted))
	evt := tca.events.last(pb.EventType_IssuerDeleted)
	require.NotNil(t, evt)
	assert.Equal(t, l1.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Equal(t, `upstream CA "`+l1.Subject+`" deleted`, evt.Description.String())
}

// TestService_Upstream_Revoked refuses to activate or to import an issuer
// that a CRL the deployment serves revokes, itself or a CA above it: when
// the request or its ceremony is prepared, and again in the transaction
func TestService_Upstream_Revoked(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	tier := newOfflineTier(t, "Revoked Tier")
	tca.addUpstream(t, xdb.NewID(2), tier)
	crls := newUpstreamCrls()
	crls.serve(tca)
	importCrl := func(crl string) {
		t.Helper()
		_, err := svc.ImportCrl(testCtx(orgAdminUser, "2"), &privpb.ImportCrlRequest{Crl: crl})
		require.NoError(t, err)
	}
	serialOf := func(req *privpb.ActivateIssuerRequest) *big.Int {
		crt, err := certutil.ParseFromPEM([]byte(req.Certificate))
		require.NoError(t, err)
		return crt.SerialNumber
	}
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	since := at.Add(-time.Hour).Format(time.RFC3339)
	l1Name, rootName := tier.l1.Cert.Subject.String(), tier.root.Cert.Subject.String()

	// the CRL another org brought lists the certificate
	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "ONLINE")
	req := tier.activation(t, pending)
	crt, err := certutil.ParseFromPEM([]byte(req.Certificate))
	require.NoError(t, err)
	importCrl(tier.l1.SignCRLAt(t, 1, at, serialOf(req)))
	revokedMsg := "conflict: the certificate of the issuer is revoked: CRL 1 of \"" + l1Name + "\" lists \"" +
		crt.Subject.String() + "\" since " + since + ": Unspecified"
	_, err = svc.ActivateIssuer(admin, req)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.EqualError(t, err, revokedMsg)
	_, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerActivation: req})
	assert.EqualError(t, err, revokedMsg, "nobody is asked to approve it")
	assert.Zero(t, tca.events.count(pb.EventType_IssuerActivated))

	// a CRL that is imported after the checks of the request is seen by the
	// transaction, which stores nothing
	importCrl(tier.l1.SignCRLAt(t, 2, at))
	tca.rows.onRegisterUpstream = func() {
		// the operation waits for the lock that this import holds: only a
		// check that comes after the lock sees the CRL
		importCrl(tier.l1.SignCRLAt(t, 3, at, serialOf(req)))
	}
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin, req)
	assert.EqualError(t, err, strings.Replace(revokedMsg, "CRL 1", "CRL 3", 1))
	assert.Zero(t, tca.events.count(pb.EventType_IssuerActivated))
	tca.rows.onRegisterUpstream = nil

	// the entry was a hold: the next CRL lifts it
	again := tca.newPending(t, testOrgID(), xdb.ID(0), "ONLINE2")
	req = tier.activation(t, again)
	importCrl(tier.l1.SignCRLAt(t, 4, at))
	expectActivate(tca, 1)
	_, err = svc.ActivateIssuer(admin, req)
	require.NoError(t, err)

	// the root revokes the intermediate CA: nothing comes under it, an
	// issuer that is imported with its key neither
	importCrl(tier.root.SignCRLAt(t, 1, at, tier.l1.Cert.SerialNumber))
	aboveMsg := "conflict: the certificate of a CA above the issuer is revoked: CRL 1 of \"" + rootName + "\" lists \"" +
		l1Name + "\" since " + since + ": Unspecified"
	third := tca.newPending(t, testOrgID(), xdb.ID(0), "ONLINE3")
	_, err = svc.ActivateIssuer(admin, tier.activation(t, third))
	assert.EqualError(t, err, aboveMsg)
	issuing := testutils.NewTestCA(t, "Imported Issuing", tier.l1)
	key, err := certutil.EncodePrivateKeyToPEM(issuing.Key)
	require.NoError(t, err)
	imported := &privpb.ImportIssuerRequest{
		Label:         "IMPORTED",
		Type:          pb.AuthorityType_Issuing,
		Certificate:   testutils.CertPEM(issuing.Cert),
		Intermediates: testutils.CertPEM(tier.l1.Cert),
		Root:          testutils.CertPEM(tier.root.Cert),
		KeyPem:        string(key),
	}
	_, err = svc.ImportIssuer(admin, imported)
	assert.EqualError(t, err, aboveMsg)

	// the import checks again in its transaction too, after the lock
	tca.rows.serveCrls(func(context.Context, []string) ([]*model.Crl, error) {
		return nil, nil
	})
	tca.rows.onRegisterUpstream = func() {
		tca.rows.serveCrls(crls.getMany)
	}
	tca.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, m *model.Issuer, _ *model.RootCertificate) (*model.Issuer, error) {
			res := *m
			res.ID = xdb.NewID(9001)
			return &res, nil
		})
	registered := tca.events.count(pb.EventType_IssuerRegistered)
	_, err = svc.ImportIssuer(admin, imported)
	assert.EqualError(t, err, aboveMsg)
	assert.Equal(t, registered, tca.events.count(pb.EventType_IssuerRegistered))

	// a CRL that is not read lets nothing through
	tca.rows.serveCrls(func(context.Context, []string) ([]*model.Crl, error) {
		return nil, errors.New("db down")
	})
	_, err = svc.ImportIssuer(admin, imported)
	assert.EqualError(t, err, "unexpected: unable to check the revocation of the issuer")
}
