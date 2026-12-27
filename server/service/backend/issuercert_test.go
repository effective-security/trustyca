package backend

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// requestDER returns the DER of the single request of a PEM text
func requestDER(t testing.TB, pemText string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	require.NotNil(t, block)
	return block.Bytes
}

// rowID returns the value of the ID an API message carries
func rowID(t testing.TB, id string) uint64 {
	t.Helper()
	res, err := xdb.ParseID(id)
	require.NoError(t, err)
	return res.UInt64()
}

// storeIssuerCertificate is the RegisterCertificate expectation of a signing
// step: the certificate and its issue event go in one call, the check sees
// both, and the DB stores what it does not refuse (validIssuance)
func storeIssuerCertificate(tca *testCA, check func(m *model.Certificate, evt *model.Event)) {
	tca.cadb.EXPECT().RegisterCertificate(gomock.Any(), gomock.Any(), gomock.Not(gomock.Nil())).DoAndReturn(
		func(_ context.Context, m *model.Certificate, evt *model.Event) (*model.Certificate, error) {
			if check != nil {
				check(m, evt)
			}
			res, err := validIssuance(m, evt)
			if err != nil {
				return nil, err
			}
			res.ID = xdb.NewID(900)
			return res, nil
		})
}

// activateRow is the ActivateIssuer expectation of an activation that the
// DB accepts
func activateRow(tca *testCA) {
	tca.cadb.EXPECT().ActivateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, m *model.Issuer) (*model.Issuer, error) {
			return tca.rows.update(m.ID, func(r *model.Issuer) {
				*r = *m
				r.Status = pb.IssuerStatus_Active
				r.CsrPem = ""
			}), nil
		})
}

func TestService_SignIssuerCertificate(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx(orgAdminUser, "1")
	// the subordinate tier is another org: its key and its request
	tenant := xdb.NewID(2)
	tenantCtx := testCtx(orgAdminUser, "2")
	pending := tca.newPending(t, tenant, xdb.ID(0), "SUB")
	digest := certutil.SHA256Hex(requestDER(t, pending.CsrPem))
	valid := func() *privpb.SignIssuerCertificateRequest {
		return &privpb.SignIssuerCertificateRequest{
			IssuerID: tca.root.ID.String(),
			Profile:  testCAProfile,
			Request:  pending.CsrPem,
		}
	}
	refused := func(change func(req *privpb.SignIssuerCertificateRequest), exp string) {
		t.Helper()
		req := valid()
		change(req)
		_, err := svc.SignIssuerCertificate(ctx, req)
		assert.EqualError(t, err, exp)
	}

	// the request
	_, err := svc.SignIssuerCertificate(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Request = "" }, "bad_request: missing request")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.IssuerID = "" }, "bad_request: missing issuer ID")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Profile = "" }, "bad_request: missing profile")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Label = strings.Repeat("l", model.MaxLenForName+1) }, "bad_request: invalid label length")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.NotAfter = "tomorrow" }, "bad_request: invalid NotAfter: RFC3339 time expected")
	_, err = tca.noCA().SignIssuerCertificate(ctx, valid())
	assert.EqualError(t, err, "unavailable: CA is not configured")
	_, err = svc.SignIssuerCertificate(testCtx(orgAdminUser, ""), valid())
	assert.EqualError(t, err, "forbidden: org not selected")

	// the signing issuer: Active, of the org of the caller
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.IssuerID = "bad" }, "bad_request: invalid issuer ID")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.IssuerID = "9999" }, "not_found: issuer not found")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.ProjectID = "301" }, "not_found: project not found")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.ProjectID = "201" }, "not_found: issuer not found")
	_, err = svc.SignIssuerCertificate(tenantCtx, valid())
	assert.EqualError(t, err, "not_found: issuer not found", "the issuer of another org signs nothing for this one")
	ownPending := tca.newPending(t, testOrgID(), xdb.ID(0), "WAITING")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.IssuerID = ownPending.ID.String() }, "conflict: issuer is not active")

	// the profile: a CA profile bound to the signing issuer
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Profile = "nope" }, "not_found: profile not found: nope")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.IssuerID = tca.issuer.ID.String() },
		`bad_request: issuer "L2_CA" does not serve the profile: CA`)
	refused(func(req *privpb.SignIssuerCertificateRequest) {
		req.IssuerID = tca.issuer.ID.String()
		req.Profile = testProfile
	}, `bad_request: failed to sign issuer certificate: profile "peer" is not a CA profile`)
	// the issuing CA has path length zero: it signs no CA, whatever profile
	// its org binds to it
	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDef("BELOW", testIssuerLabel))
	refused(func(req *privpb.SignIssuerCertificateRequest) {
		req.IssuerID = tca.issuer.ID.String()
		req.Profile = "BELOW"
	}, `bad_request: failed to sign issuer certificate: the path length of "CN=L2_CA CA" disallows a subordinate CA`)

	// the request of the subordinate
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Request = "junk" },
		"bad_request: failed to sign issuer certificate: the request is not PEM encoded")
	refused(func(req *privpb.SignIssuerCertificateRequest) { req.Request = tca.root.Pem },
		"bad_request: failed to sign issuer certificate: the request is not a certificate request: CERTIFICATE")
	refused(func(req *privpb.SignIssuerCertificateRequest) {
		req.RequestSha256 = certutil.SHA256Hex([]byte("another"))
	},
		"bad_request: the SHA-256 of the request does not match: it is not the request the subordinate CA made")
	late := valid()
	late.NotAfter = time.Now().Add(20 * 8760 * time.Hour).UTC().Format(time.RFC3339)
	_, err = svc.SignIssuerCertificate(ctx, late)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad_request: failed to sign issuer certificate: ")
	assert.Contains(t, err.Error(), "exceeds profile expiry 8760h0m0s", "NotAfter shortens the validity of the profile and never extends it")

	// the signing step: the root of one org signs the request of another
	req := valid()
	req.RequestSha256 = strings.ToUpper(digest)
	req.Label = "tenant issuing CA"
	storeIssuerCertificate(tca, func(m *model.Certificate, evt *model.Event) {
		assert.Equal(t, uint64(1), m.OrgID.UInt64(), "the certificate is a record of the signing org")
		assert.True(t, m.ProjectID.IsZero())
		assert.Equal(t, testCAProfile, m.Profile)
		assert.Equal(t, "tenant issuing CA", m.Label)
		assert.Equal(t, tca.root.Skid, m.Ikid)
		assert.Equal(t, pending.Skid, m.Skid)
		assert.Equal(t, pb.EventType_CertificateIssued, evt.Type)
		assert.Equal(t, uint64(1), evt.OrgID.UInt64())
		assert.Contains(t, evt.Description.String(), `certificate of the subordinate CA "CN=SUB CA" issued by "ROOT" with profile "CA" for the request `+digest)
	})
	res, err := svc.SignIssuerCertificate(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, digest, res.RequestSha256)
	assert.Empty(t, res.Intermediates, "the root signed: nothing is between the certificate and the root")
	assert.Equal(t, tca.root.Pem, res.Root)
	assert.Equal(t, "1", res.Certificate.OrgID)
	assert.Equal(t, testCAProfile, res.Certificate.Profile)
	assert.Equal(t, "CN=SUB CA", res.Certificate.Subject)
	assert.Equal(t, pending.Skid, res.Certificate.SKID)
	assert.Equal(t, tca.root.Skid, res.Certificate.IKID)
	crt, err := certutil.ParseFromPEM([]byte(res.Certificate.Pem))
	require.NoError(t, err)
	assert.True(t, crt.IsCA)
	assert.Equal(t, 0, crt.MaxPathLen)
	assert.True(t, crt.MaxPathLenZero)
	assert.Equal(t, certutil.SHA256Hex(crt.Raw), res.Certificate.Sha256, "the digest the other tier compares")
	rootCert, err := certutil.ParseFromPEM([]byte(tca.root.Pem))
	require.NoError(t, err)
	require.NoError(t, crt.CheckSignatureFrom(rootCert))
	assert.False(t, crt.NotAfter.After(rootCert.NotAfter), "a certificate does not outlive the issuer that signs it")
	// the signing made no key and no issuer: the tiers share no row
	stored, err := tca.rows.getIssuer(ctx, pending.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, stored.Status)

	// the other org activates its issuer with the answer
	_, err = svc.ActivateIssuer(ctx, &privpb.ActivateIssuerRequest{ID: pending.ID.String(), Certificate: res.Certificate.Pem, Root: res.Root})
	assert.EqualError(t, err, "not_found: issuer not found", "the signing org has no hand on the issuer")
	activateRow(tca)
	activated, err := svc.ActivateIssuer(tenantCtx, &privpb.ActivateIssuerRequest{
		ID:            pending.ID.String(),
		Certificate:   res.Certificate.Pem,
		Intermediates: res.Intermediates,
		Root:          res.Root,
	})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, activated.Status)
	assert.Equal(t, "2", activated.OrgID)
	assert.Equal(t, res.Certificate.Sha256, activated.Sha256)
	assert.Equal(t, tca.root.Skid, activated.IKID)
	assert.Empty(t, activated.ParentID)
	// and signs for its org
	tca.addProfile(tenant, xdb.ID(0), peerProfileDef("tenant-peer", "SUB", "1h"))
	storeCertificate(tca)
	_, csrPEM := newCSR(t, "leaf.example.com")
	leaf, err := svc.SignCertificate(tenantCtx, &privpb.SignCertificateRequest{Profile: "tenant-peer", Request: csrPEM})
	require.NoError(t, err)
	assert.Equal(t, activated.SKID, leaf.Certificate.IKID)
	assert.Equal(t, "2", leaf.Certificate.OrgID)

	// DB failures
	tca.cadb.EXPECT().RegisterCertificate(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(nil, errors.New(`pq: duplicate key value violates unique constraint "unique_certificate_ikid_serial"`))
	_, err = svc.SignIssuerCertificate(ctx, valid())
	assert.EqualError(t, err, "conflict: certificate is already registered")
	tca.cadb.EXPECT().RegisterCertificate(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, errors.New("db down"))
	_, err = svc.SignIssuerCertificate(ctx, valid())
	assert.EqualError(t, err, "unexpected: failed to register certificate")
}

// TestService_SignIssuerCertificate_Projects runs the signing step between
// two projects of one org, each a tier with people of its own: the L1 of
// one project signs the request of the issuing CA of the other
// TestService_ReplacedParent covers an instance that has the replaced issuer
// in memory under its label: a request that names the new issuer by ID is
// signed by the new issuer
func TestService_ReplacedParent(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx(orgAdminUser, "1")

	// the root signed the issuing CA of the fixture, so it is in memory;
	// another instance replaces it
	old, err := tca.registry.FindIssuer(ctx, testOrgID(), xdb.ID(0), testRootLabel)
	require.NoError(t, err)
	require.Equal(t, tca.root.ID.UInt64(), old.ID.UInt64())
	tca.rows.update(tca.root.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
	next := tca.newRoot(t, testOrgID(), xdb.ID(0), testRootLabel)

	t.Run("RegisterIssuer", func(t *testing.T) {
		tca.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Nil()).DoAndReturn(
			func(_ context.Context, m *model.Issuer, _ *model.RootCertificate) (*model.Issuer, error) {
				return tca.rows.addIssuer(m), nil
			})
		res, err := svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
			Label:    "CHILD",
			Type:     pb.AuthorityType_Issuing,
			Subject:  &pb.X509Subject{CommonName: "Child"},
			ParentID: next.ID.String(),
			Profile:  testCAProfile,
		})
		require.NoError(t, err)
		assert.Equal(t, next.Skid, res.IKID)
		assert.Equal(t, next.ID.String(), res.ParentID)
	})
	t.Run("SignIssuerCertificate", func(t *testing.T) {
		pending := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "SUB")
		storeIssuerCertificate(tca, func(m *model.Certificate, _ *model.Event) {
			assert.Equal(t, next.Skid, m.Ikid)
		})
		_, err := svc.SignIssuerCertificate(ctx, &privpb.SignIssuerCertificateRequest{
			IssuerID: next.ID.String(),
			Profile:  testCAProfile,
			Request:  pending.CsrPem,
		})
		require.NoError(t, err)
	})
}

func TestService_SignIssuerCertificate_Projects(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	l1Admin := testCtx(projectAdminUser, "1")

	// the L1 of project 201 has path length one and a CA profile of its
	// project
	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDefWithPathLen("L1CA", testRootLabel, 1))
	l1 := tca.newChild(t, tca.root, "L1CA", testOrgID(), testProject.ID, "L1", pb.AuthorityType_Intermediate, nil)
	tca.addProfile(testOrgID(), testProject.ID, caProfileDef("ISSUING", "L1"))
	pending := tca.newPending(t, testOrgID(), siblingProject.ID, "TEAM")
	req := &privpb.SignIssuerCertificateRequest{
		ProjectID: "201",
		IssuerID:  l1.ID.String(),
		Profile:   "ISSUING",
		Request:   pending.CsrPem,
	}

	// the request is authorized at the scope it names: the Admin of the
	// project of the L1 signs there, and nowhere else
	authorizer := newFakeAuthorizer()
	method := pb.CA_SignIssuerCertificate_FullMethodName
	require.NoError(t, authctx.CheckAccess(l1Admin, authorizer, req, method))
	err := authctx.CheckAccess(l1Admin, authorizer, &privpb.SignIssuerCertificateRequest{IssuerID: l1.ID.String(), Profile: "ISSUING", Request: pending.CsrPem}, method)
	assert.ErrorContains(t, err, "forbidden: ", "org scope, where a project Admin is a Viewer")
	err = authctx.CheckAccess(l1Admin, authorizer, &privpb.SignIssuerCertificateRequest{ProjectID: "202", IssuerID: l1.ID.String(), Profile: "ISSUING", Request: pending.CsrPem}, method)
	assert.ErrorContains(t, err, "forbidden: ", "a project without a grant")
	// a User issues certificates and signs no CA; an API key signs none
	// either, whatever its scopes
	err = authctx.CheckAccess(testCtx(orgUserUser, "1"), authorizer, req, method)
	assert.ErrorContains(t, err, "forbidden: ", "a User")
	err = authctx.CheckAccess(testCtx(projectViewerUser, "1"), authorizer, req, method)
	assert.ErrorContains(t, err, "forbidden: ", "a project Viewer")
	err = authctx.CheckAccess(apiKeyScopedCtx("1", "", "ca:write", "certs:issue"), authorizer, req, method)
	assert.ErrorContains(t, err, "forbidden: ", "an API key")
	err = authctx.CheckAccess(apiKeyScopedCtx("1", "201", "ca:write", "certs:issue"), authorizer, req, method)
	assert.ErrorContains(t, err, "forbidden: ", "an API key of the project")
	require.NoError(t, authctx.CheckAccess(admin, authorizer, req, method))

	// the issuer must be of the project the request names
	other := proto.Clone(req).(*privpb.SignIssuerCertificateRequest)
	other.ProjectID = "202"
	_, err = svc.SignIssuerCertificate(admin, other)
	assert.EqualError(t, err, "not_found: issuer not found")
	// and the profile is one of the scope of the issuer: the profile of
	// project 201 does not serve the root of the org
	rootReq := proto.Clone(req).(*privpb.SignIssuerCertificateRequest)
	rootReq.ProjectID = ""
	rootReq.IssuerID = tca.root.ID.String()
	_, err = svc.SignIssuerCertificate(admin, rootReq)
	assert.EqualError(t, err, "not_found: profile not found: ISSUING")

	storeIssuerCertificate(tca, func(m *model.Certificate, evt *model.Event) {
		assert.Equal(t, uint64(1), m.OrgID.UInt64())
		assert.Equal(t, testProject.ID.UInt64(), m.ProjectID.UInt64(), "the certificate is a record of the project of the L1")
		assert.Equal(t, testProject.ID.UInt64(), evt.ProjectID.UInt64())
	})
	res, err := svc.SignIssuerCertificate(l1Admin, req)
	require.NoError(t, err)
	assert.Equal(t, "201", res.Certificate.ProjectID)
	assert.Equal(t, l1.Pem, res.Intermediates, "the L1 is between the certificate and the root")
	assert.Equal(t, tca.root.Pem, res.Root)
	crt, err := certutil.ParseFromPEM([]byte(res.Certificate.Pem))
	require.NoError(t, err)
	l1Cert, err := certutil.ParseFromPEM([]byte(l1.Pem))
	require.NoError(t, err)
	require.NoError(t, crt.CheckSignatureFrom(l1Cert))

	// an Admin of the org names no project: the scope of the issuer is used
	orgWide := proto.Clone(req).(*privpb.SignIssuerCertificateRequest)
	orgWide.ProjectID = ""
	storeIssuerCertificate(tca, func(m *model.Certificate, _ *model.Event) {
		assert.Equal(t, testProject.ID.UInt64(), m.ProjectID.UInt64())
	})
	_, err = svc.SignIssuerCertificate(admin, orgWide)
	require.NoError(t, err)

	// the project of the issuing CA activates it; the Admin of the L1 has
	// no hand on it
	act := &privpb.ActivateIssuerRequest{
		ProjectID:     "202",
		ID:            pending.ID.String(),
		Certificate:   res.Certificate.Pem,
		Intermediates: res.Intermediates,
		Root:          res.Root,
	}
	err = authctx.CheckAccess(l1Admin, authorizer, act, pb.CA_ActivateIssuer_FullMethodName)
	assert.ErrorContains(t, err, "forbidden: ")
	activateRow(tca)
	activated, err := svc.ActivateIssuer(admin, act)
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, activated.Status)
	assert.Equal(t, "202", activated.ProjectID)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	rootCert, err := certutil.ParseFromPEM([]byte(tca.root.Pem))
	require.NoError(t, err)
	roots.AddCert(rootCert)
	inters.AddCert(l1Cert)
	_, err = crt.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	require.NoError(t, err)
}

// TestService_SignCertificate_CAProfile checks that the method of a User and
// of an API key signs no CA certificate
func TestService_SignCertificate_CAProfile(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	pending := tca.newPending(t, xdb.NewID(2), xdb.ID(0), "SUB")

	for _, ctx := range []context.Context{
		testCtx(orgAdminUser, "1"),
		testCtx(orgUserUser, "1"),
		apiKeyCtx("1", ""),
	} {
		_, err := svc.SignCertificate(ctx, &privpb.SignCertificateRequest{
			OrgID:       "1",
			Profile:     testCAProfile,
			IssuerLabel: testRootLabel,
			Request:     []byte(pending.CsrPem),
		})
		assert.EqualError(t, err, `bad_request: profile "CA" is a CA profile: the certificate of a CA is signed with SignIssuerCertificate`)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
}

func TestService_DeleteIssuer(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	tca.withKeyProviders(t)
	svc := tca.service()
	ctx := testCtx(orgAdminUser, "1")
	tca.cadb.EXPECT().DeletePendingIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(tca.rows.deletePending).AnyTimes()

	// a request whose key is in a provider that keeps its keys
	register := func(label string) *pb.Issuer {
		t.Helper()
		storeIssuer(tca, nil)
		res, err := svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
			Label:       label,
			Type:        pb.AuthorityType_Issuing,
			Subject:     &pb.X509Subject{CommonName: label + " CA"},
			KeyProvider: "issuing",
		})
		require.NoError(t, err)
		require.Equal(t, pb.IssuerStatus_Pending, res.Status)
		return res
	}
	pending := register("GIVEN-UP")
	row, err := tca.rows.getIssuer(ctx, rowID(t, pending.ID))
	require.NoError(t, err)
	require.True(t, core.IsKeyURI(row.KeyID), "the provider keeps the key")
	_, err = tca.keys.Signer(ctx, row)
	require.NoError(t, err)

	_, err = svc.DeleteIssuer(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = tca.noCA().DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: pending.ID})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{})
	assert.EqualError(t, err, "bad_request: missing issuer ID")
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: "9999"})
	assert.EqualError(t, err, "not_found: issuer not found")
	_, err = svc.DeleteIssuer(testCtx(orgAdminUser, "2"), &privpb.DeleteIssuerRequest{ID: pending.ID})
	assert.EqualError(t, err, "not_found: issuer not found", "an issuer of another org")
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: pending.ID, ProjectID: "201"})
	assert.EqualError(t, err, "not_found: issuer not found", "the issuer is not of the project")
	// an issuer that was ever active is never deleted
	for _, id := range []xdb.ID{tca.root.ID, tca.issuer.ID} {
		_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: id.String()})
		assert.EqualError(t, err, "conflict: issuer is not pending: an issuer that was active is archived, then destroyed")
		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	}

	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: pending.ID})
	require.NoError(t, err)
	_, err = tca.rows.getIssuer(ctx, row.ID.UInt64())
	assert.Error(t, err, "the row is removed")
	_, err = tca.keys.Signer(ctx, row)
	require.Error(t, err, "the key is destroyed in its provider")
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	evt := tca.events.last(pb.EventType_IssuerDeleted)
	require.NotNil(t, evt)
	assert.Equal(t, row.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Equal(t, uint64(1), evt.OrgID.UInt64())
	assert.Contains(t, evt.Description.String(), `pending issuer "GIVEN-UP" deleted with its key`)
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: pending.ID})
	assert.EqualError(t, err, "not_found: issuer not found")

	// the label is free again, with a key of its own
	again := register("GIVEN-UP")
	assert.NotEqual(t, pending.ID, again.ID)
	assert.NotEqual(t, pending.SKID, again.SKID)
	againRow, err := tca.rows.getIssuer(ctx, rowID(t, again.ID))
	require.NoError(t, err)
	_, err = tca.keys.Signer(ctx, againRow)
	require.NoError(t, err)

	// a software key has no copy in a provider: it goes with the row
	soft := tca.newPending(t, testOrgID(), testProject.ID, "SOFT")
	require.False(t, core.IsKeyURI(soft.KeyID))
	_, err = svc.DeleteIssuer(testCtx(projectAdminUser, "1"), &privpb.DeleteIssuerRequest{ID: soft.ID.String(), ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, 2, tca.events.count(pb.EventType_IssuerDeleted))

	// a key the provider does not destroy, here one it no longer has, does
	// not keep the row, and the record says that the key is left
	lost := register("LOST")
	lostRow, err := tca.rows.getIssuer(ctx, rowID(t, lost.ID))
	require.NoError(t, err)
	require.NoError(t, tca.keys.Destroy(ctx, lostRow))
	_, err = svc.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: lost.ID})
	require.NoError(t, err)
	_, err = tca.rows.getIssuer(ctx, lostRow.ID.UInt64())
	assert.Error(t, err)
	evt = tca.events.last(pb.EventType_IssuerDeleted)
	require.NotNil(t, evt)
	assert.Equal(t, lostRow.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Contains(t, evt.Description.String(), `pending issuer "LOST" deleted; its key was not destroyed and is left in the key provider "issuing"`)

	// races with the DB: activated, or deleted, since it was read
	raced := register("RACED")
	racedID := rowID(t, raced.ID)
	ctrl2 := gomock.NewController(t)
	defer ctrl2.Finish()
	tca2 := newTestCA(t, ctrl2)
	gone := tca2.newPending(t, testOrgID(), xdb.ID(0), "GONE")
	tca2.cadb.EXPECT().DeletePendingIssuer(gomock.Any(), uint64(1), gone.ID.UInt64()).Return(nil, notFoundErr("issuer", gone.ID.UInt64()))
	_, err = tca2.service().DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: gone.ID.String()})
	assert.EqualError(t, err, "conflict: issuer is not pending")
	tca2.cadb.EXPECT().DeletePendingIssuer(gomock.Any(), uint64(1), gone.ID.UInt64()).Return(nil, errors.New("db down"))
	_, err = tca2.service().DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{ID: gone.ID.String()})
	assert.EqualError(t, err, "unexpected: failed to delete issuer")
	_, err = tca.rows.getIssuer(ctx, racedID)
	require.NoError(t, err, "a refused delete keeps the row")

	// the access: the Admin of the scope, and no API key
	authorizer := newFakeAuthorizer()
	method := pb.CA_DeleteIssuer_FullMethodName
	del := &privpb.DeleteIssuerRequest{ID: raced.ID}
	require.NoError(t, authctx.CheckAccess(ctx, authorizer, del, method))
	assert.ErrorContains(t, authctx.CheckAccess(testCtx(orgUserUser, "1"), authorizer, del, method), "forbidden: ", "a User")
	assert.ErrorContains(t, authctx.CheckAccess(testCtx(projectAdminUser, "1"), authorizer, del, method), "forbidden: ", "org scope, where a project Admin is a Viewer")
	assert.ErrorContains(t, authctx.CheckAccess(apiKeyScopedCtx("1", "", "ca:write"), authorizer, del, method), "forbidden: ", "an API key")
}
