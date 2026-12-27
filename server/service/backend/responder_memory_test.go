package backend

import (
	"crypto"
	"crypto/x509"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/ocsp"
)

const (
	// responderExpiry is the validity of the responder profile of the CA of
	// the tests (ocspProfileDef), and changedExpiry the one of the definition
	// that a test replaces it with
	responderExpiry = 168 * time.Hour
	changedExpiry   = 336 * time.Hour
)

// changedResponderDef is the responder profile of the tests with another
// validity
func changedResponderDef() *pb.CertProfile {
	def := ocspProfileDef(testOCSPProfile)
	def.Expiry = changedExpiry.String()
	return def
}

// responderCert returns the certificate of the delegated responder that
// signs the answer of the service about a certificate of the issuer. The
// request names the issuer by the SHA-256 hash of its key and has no key
// identifier, so only an issuer in memory answers it. The certificate it
// asks about is the one of the issuer, which the issuer did not issue.
func (tca *testCA) responderCert(t *testing.T, svc *Service, issuer *model.Issuer) *x509.Certificate {
	t.Helper()
	issuerCert, err := certutil.ParseFromPEM([]byte(issuer.Pem))
	require.NoError(t, err)
	der, err := ocsp.CreateRequest(issuerCert, issuerCert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	serial := issuerCert.SerialNumber.String()
	tca.cadb.EXPECT().GetCertificateByIssuerSerial(gomock.Any(), issuer.Skid, serial).
		Return(nil, notFoundErr("certificate", serial))
	res, err := svc.SignOCSP(serviceCtx("trustyca-aia"), &pb.OCSPRequest{Der: der})
	require.NoError(t, err)
	resp, err := ocsp.ParseResponse(res.Der, issuerCert)
	require.NoError(t, err)
	assert.Equal(t, ocsp.Unknown, resp.Status)
	require.NotNil(t, resp.Certificate, "a delegated responder certificate")
	return resp.Certificate
}

// validity returns the validity of the certificate in whole hours: the
// expiry of the profile it was issued with, without the backdate
func validity(crt *x509.Certificate) time.Duration {
	return crt.NotAfter.Sub(crt.NotBefore).Truncate(time.Hour)
}

// TestService_RegisterProfile_ResponderInMemory covers an issuer that is in
// memory when the profile of its delegated OCSP responder is replaced: the
// next OCSP response is signed by a responder with the new definition. The
// replacement of a profile that signs certificates leaves the issuer, and
// its responder, as they are.
func TestService_RegisterProfile_ResponderInMemory(t *testing.T) {
	t.Parallel()
	tca := newTestCA(t, gomock.NewController(t))
	svc := tca.service()
	ctx := testCtx("42", "1")
	// the issuing CA is in memory once it signed
	tca.sign(t, "responder.example.com")
	former := tca.responderCert(t, svc, tca.issuer)
	require.Equal(t, responderExpiry, validity(former))

	storeProfile(tca, nil)
	_, err := svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{
		Profile: peerProfileDef(testProfile, testIssuerLabel, "48h"),
	})
	require.NoError(t, err)
	kept := tca.responderCert(t, svc, tca.issuer)
	assert.Equal(t, former.SerialNumber, kept.SerialNumber, "the issuer is not built again for a profile that signs certificates")

	storeProfile(tca, nil)
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Profile: changedResponderDef()})
	require.NoError(t, err)
	changed := tca.responderCert(t, svc, tca.issuer)
	assert.Equal(t, changedExpiry, validity(changed), "the responder has the new definition")
	assert.NotEqual(t, former.SerialNumber, changed.SerialNumber)
}

// TestService_Profile_ResponderOfProject covers the issuer of a project that
// is in memory while its project gets a responder profile of its own under
// the label of the org-wide one, and loses it: each change reaches the
// responder of that issuer, and not the issuer of the org
func TestService_Profile_ResponderOfProject(t *testing.T) {
	t.Parallel()
	tca := newTestCA(t, gomock.NewController(t))
	svc := tca.service()
	ctx := testCtx("42", "1")
	issuer := tca.newChild(t, tca.root, testCAProfile, testOrgID(), testProject.ID, "PRJ", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
	})
	_, err := tca.registry.Issuer(tca.ctx, issuer)
	require.NoError(t, err)
	tca.sign(t, "responder.example.com")
	require.Equal(t, responderExpiry, validity(tca.responderCert(t, svc, issuer)))
	ofOrg := tca.responderCert(t, svc, tca.issuer)

	// the project gets its own
	storeProfile(tca, nil)
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{
		ProjectID: "201",
		Profile:   changedResponderDef(),
	})
	require.NoError(t, err)
	assert.Equal(t, changedExpiry, validity(tca.responderCert(t, svc, issuer)))
	assert.Equal(t, ofOrg.SerialNumber, tca.responderCert(t, svc, tca.issuer).SerialNumber, "the issuer of the org is not built again")

	// the project loses it: the org-wide one takes its place
	own, err := tca.rows.findProfile(tca.ctx, 1, 201, testOCSPProfile)
	require.NoError(t, err)
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), own.ID.UInt64()).DoAndReturn(tca.rows.deleteProfile)
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: own.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, responderExpiry, validity(tca.responderCert(t, svc, issuer)))
	assert.Equal(t, ofOrg.SerialNumber, tca.responderCert(t, svc, tca.issuer).SerialNumber, "the issuer of the org is not built again")
}
