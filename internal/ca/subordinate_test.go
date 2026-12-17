package ca_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Addresses the root of the tier tests publishes for what it signs
const (
	tierAiaURL = "http://aia.example.com/v1/cert/${ISSUER_ID}"
	tierCrlURL = "http://aia.example.com/v1/crl/${ISSUER_ID}"
)

// requestOf returns the PEM encoding of a certificate request of the
// subject signed by the key
func requestOf(t testing.TB, signer crypto.Signer, tmpl *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, signer)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: der}))
}

// requestDER returns the DER of the single request of a PEM text
func requestDER(t testing.TB, pemText string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	require.NotNil(t, block)
	return block.Bytes
}

// pending creates and registers a Pending issuer of the scope: the request
// step of a tier
func (f *fixture) pending(orgID, projectID xdb.ID, label string, typ pb.AuthorityType_Enum) *model.Issuer {
	f.t.Helper()
	m, err := f.keys.NewPendingIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
		Type:      typ,
		Subject:   &csr.X509Subject{CommonName: label + " CA", Names: []csr.X509Name{{Organization: "Tier " + label}}},
		Provider:  f.prov,
	})
	require.NoError(f.t, err)
	row, err := f.db.RegisterIssuer(f.ctx, m, nil)
	require.NoError(f.t, err)
	return row
}

// activate sets the answer of a signing step on a Pending issuer: the
// activation step of a tier
func (f *fixture) activate(pending *model.Issuer, sub *ca.Subordinate) *model.Issuer {
	f.t.Helper()
	activated, err := f.keys.ActivatedIssuer(f.ctx, pending, sub.Pem, sub.Intermediates, sub.Root)
	require.NoError(f.t, err)
	row, err := f.db.ActivateIssuer(f.ctx, activated)
	require.NoError(f.t, err)
	return row
}

// signer resolves the issuer of the scope with the CA profile it signs a
// subordinate with
func (f *fixture) signer(row *model.Issuer, profile string) *ca.Resolution {
	f.t.Helper()
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
		OrgID:       row.OrgID,
		ProjectID:   row.ProjectID,
		Profile:     profile,
		IssuerLabel: row.Label,
	})
	require.NoError(f.t, err)
	return res
}

func TestParseCertificateRequest(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	reqPEM := requestOf(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Sub CA"}})
	der := requestDER(t, reqPEM)

	cr, err := ca.ParseCertificateRequest(reqPEM)
	require.NoError(t, err)
	assert.Equal(t, "CN=Sub CA", cr.Request.Subject.String())
	assert.Equal(t, certutil.SHA256Hex(der), cr.Sha256)
	assert.Len(t, cr.Sha256, 64)
	assert.Equal(t, reqPEM, cr.Pem)

	// what is around the request does not change it or its digest
	withText := "Certificate Request:\n    Subject: CN=Sub CA\n" + reqPEM + "\n\n"
	wrapped, err := ca.ParseCertificateRequest(withText)
	require.NoError(t, err)
	assert.Equal(t, cr.Sha256, wrapped.Sha256)
	assert.Equal(t, reqPEM, wrapped.Pem)
	// the type older tools write
	older := string(pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: der}))
	fromOlder, err := ca.ParseCertificateRequest(older)
	require.NoError(t, err)
	assert.Equal(t, cr.Sha256, fromOlder.Sha256)
	assert.Equal(t, reqPEM, fromOlder.Pem)

	// the signature covers the subject: a changed byte is not the request
	// its key signed
	tampered := append([]byte(nil), der...)
	i := strings.Index(string(tampered), "Sub CA")
	require.Positive(t, i)
	tampered[i] = 'P'

	for _, tc := range []struct {
		name string
		pem  string
		exp  string
	}{
		{"empty", "", "the request is not PEM encoded"},
		{"not PEM", "MIIB", "the request is not PEM encoded"},
		{"certificate", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "the request is not a certificate request: CERTIFICATE"},
		{"two requests", reqPEM + reqPEM, "one certificate request is expected"},
		{"trailing text", reqPEM + "junk", "one certificate request is expected"},
		{"not a request", string(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: []byte("junk")})), "unable to parse the request: "},
		{"tampered", string(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: tampered})), "the request is not signed by its key: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ca.ParseCertificateRequest(tc.pem)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.exp)
			assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
		})
	}
}

// TestSignSubordinate_Tiers runs the ceremony of three tiers that share no
// key and no row: a root in a project of one org, an L1 CA in another
// project of that org and an issuing CA of another org. Each tier makes its
// key and its request, the tier above signs the request, and the answer
// activates the issuer.
func TestSignSubordinate_Tiers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	authority, rootCerts, l1Certs := xdbID(1), xdbID(11), xdbID(12)
	tenant := xdbID(2)

	root := f.root(authority, rootCerts, "root", &pb.IssuerConfig{
		AiaURL: tierAiaURL,
		CrlURL: tierCrlURL,
	})
	f.profile(authority, rootCerts, caProfileDefWithPathLen("l1_ca", "root", 1))
	rootCert := certOf(t, root)
	// the certificate of a root names no address of an issuer certificate or
	// of a CRL, whatever its issuer publishes for what it signs
	assert.Empty(t, rootCert.IssuingCertificateURL)
	assert.Empty(t, rootCert.CRLDistributionPoints)
	assert.Empty(t, rootCert.OCSPServer)

	// the L1 tier: its request, signed in the project of the root
	l1Pending := f.pending(authority, l1Certs, "l1", pb.AuthorityType_Intermediate)
	cr, err := ca.ParseCertificateRequest(l1Pending.CsrPem)
	require.NoError(t, err)
	digest := certutil.SHA256Hex(requestDER(t, l1Pending.CsrPem))
	assert.Equal(t, digest, cr.Sha256)
	l1Sub, err := ca.SignSubordinate(f.ctx, f.signer(root, "l1_ca"), &ca.SubordinateRequest{
		Request: l1Pending.CsrPem,
		// as a person types it from a printed sheet
		Sha256: strings.ToUpper(digest[:32]) + " " + digest[32:],
	})
	require.NoError(t, err)
	assert.Equal(t, digest, l1Sub.RequestSha256)
	assert.Empty(t, l1Sub.Intermediates, "nothing is between a certificate of the root and the root")
	assert.Equal(t, root.Pem, l1Sub.Root)
	l1Cert := l1Sub.Certificate
	assert.Equal(t, l1Sub.Pem, storedPEM(t, l1Cert))
	assert.True(t, l1Cert.IsCA)
	assert.Equal(t, 1, l1Cert.MaxPathLen)
	assert.Equal(t, "CN=l1 CA,O=Tier l1", l1Cert.Subject.String(), "the subject is the one of the request")
	assert.Equal(t, l1Pending.Skid, certutil.GetSubjectKeyID(l1Cert), "the certificate is for the key of the request")
	assert.Equal(t, root.Skid, certutil.GetAuthorityKeyID(l1Cert))
	require.NoError(t, l1Cert.CheckSignatureFrom(rootCert))
	// what the root signs names the addresses of the root
	assert.Equal(t, []string{"http://aia.example.com/v1/cert/" + root.Skid}, l1Cert.IssuingCertificateURL)
	assert.Equal(t, []string{"http://aia.example.com/v1/crl/" + root.Skid}, l1Cert.CRLDistributionPoints)
	l1 := f.activate(l1Pending, l1Sub)
	assert.Equal(t, pb.IssuerStatus_Active, l1.Status)
	assert.Empty(t, l1.ChainPem)
	assert.Equal(t, root.Pem, l1.RootPem)
	assert.True(t, l1.ParentID.IsZero(), "the tiers share no row")

	// the issuing tier, of another org: its request, signed by the L1
	f.profile(authority, l1Certs, caProfileDef("issuing_ca", "l1"))
	issuingPending := f.pending(tenant, xdb.ID(0), "issuing", pb.AuthorityType_Issuing)
	issuingSub, err := ca.SignSubordinate(f.ctx, f.signer(l1, "issuing_ca"), &ca.SubordinateRequest{
		Request: issuingPending.CsrPem,
	})
	require.NoError(t, err)
	assert.Equal(t, certutil.SHA256Hex(requestDER(t, issuingPending.CsrPem)), issuingSub.RequestSha256)
	assert.Equal(t, l1.Pem, issuingSub.Intermediates, "the L1 is between the certificate and the root")
	assert.Equal(t, root.Pem, issuingSub.Root)
	issuingCert := issuingSub.Certificate
	assert.True(t, issuingCert.IsCA)
	assert.Equal(t, 0, issuingCert.MaxPathLen)
	assert.True(t, issuingCert.MaxPathLenZero)
	require.NoError(t, issuingCert.CheckSignatureFrom(l1Cert))
	issuing := f.activate(issuingPending, issuingSub)
	assert.Equal(t, l1.Pem, issuing.ChainPem)
	assert.Equal(t, root.Pem, issuing.RootPem)

	// the issuing CA signs for its org, and the chain of the three tiers
	// verifies
	f.profile(tenant, xdb.ID(0), peerProfileDef(peerProfile, "issuing", "1h"))
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: tenant, Profile: peerProfile})
	require.NoError(t, err)
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{Request: newCSR(t, "leaf"), Profile: res.ProfileName})
	require.NoError(t, err)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(rootCert)
	inters.AddCert(l1Cert)
	inters.AddCert(issuingCert)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	require.NoError(t, err)

	// the path length of the issuing CA is zero: it signs no CA, whatever
	// profile its org binds to it
	f.profile(tenant, xdb.ID(0), caProfileDef("sub_ca", "issuing"))
	_, err = ca.SignSubordinate(f.ctx, f.signer(issuing, "sub_ca"), &ca.SubordinateRequest{
		Request: f.pending(tenant, xdb.ID(0), "below", pb.AuthorityType_Issuing).CsrPem,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disallows a subordinate CA")
	assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	// and the L1, whose path length is one, signs no CA that signs CAs
	f.profile(authority, l1Certs, caProfileDefWithPathLen("deep_ca", "l1", 1))
	_, err = ca.SignSubordinate(f.ctx, f.signer(l1, "deep_ca"), &ca.SubordinateRequest{
		Request: issuingPending.CsrPem,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the path length 1 of the profile exceeds the 0 the parent chain allows")
	assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
}

func TestSignSubordinate_Request(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdbID(1)
	root := f.root(org, xdb.ID(0), rootLabel, nil)
	rootCert := certOf(t, root)
	f.profile(org, xdb.ID(0), caProfileDef(caProfile, rootLabel))
	f.profile(org, xdb.ID(0), peerProfileDef(peerProfile, rootLabel, "1h"))
	parent := f.signer(root, caProfile)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	subject := pkix.Name{CommonName: "Offline Sub", Organization: []string{"Example"}}
	reqPEM := requestOf(t, key, &x509.CertificateRequest{Subject: subject})

	t.Run("arguments", func(t *testing.T) {
		_, err := ca.SignSubordinate(f.ctx, nil, &ca.SubordinateRequest{Request: reqPEM})
		assert.EqualError(t, err, "signing issuer is required")
		_, err = ca.SignSubordinate(f.ctx, &ca.Resolution{}, &ca.SubordinateRequest{Request: reqPEM})
		assert.EqualError(t, err, "signing issuer is required")
		_, err = ca.SignSubordinate(f.ctx, parent, nil)
		assert.EqualError(t, err, "the request is missing")
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{})
		assert.EqualError(t, err, "the request is missing")
	})

	t.Run("not a CA profile", func(t *testing.T) {
		_, err := ca.SignSubordinate(f.ctx, f.signer(root, peerProfile), &ca.SubordinateRequest{Request: reqPEM})
		assert.EqualError(t, err, `profile "peer" is not a CA profile`)
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	})

	t.Run("digest", func(t *testing.T) {
		other := certutil.SHA256Hex([]byte("another request"))
		_, err := ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{Request: reqPEM, Sha256: other})
		assert.ErrorIs(t, err, ca.ErrRequestDigest)
		assert.False(t, errors.Is(err, ca.ErrInvalidIssuerRequest), "the digest has its own error")
		// a digest that is cut is not the digest
		digest := certutil.SHA256Hex(requestDER(t, reqPEM))
		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{Request: reqPEM, Sha256: digest[:16]})
		assert.ErrorIs(t, err, ca.ErrRequestDigest)
		sub, err := ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{Request: reqPEM, Sha256: digest})
		require.NoError(t, err)
		assert.Equal(t, digest, sub.RequestSha256)
	})

	t.Run("request", func(t *testing.T) {
		_, err := ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{Request: "junk"})
		assert.EqualError(t, err, "the request is not PEM encoded")
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)

		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{
			Request: requestOf(t, key, &x509.CertificateRequest{}),
		})
		assert.EqualError(t, err, "the request has no subject")
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)

		// a certificate with the name of its issuer is self-issued: it is
		// not counted in a path length
		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{
			Request: requestOf(t, key, &x509.CertificateRequest{RawSubject: rootCert.RawSubject}),
		})
		assert.EqualError(t, err, "the subject of the request is the subject of the signing issuer")
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)

		// a second certificate for the key of the root is no subordinate
		rootSigner, err := f.keys.Signer(f.ctx, root)
		require.NoError(t, err)
		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{
			Request: requestOf(t, rootSigner, &x509.CertificateRequest{Subject: subject}),
		})
		assert.EqualError(t, err, "the key of the request is the key of the signing issuer")
		assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	})

	t.Run("extensions of the request", func(t *testing.T) {
		// a request as openssl or an offline tool writes it asks for a CA
		// with a path length and key usages: the profile decides both
		bc, err := asn1.Marshal(struct {
			IsCA       bool `asn1:"optional"`
			MaxPathLen int  `asn1:"optional,default:-1"`
		}{IsCA: true, MaxPathLen: 5})
		require.NoError(t, err)
		ku, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0xFE}, BitLength: 7})
		require.NoError(t, err)
		sub, err := ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{
			Request: requestOf(t, key, &x509.CertificateRequest{
				Subject: subject,
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bc},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: ku},
				},
			}),
		})
		require.NoError(t, err)
		crt := sub.Certificate
		assert.True(t, crt.IsCA)
		assert.Equal(t, 0, crt.MaxPathLen, "the path length is the one of the profile")
		assert.True(t, crt.MaxPathLenZero)
		assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, crt.KeyUsage, "the key usages are those of the profile")
		assert.Equal(t, "CN=Offline Sub,O=Example", crt.Subject.String())
		require.NoError(t, crt.CheckSignatureFrom(rootCert))
	})

	t.Run("validity", func(t *testing.T) {
		// NotAfter shortens the validity of the profile
		notAfter := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
		sub, err := ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{Request: reqPEM, NotAfter: notAfter})
		require.NoError(t, err)
		assert.Equal(t, notAfter, sub.Certificate.NotAfter.UTC())

		// and never extends it
		_, err = ca.SignSubordinate(f.ctx, parent, &ca.SubordinateRequest{
			Request:  reqPEM,
			NotAfter: time.Now().Add(2 * 8760 * time.Hour),
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds profile expiry")

		// a certificate does not outlive the issuer that signs it: the
		// profile allows ten years, the root has five
		f.profile(org, xdb.ID(0), &pb.CertProfile{
			Label:       "long_ca",
			IssuerLabel: rootLabel,
			Expiry:      "87600h",
			Backdate:    "30m",
			Usages:      []string{"cert sign", "crl sign"},
			CAConstraint: &pb.CAConstraint{
				IsCA:       true,
				MaxPathLen: 0,
			},
		})
		sub, err = ca.SignSubordinate(f.ctx, f.signer(root, "long_ca"), &ca.SubordinateRequest{Request: reqPEM})
		require.NoError(t, err)
		assert.Equal(t, rootCert.NotAfter, sub.Certificate.NotAfter, "the validity ends with the one of the root")
		assert.True(t, sub.Certificate.NotBefore.Before(sub.Certificate.NotAfter))
	})
}
