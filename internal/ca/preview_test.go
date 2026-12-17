package ca_test

import (
	"crypto/x509"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sameCertificate asserts that a preview shows what was signed: everything
// a reviewer compares, but the key and what the signature makes anew
func sameCertificate(t *testing.T, signed, preview *x509.Certificate) {
	t.Helper()
	assert.Empty(t, preview.Signature, "a preview is not signed")
	assert.Equal(t, signed.Subject.String(), preview.Subject.String())
	assert.Equal(t, signed.Issuer.String(), preview.Issuer.String())
	assert.Equal(t, signed.KeyUsage, preview.KeyUsage)
	assert.Equal(t, signed.ExtKeyUsage, preview.ExtKeyUsage)
	assert.Equal(t, signed.IsCA, preview.IsCA)
	assert.Equal(t, signed.MaxPathLen, preview.MaxPathLen)
	assert.Equal(t, signed.MaxPathLenZero, preview.MaxPathLenZero)
	assert.Equal(t, signed.IssuingCertificateURL, preview.IssuingCertificateURL)
	assert.Equal(t, signed.CRLDistributionPoints, preview.CRLDistributionPoints)
	assert.Equal(t, signed.OCSPServer, preview.OCSPServer)
	assert.Equal(t, signed.PublicKeyAlgorithm, preview.PublicKeyAlgorithm)
	assert.Equal(t, signed.SignatureAlgorithm, preview.SignatureAlgorithm)
	assert.Equal(t, signed.NotAfter.Sub(signed.NotBefore), preview.NotAfter.Sub(preview.NotBefore), "the validity of the profile")
}

func TestPreviewRootIssuer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdbID(1)
	profile, err := pbconv.ProfileFromPb(rootProfileDef(rootProfile))
	require.NoError(t, err)
	req := func() *ca.IssuerRequest {
		return &ca.IssuerRequest{
			OrgID:    org,
			Label:    "ROOT",
			Type:     pb.AuthorityType_Root,
			Subject:  &csr.X509Subject{CommonName: "Org Root", Names: []csr.X509Name{{Organization: "Org"}}},
			Provider: f.prov,
		}
	}

	for _, spec := range []*pb.KeySpec{
		nil,
		{Algo: "ECDSA", Size: 384},
		{Algo: "RSA", Size: 2048},
		{Algo: "ML-DSA", Size: 65},
	} {
		r := req()
		r.KeySpec = spec
		preview, err := ca.PreviewRootIssuer(r, rootProfile, profile)
		require.NoError(t, err, "%v", spec)

		m, err := f.keys.NewRootIssuer(f.ctx, r, rootProfile, profile)
		require.NoError(t, err, "%v", spec)
		signed, err := certutil.ParseFromPEM([]byte(m.Pem))
		require.NoError(t, err)
		sameCertificate(t, signed, preview)
		assert.Equal(t, "CN=Org Root,O=Org", preview.Subject.String())
		assert.False(t, ca.PublicKeysEqual(signed.PublicKey, preview.PublicKey), "the key of a preview is nobody's")

		p := ca.CertificatePreview(preview)
		assert.Equal(t, ca.CertificatePreview(signed).KeyAlgorithm, p.KeyAlgorithm)
	}

	// what refuses the root refuses its preview
	r := req()
	r.Type = pb.AuthorityType_Issuing
	_, err = ca.PreviewRootIssuer(r, rootProfile, profile)
	assert.EqualError(t, err, "a self-signed issuer is of Root type, not Issuing")
	peer, err := pbconv.ProfileFromPb(peerProfileDef("peer", "*", "1h"))
	require.NoError(t, err)
	_, err = ca.PreviewRootIssuer(req(), "peer", peer)
	assert.EqualError(t, err, `profile "peer" is not a CA profile`)
	r = req()
	r.KeySpec = &pb.KeySpec{Algo: "DSA"}
	_, err = ca.PreviewRootIssuer(r, rootProfile, profile)
	assert.EqualError(t, err, "unsupported key algorithm: DSA")
	r = req()
	r.Subject = &csr.X509Subject{}
	_, err = ca.PreviewRootIssuer(r, rootProfile, profile)
	assert.EqualError(t, err, "subject is required")
	_, err = ca.PreviewRootIssuer(nil, rootProfile, profile)
	assert.EqualError(t, err, "issuer request is required")
}

func TestPreviewSignedIssuer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdbID(1)

	root := f.root(org, xdb.ID(0), rootLabel, &pb.IssuerConfig{
		AiaURL: tierAiaURL,
		CrlURL: tierCrlURL,
	})
	f.profile(org, xdb.ID(0), caProfileDefWithPathLen("INT", rootLabel, 1))
	parent := f.signer(root, "INT")
	req := func(label string) *ca.IssuerRequest {
		return &ca.IssuerRequest{
			OrgID:    org,
			Label:    label,
			Type:     pb.AuthorityType_Intermediate,
			Subject:  &csr.X509Subject{CommonName: label + " CA", Names: []csr.X509Name{{Organization: "Org"}}},
			Provider: f.prov,
		}
	}

	for i, spec := range []*pb.KeySpec{
		nil,
		{Algo: "RSA", Size: 2048},
		{Algo: "ML-DSA", Size: 44},
	} {
		r := req("L1-" + string(rune('a'+i)))
		r.KeySpec = spec
		preview, err := ca.PreviewSignedIssuer(f.ctx, r, parent)
		require.NoError(t, err, "%v", spec)

		m, err := f.keys.NewSignedIssuer(f.ctx, r, parent)
		require.NoError(t, err, "%v", spec)
		signed, err := certutil.ParseFromPEM([]byte(m.Pem))
		require.NoError(t, err)
		sameCertificate(t, signed, preview)
		assert.Equal(t, root.Subject, preview.Issuer.String())
		assert.Equal(t, 1, preview.MaxPathLen)
		assert.Equal(t, []string{"http://aia.example.com/v1/cert/" + root.Skid}, preview.IssuingCertificateURL)
		assert.Equal(t, []string{"http://aia.example.com/v1/crl/" + root.Skid}, preview.CRLDistributionPoints)
		assert.Equal(t, root.Skid, certutil.GetAuthorityKeyID(preview), "the key of the parent that would sign")
		assert.False(t, ca.PublicKeysEqual(signed.PublicKey, preview.PublicKey), "the key of a preview is thrown away")
	}

	// what refuses the issuer refuses its preview, before any key
	r := req("L1")
	r.Type = pb.AuthorityType_Root
	_, err := ca.PreviewSignedIssuer(f.ctx, r, parent)
	assert.EqualError(t, err, "a Root issuer is self-signed, not signed by a parent")
	_, err = ca.PreviewSignedIssuer(f.ctx, req("L1"), nil)
	assert.EqualError(t, err, "parent issuer is required")
	r = req("L1")
	r.KeySpec = &pb.KeySpec{Algo: "DSA"}
	_, err = ca.PreviewSignedIssuer(f.ctx, r, parent)
	assert.EqualError(t, err, "unsupported key algorithm: DSA")
	r = req("L1")
	r.Label = ""
	_, err = ca.PreviewSignedIssuer(f.ctx, r, parent)
	assert.EqualError(t, err, "label is required")

	// the chain of an issuing CA leaves no room for a subordinate
	f.profile(org, xdb.ID(0), caProfileDef(caProfile, rootLabel))
	l2 := f.child(root, caProfile, org, xdb.ID(0), issuerLabel, pb.AuthorityType_Issuing, nil)
	f.profile(org, xdb.ID(0), caProfileDef("SUB", issuerLabel))
	_, err = ca.PreviewSignedIssuer(f.ctx, req("L3"), f.signer(l2, "SUB"))
	assert.EqualError(t, err, `the path length of "CN=L2 CA" disallows a subordinate CA`)
}

func TestPreviewSubordinate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	authority, rootCerts, l1Certs := xdbID(1), xdbID(11), xdbID(12)

	root := f.root(authority, rootCerts, "root", &pb.IssuerConfig{
		AiaURL: tierAiaURL,
		CrlURL: tierCrlURL,
	})
	f.profile(authority, rootCerts, caProfileDefWithPathLen("l1_ca", "root", 1))
	parent := f.signer(root, "l1_ca")
	pending := f.pending(authority, l1Certs, "l1", pb.AuthorityType_Intermediate)
	digest := certutil.SHA256Hex(requestDER(t, pending.CsrPem))
	req := &ca.SubordinateRequest{
		Request: pending.CsrPem,
		Sha256:  digest,
	}

	preview, cr, err := ca.PreviewSubordinate(parent, req)
	require.NoError(t, err)
	assert.Equal(t, digest, cr.Sha256)
	assert.Equal(t, "CN=l1 CA,O=Tier l1", preview.Subject.String(), "the subject is the one of the request")
	assert.Equal(t, pending.Skid, certutil.GetSubjectKeyID(preview), "the certificate would be for the key of the request")

	sub, err := ca.SignSubordinate(f.ctx, parent, req)
	require.NoError(t, err)
	sameCertificate(t, sub.Certificate, preview)
	assert.True(t, ca.PublicKeysEqual(sub.Certificate.PublicKey, preview.PublicKey))

	p := ca.CertificatePreview(preview)
	assert.Equal(t, "CN=l1 CA,O=Tier l1", p.Subject)
	assert.Equal(t, root.Subject, p.Issuer)
	assert.Equal(t, []string{"cert sign", "crl sign"}, p.KeyUsages)
	assert.True(t, p.IsCA)
	assert.Equal(t, int32(1), p.PathLen)
	assert.Equal(t, []string{"http://aia.example.com/v1/cert/" + root.Skid}, p.IssuerURLs)
	assert.Equal(t, []string{"http://aia.example.com/v1/crl/" + root.Skid}, p.CrlURLs)
	assert.Empty(t, p.OcspURLs)
	assert.Equal(t, "ECDSA 256", p.KeyAlgorithm)
	assert.Equal(t, "ECDSA-SHA256", p.SignatureAlgorithm)
	assert.NotEmpty(t, p.NotBefore)
	assert.NotEmpty(t, p.NotAfter)
	assert.Empty(t, p.Sha256, "the digest is the caller's")

	// the certificate that was signed, as an activation shows it
	signed := ca.CertificatePreview(sub.Certificate)
	assert.Equal(t, p.Subject, signed.Subject)
	assert.Equal(t, p.PathLen, signed.PathLen)
	assert.Equal(t, certutil.SHA256Hex(sub.Certificate.Raw), ca.CertificateSha256(sub.Certificate))
	assert.Len(t, ca.CertificateSha256(sub.Certificate), 64)

	// a root has no path length constraint in this fixture, and an issuing
	// CA has one of zero
	assert.Equal(t, int32(-1), ca.CertificatePreview(certOf(t, root)).PathLen)
	f.profile(authority, rootCerts, caProfileDef("l2_ca", "root"))
	l2 := f.child(root, "l2_ca", authority, rootCerts, "l2", pb.AuthorityType_Issuing, nil)
	zero := ca.CertificatePreview(certOf(t, l2))
	assert.True(t, zero.IsCA)
	assert.Equal(t, int32(0), zero.PathLen)

	// what refuses the signature refuses its preview
	_, _, err = ca.PreviewSubordinate(parent, &ca.SubordinateRequest{Request: pending.CsrPem, Sha256: digest[:60] + "0000"})
	assert.ErrorIs(t, err, ca.ErrRequestDigest)
	_, _, err = ca.PreviewSubordinate(parent, &ca.SubordinateRequest{})
	assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	assert.EqualError(t, err, "the request is missing")
	_, _, err = ca.PreviewSubordinate(nil, req)
	assert.EqualError(t, err, "signing issuer is required")
	f.profile(authority, rootCerts, caProfileDef("sub_ca", "l2"))
	_, _, err = ca.PreviewSubordinate(f.signer(l2, "sub_ca"), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	assert.EqualError(t, err, `the path length of "CN=l2 CA" disallows a subordinate CA`)
}
