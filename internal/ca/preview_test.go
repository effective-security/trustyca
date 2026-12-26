package ca_test

import (
	"cmp"
	"context"
	"crypto/x509"
	"strings"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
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
			Provider: f.kp,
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
			Provider: f.kp,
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
		assert.False(t, ca.PublicKeysEqual(signed.PublicKey, preview.PublicKey), "the key of a preview is not the one of an issuer")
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

func TestPreviewPendingIssuer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdbID(1)
	prov := &keepingProvider{Provider: inmemcrypto.NewProvider()}
	kp, err := ca.NewKeyProvider("kms", "", prov, nil, nil)
	require.NoError(t, err)
	req := func(label string) *ca.IssuerRequest {
		return &ca.IssuerRequest{
			OrgID: org,
			Label: label,
			Type:  pb.AuthorityType_Intermediate,
			Subject: &csr.X509Subject{
				CommonName: label + " CA",
				Names:      []csr.X509Name{{Organization: "Org"}},
			},
			SAN: []string{"ca.example.com"},
			Extensions: []csr.X509Extension{
				{
					ID:    csr.OID{1, 2, 3},
					Value: "hex:0500",
				},
			},
			Provider: kp,
		}
	}

	for i, spec := range []*pb.KeySpec{
		nil,
		{
			Algo: "RSA",
			Size: 2048,
		},
		{
			Algo: "ML-DSA",
			Size: 44,
		},
	} {
		r := req("L1-" + string(rune('a'+i)))
		r.KeySpec = spec
		preview, err := ca.PreviewPendingIssuer(f.ctx, r)
		require.NoError(t, err, "%v", spec)
		assert.Equal(t, int32(i), prov.made.Load(), "a preview asks nothing of the key provider")

		m, err := f.keys.NewPendingIssuer(f.ctx, r)
		require.NoError(t, err, "%v", spec)
		made, err := ca.ParseCertificateRequest(m.CsrPem)
		require.NoError(t, err)
		assert.Equal(t, m.Subject, preview.Request.Subject.String())
		assert.Equal(t, made.Request.RawSubject, preview.Request.RawSubject)
		assert.Equal(t, []string{"ca.example.com"}, preview.Request.DNSNames)
		assert.Equal(t, made.Request.Extensions, preview.Request.Extensions)
		assert.Equal(t, made.Request.PublicKeyAlgorithm, preview.Request.PublicKeyAlgorithm)
		assert.Equal(t, made.Request.SignatureAlgorithm, preview.Request.SignatureAlgorithm)
		assert.False(t, ca.PublicKeysEqual(made.Request.PublicKey, preview.Request.PublicKey), "the key of a preview is not the one of an issuer")
		assert.NotEqual(t, made.Sha256, preview.Sha256, "so its digest is not the one of the issuer")
	}

	// what refuses the issuer refuses its preview, before any key
	made := prov.made.Load()
	for _, tc := range []struct {
		name   string
		change func(r *ca.IssuerRequest)
		err    string
	}{
		{
			name:   "root",
			change: func(r *ca.IssuerRequest) { r.Type = pb.AuthorityType_Root },
			err:    "a Root issuer is self-signed, not pending",
		},
		{
			name:   "label",
			change: func(r *ca.IssuerRequest) { r.Label = "" },
			err:    "label is required",
		},
		{
			name:   "key algorithm",
			change: func(r *ca.IssuerRequest) { r.KeySpec = &pb.KeySpec{Algo: "DSA"} },
			err:    "unsupported key algorithm: DSA",
		},
		{
			name: "OCSP signer",
			change: func(r *ca.IssuerRequest) {
				r.Config = &pb.IssuerConfig{OcspURL: "http://ocsp.example.com"}
			},
			err: ca.ErrOCSPSignerRequired.Error(),
		},
	} {
		r := req("L2")
		tc.change(r)
		_, err := ca.PreviewPendingIssuer(f.ctx, r)
		assert.EqualError(t, err, tc.err, tc.name)
		_, err = f.keys.NewPendingIssuer(f.ctx, r)
		assert.EqualError(t, err, tc.err, tc.name)
	}
	_, err = ca.PreviewPendingIssuer(f.ctx, nil)
	assert.EqualError(t, err, "issuer request is required")

	// a request that has ended is not one that the caller has to change
	ended, cancel := context.WithCancel(f.ctx)
	cancel()
	_, err = ca.PreviewPendingIssuer(ended, req("L3"))
	require.ErrorIs(t, err, context.Canceled)
	assert.NotErrorIs(t, err, ca.ErrInvalidIssuerRequest)
	assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
	assert.Equal(t, made, prov.made.Load(), "no key is made for a refused issuer")
}

// TestPreview_RefusesBeforeKey covers the values of a request that fail an
// issuer after its key was made: its preview refuses them with the rules of
// the constructor, or with the ones of the row that the constructor returns
// and the registry does not store, and asks nothing of the key provider
func TestPreview_RefusesBeforeKey(t *testing.T) {
	t.Parallel()

	const (
		rootRequest   = "unable to preview root certificate: process request: "
		issuerRequest = "unable to preview issuer request: failed to sign request: "
	)
	// attempt is a request that makes an issuer, in a provider that counts
	// its keys
	type attempt struct {
		f      *fixture
		prov   *keepingProvider
		req    *ca.IssuerRequest
		parent *ca.Resolution
	}
	newAttempt := func(t *testing.T) *attempt {
		f := newFixture(t)
		org := xdbID(1)
		f.org(org)
		parent, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
			OrgID:       org,
			Profile:     caProfile,
			IssuerLabel: rootLabel,
		})
		require.NoError(t, err)
		prov := &keepingProvider{Provider: inmemcrypto.NewProvider()}
		kp, err := ca.NewKeyProvider("kms", "", prov, nil, nil)
		require.NoError(t, err)
		return &attempt{
			f:      f,
			prov:   prov,
			parent: parent,
			req: &ca.IssuerRequest{
				OrgID:    org,
				Label:    "NEW",
				Type:     pb.AuthorityType_Issuing,
				Subject:  &csr.X509Subject{CommonName: "New CA"},
				Provider: kp,
			},
		}
	}
	type kind struct {
		name    string
		preview func(a *attempt) error
		make    func(a *attempt) (*model.Issuer, error)
	}
	rootProfileOf := func(a *attempt) *authority.CertProfile {
		profile, err := pbconv.ProfileFromPb(rootProfileDef(rootProfile))
		require.NoError(a.f.t, err)
		a.req.Type = pb.AuthorityType_Root
		return profile
	}
	root := kind{
		name: "root",
		preview: func(a *attempt) error {
			_, err := ca.PreviewRootIssuer(a.req, rootProfile, rootProfileOf(a))
			return err
		},
		make: func(a *attempt) (*model.Issuer, error) {
			return a.f.keys.NewRootIssuer(a.f.ctx, a.req, rootProfile, rootProfileOf(a))
		},
	}
	signed := kind{
		name: "signed",
		preview: func(a *attempt) error {
			_, err := ca.PreviewSignedIssuer(a.f.ctx, a.req, a.parent)
			return err
		},
		make: func(a *attempt) (*model.Issuer, error) {
			return a.f.keys.NewSignedIssuer(a.f.ctx, a.req, a.parent)
		},
	}
	pending := kind{
		name: "pending",
		preview: func(a *attempt) error {
			_, err := ca.PreviewPendingIssuer(a.f.ctx, a.req)
			return err
		},
		make: func(a *attempt) (*model.Issuer, error) {
			return a.f.keys.NewPendingIssuer(a.f.ctx, a.req)
		},
	}
	extension := csr.X509Extension{
		ID:    csr.OID{1, 2, 3},
		Value: "hex:0500",
	}

	for _, tc := range []struct {
		name   string
		change func(r *ca.IssuerRequest)
		// the error of the preview of each kind; empty when the issuer is
		// made: the CA profile of a Pending issuer is the one of its signer
		root, signed, pending string
		// cause is what the errors are for errors.Is
		cause error
	}{
		{
			name:    "name of SAN",
			change:  func(r *ca.IssuerRequest) { r.SAN = []string{"a..b"} },
			root:    rootRequest + `invalid SAN "a..b": empty DNS label`,
			signed:  issuerRequest + `invalid SAN "a..b": empty DNS label`,
			pending: issuerRequest + `invalid SAN "a..b": empty DNS label`,
			cause:   csr.ErrInvalidRequest,
		},
		{
			name:    "extension without a value",
			change:  func(r *ca.IssuerRequest) { r.Extensions = []csr.X509Extension{{ID: csr.OID{1, 2, 3}}} },
			root:    rootRequest + "invalid extensions: extension 1.2.3: value or content is required",
			signed:  issuerRequest + "invalid extensions: extension 1.2.3: value or content is required",
			pending: issuerRequest + "invalid extensions: extension 1.2.3: value or content is required",
			cause:   csr.ErrInvalidRequest,
		},
		{
			name:    "two extensions with one identifier",
			change:  func(r *ca.IssuerRequest) { r.Extensions = []csr.X509Extension{extension, extension} },
			root:    rootRequest + "failed to parse: x509: certificate request contains duplicate requested extensions",
			signed:  "unable to preview issuer certificate: failed to parse CSR: failed to parse: x509: certificate request contains duplicate requested extensions",
			pending: "invalid certificate request: unable to parse the request: x509: certificate request contains duplicate requested extensions",
		},
		{
			name:   "extension the CA profile does not allow",
			change: func(r *ca.IssuerRequest) { r.Extensions = []csr.X509Extension{extension} },
			root:   "unable to preview root certificate: sign request: extension not allowed: 1.2.3",
			signed: "unable to preview issuer certificate: extension not allowed: 1.2.3",
			cause:  csr.ErrInvalidRequest,
		},
	} {
		for _, k := range []struct {
			kind
			err   string
			cause error
		}{
			{
				kind:  root,
				err:   tc.root,
				cause: tc.cause,
			},
			{
				kind:  signed,
				err:   tc.signed,
				cause: tc.cause,
			},
			{
				kind:  pending,
				err:   tc.pending,
				cause: cmp.Or(tc.cause, ca.ErrInvalidIssuerRequest),
			},
		} {
			t.Run(k.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()
				a := newAttempt(t)
				tc.change(a.req)
				err := k.preview(a)
				assert.Zero(t, a.prov.made.Load(), "a preview asks nothing of the key provider")
				m, makeErr := k.make(a)
				assert.Equal(t, int32(1), a.prov.made.Load(), "the constructor makes the key first")
				if k.err == "" {
					require.NoError(t, err)
					require.NoError(t, makeErr)
					assert.Len(t, a.prov.keyIDs(t), 1)
					return
				}
				require.EqualError(t, err, k.err)
				require.Error(t, makeErr, "what the preview refuses does not make an issuer")
				assert.Nil(t, m)
				assert.Empty(t, a.prov.keyIDs(t), "and its key is discarded")
				if k.cause != nil {
					assert.ErrorIs(t, err, k.cause)
					assert.ErrorIs(t, makeErr, k.cause)
				}
			})
		}
	}

	// what the row of the issuer does not hold: the constructor returns the
	// row with its key, for the registry to refuse, and the preview refuses
	// it with the rule of the registry
	const (
		subjectRequired = "invalid subject: required"
		notText         = ": a NUL character or bytes that are not UTF-8"
	)
	for _, tc := range []struct {
		name   string
		change func(r *ca.IssuerRequest)
		// the error of the preview of each kind, which is the one of the
		// row; empty for a kind that the value does not concern
		root, signed, pending string
	}{
		{
			name:    "subject that is too long",
			change:  func(r *ca.IssuerRequest) { r.Subject.CommonName = strings.Repeat("a", 300) },
			root:    "invalid subject length: 303",
			signed:  "invalid subject length: 303",
			pending: "invalid subject length: 303",
		},
		{
			name:    "subject with a NUL character",
			change:  func(r *ca.IssuerRequest) { r.Subject.CommonName = "New\x00CA" },
			root:    "invalid subject" + notText,
			signed:  "invalid subject" + notText,
			pending: "invalid subject" + notText,
		},
		{
			// the authority refuses a root without a name before its key
			name:    "subject of empty names",
			change:  func(r *ca.IssuerRequest) { r.Subject = &csr.X509Subject{Names: []csr.X509Name{{}}} },
			signed:  subjectRequired,
			pending: subjectRequired,
		},
		{
			name: "subject of names with a serial number",
			change: func(r *ca.IssuerRequest) {
				r.Subject = &csr.X509Subject{Names: []csr.X509Name{{SerialNumber: "123"}}}
			},
			pending: subjectRequired,
		},
		{
			name: "settings with a NUL character",
			change: func(r *ca.IssuerRequest) {
				r.Config = &pb.IssuerConfig{AllowedProfiles: []string{"a\x00b"}}
			},
			root:    "invalid config" + notText,
			signed:  "invalid config" + notText,
			pending: "invalid config" + notText,
		},
	} {
		for _, k := range []struct {
			kind
			err string
		}{
			{
				kind: root,
				err:  tc.root,
			},
			{
				kind: signed,
				err:  tc.signed,
			},
			{
				kind: pending,
				err:  tc.pending,
			},
		} {
			if k.err == "" {
				continue
			}
			t.Run(k.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()
				a := newAttempt(t)
				tc.change(a.req)
				err := k.preview(a)
				require.EqualError(t, err, k.err)
				assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
				assert.Zero(t, a.prov.made.Load(), "a preview asks nothing of the key provider")

				m, err := k.make(a)
				require.NoError(t, err, "the constructor leaves the row to the registry")
				assert.Equal(t, int32(1), a.prov.made.Load())
				assert.EqualError(t, m.Validate(), k.err, "which refuses it as the preview does")
			})
		}
	}
}

// previewers is the number of previews that run at once for one key
// specification
const previewers = 8

// TestPreview_SharedKey races the previews of the process over the keys
// they share: the ones of one algorithm and size show one public key, which
// no issuer gets, and ask nothing of the key provider
func TestPreview_SharedKey(t *testing.T) {
	t.Parallel()
	for _, spec := range []*pb.KeySpec{
		{
			Algo: "ECDSA",
			Size: 384,
		},
		{
			Algo: "RSA",
			Size: 2048,
		},
		{
			Algo: "ML-DSA",
			Size: 65,
		},
	} {
		t.Run(spec.Algo, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.org(xdbID(1))
			parent, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
				OrgID:       xdbID(1),
				Profile:     caProfile,
				IssuerLabel: rootLabel,
			})
			require.NoError(t, err)
			prov := &keepingProvider{Provider: inmemcrypto.NewProvider()}
			kp, err := ca.NewKeyProvider("kms", "", prov, nil, nil)
			require.NoError(t, err)
			req := func() *ca.IssuerRequest {
				return &ca.IssuerRequest{
					OrgID:    xdbID(1),
					Label:    "SHARED",
					Type:     pb.AuthorityType_Issuing,
					Subject:  &csr.X509Subject{CommonName: "Shared CA"},
					KeySpec:  spec,
					Provider: kp,
				}
			}

			keys := make([]any, previewers)
			errs := make([]error, previewers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range previewers {
				wg.Go(func() {
					<-start
					if i%2 == 0 {
						var cr *ca.CertificateRequest
						cr, errs[i] = ca.PreviewPendingIssuer(f.ctx, req())
						if errs[i] == nil {
							keys[i] = cr.Request.PublicKey
						}
						return
					}
					var crt *x509.Certificate
					crt, errs[i] = ca.PreviewSignedIssuer(f.ctx, req(), parent)
					if errs[i] == nil {
						keys[i] = crt.PublicKey
					}
				})
			}
			close(start)
			wg.Wait()
			for i := range previewers {
				require.NoError(t, errs[i])
				assert.True(t, ca.PublicKeysEqual(keys[0], keys[i]), "the previews share one key")
			}
			assert.Zero(t, prov.made.Load(), "a preview asks nothing of the key provider")

			m, err := f.keys.NewPendingIssuer(f.ctx, req())
			require.NoError(t, err)
			made, err := ca.ParseCertificateRequest(m.CsrPem)
			require.NoError(t, err)
			assert.False(t, ca.PublicKeysEqual(keys[0], made.Request.PublicKey), "no issuer gets the key of the previews")
			assert.Equal(t, int32(1), prov.made.Load())
		})
	}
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
