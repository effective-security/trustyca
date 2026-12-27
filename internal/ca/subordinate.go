package ca

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
)

// PEM block types of a PKCS#10 certificate request
const (
	pemTypeRequest    = "CERTIFICATE REQUEST"
	pemTypeNewRequest = "NEW CERTIFICATE REQUEST"
)

// SubordinateRequest is the request of a subordinate CA whose key is outside
// the scope of the issuer that signs it: the signing step between two tiers
type SubordinateRequest struct {
	// Request is the PKCS#10 request in PEM format, signed by its own key
	Request string
	// Sha256 is the SHA-256 of the DER of the request in hex, as the people
	// of the subordinate tier gave it; empty skips the comparison
	Sha256 string
	// NotAfter shortens the validity of the profile; zero keeps it
	NotAfter time.Time
	// notBefore is the start of the validity of a preview (Pinned); zero is
	// the one the signing issuer computes
	notBefore time.Time
}

// Pinned returns the request with the validity of the certificate a preview
// built for it (PreviewSubordinate), so that SignSubordinate signs the
// validity of the row that was checked and not one of the time of the
// signature (pinnedValidity). The signing issuer refuses a signature that
// starts more than half a minute after the preview, as a NotBefore that is
// too early: the caller previews again before it signs. Without a preview
// the request is returned as it is.
func (r *SubordinateRequest) Pinned(preview *x509.Certificate) *SubordinateRequest {
	if r == nil || preview == nil {
		return r
	}
	pinned := *r
	pinned.notBefore, pinned.NotAfter = pinnedValidity(r.notBefore, preview)
	return &pinned
}

// Subordinate is the certificate of a subordinate CA with what its tier
// needs to activate its issuer
type Subordinate struct {
	// Certificate is the signed certificate
	Certificate *x509.Certificate
	// Pem is the certificate in PEM format
	Pem string
	// Intermediates are the CA certificates between the certificate and the
	// root in PEM format: the signing issuer and its chain; empty when the
	// signing issuer is the root
	Intermediates string
	// Root is the root of the chain in PEM format
	Root string
	// RequestSha256 is the SHA-256 of the DER of the request, in hex
	RequestSha256 string
}

// CertificateRequest is a parsed PKCS#10 request with the digest people
// compare between two tiers
type CertificateRequest struct {
	// Request is the parsed request; its signature is verified
	Request *x509.CertificateRequest
	// Pem is the request alone in PEM format, without what was around it
	Pem string
	// Sha256 is the SHA-256 of the DER of the request, in hex
	Sha256 string
}

// ParseCertificateRequest parses the single PKCS#10 request of a PEM text
// and verifies that it is signed by its own key. Its errors are
// ErrInvalidIssuerRequest for errors.Is.
func ParseCertificateRequest(pemText string) (*CertificateRequest, error) {
	block, rest := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, invalidIssuerRequest("the request is not PEM encoded")
	}
	if block.Type != pemTypeRequest && block.Type != pemTypeNewRequest {
		return nil, invalidIssuerRequest("the request is not a certificate request: %s", block.Type)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, invalidIssuerRequest("one certificate request is expected")
	}
	cr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, invalidIssuerRequest("unable to parse the request: %s", err.Error())
	}
	err = cr.CheckSignature()
	if err != nil {
		return nil, invalidIssuerRequest("the request is not signed by its key: %s", err.Error())
	}
	reqPEM := string(pem.EncodeToMemory(&pem.Block{Type: pemTypeRequest, Bytes: block.Bytes}))
	return &CertificateRequest{
		Request: cr,
		Pem:     reqPEM,
		// the digest an issuer shows for its request (pb.Issuer.CsrSha256)
		Sha256: model.RequestSha256(reqPEM),
	}, nil
}

// checkSubordinate runs the checks of SignSubordinate that need no
// signature and returns the parsed request: what SignSubordinate signs and
// what PreviewSubordinate shows
func checkSubordinate(parent *Resolution, req *SubordinateRequest) (*CertificateRequest, error) {
	if parent == nil || parent.Issuer == nil || parent.Row == nil || parent.Profile == nil {
		return nil, errors.New(noSigningIssuerMsg)
	}
	if req == nil || req.Request == "" {
		return nil, invalidIssuerRequest("the request is missing")
	}
	if !parent.Profile.CAConstraint.IsCA {
		return nil, invalidIssuerRequest("profile %q is not a CA profile", profileLabel(parent))
	}
	bundle := parent.Issuer.Bundle()
	err := checkPathLength(bundle, parent.Profile)
	if err != nil {
		return nil, err
	}
	cr, err := ParseCertificateRequest(req.Request)
	if err != nil {
		return nil, err
	}
	if want := model.NormalizeDigest(req.Sha256); want != "" && want != cr.Sha256 {
		return nil, errors.WithStack(ErrRequestDigest)
	}
	if len(cr.Request.Subject.Names) == 0 {
		return nil, invalidIssuerRequest("the request has no subject")
	}
	if bytes.Equal(cr.Request.RawSubject, bundle.Cert.RawSubject) {
		return nil, invalidIssuerRequest("the subject of the request is the subject of the signing issuer")
	}
	if PublicKeysEqual(cr.Request.PublicKey, bundle.Cert.PublicKey) {
		return nil, invalidIssuerRequest("the key of the request is the key of the signing issuer")
	}
	return cr, nil
}

// subordinateRequest returns the request the signing issuer signs for the
// parsed request of the subordinate
func subordinateRequest(parent *Resolution, cr *CertificateRequest, req *SubordinateRequest) csr.SignRequest {
	return csr.SignRequest{
		Request:   cr.Pem,
		Profile:   parent.ProfileName,
		NotBefore: req.notBefore,
		NotAfter:  req.NotAfter,
	}
}

// SignSubordinate signs the request of a subordinate CA with the CA profile
// the signing issuer resolved. It makes no key: the key of the request is
// outside the scope, in another project, org or instance, or in an offline
// tool. The checks are those of NewSignedIssuer, with the ones a request of
// another party needs:
//
//   - the profile is a CA profile, and the chain of the signing issuer
//     allows a subordinate with its path length (checkPathLength);
//   - the request is one PKCS#10 request signed by its own key, and its
//     digest is the one the caller expects, when it gives one;
//   - the request has a subject, and it is not the subject of the signing
//     issuer: a self-issued certificate is not counted in a path length
//     (RFC 5280 section 6.1), so it would pass the constraint above;
//   - the key of the request is not the key of the signing issuer.
//
// The subject and the names come from the request, within what the profile
// allows; the validity is the one of the profile, shortened by NotAfter and
// by the validity of the signing issuer, or the one of a preview
// (SubordinateRequest.Pinned). An error the request causes is
// ErrInvalidIssuerRequest for errors.Is, or ErrRequestDigest.
func SignSubordinate(ctx context.Context, parent *Resolution, req *SubordinateRequest) (*Subordinate, error) {
	cr, err := checkSubordinate(parent, req)
	if err != nil {
		return nil, err
	}

	crt, _, err := parent.Issuer.Sign(ctx, subordinateRequest(parent, cr, req))
	if err != nil {
		return nil, errors.WithMessage(err, "unable to sign issuer certificate")
	}
	crtPEM, err := certutil.EncodeToPEMString(false, crt)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode issuer certificate")
	}
	res := &Subordinate{
		Certificate:   crt,
		Pem:           crtPEM,
		RequestSha256: cr.Sha256,
	}
	res.Intermediates, res.Root = parentChain(parent)
	return res, nil
}

// parentChain returns what a certificate signed by the parent has between
// it and its root, and the root: the parent and its chain, nothing when the
// parent is the root
func parentChain(parent *Resolution) (intermediates, root string) {
	root = cmp.Or(parent.Row.RootPem, parent.Row.Pem)
	if IsSelfSigned(parent.Issuer.Bundle().Cert) {
		return "", root
	}
	return parent.Issuer.PEM(), root
}

// profileLabel returns the label the caller knows the profile of a
// resolution by
func profileLabel(res *Resolution) string {
	if res.ProfileRow != nil {
		return res.ProfileRow.Label
	}
	return res.ProfileName
}
