package ca

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
)

// noPathLen is the PathLen of a preview without a path length constraint
const noPathLen int32 = -1

// previewKeyLabel labels the key of a preview, which is thrown away
const previewKeyLabel = "preview"

// PreviewRootIssuer returns the certificate NewRootIssuer would sign for
// the request, after the checks of NewRootIssuer, without a signature: no
// key is made and no provider is used. Its public key and its key
// identifiers are placeholders of the algorithm and size of the request,
// and its serial number and validity are those of the time of the call
// (authority.PreviewRoot).
func PreviewRootIssuer(req *IssuerRequest, profileName string, profile *authority.CertProfile) (*x509.Certificate, error) {
	creq, cfg, err := rootRequest(req, profileName, profile)
	if err != nil {
		return nil, err
	}
	crt, err := authority.PreviewRoot(profileName, cfg, creq)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to preview root certificate")
	}
	return crt, nil
}

// PreviewSignedIssuer returns the certificate the parent would sign for the
// issuer NewSignedIssuer makes, after the checks of NewSignedIssuer, without
// a signature: the key of the parent is not used and no key is made in the
// provider of the request. A key of the algorithm and size of the request,
// made in memory and thrown away, takes the place of the key of the issuer,
// so the public key and the subject key identifier are placeholders; the
// serial number and validity are those of the time of the call
// (authority.Issuer.Preview).
func PreviewSignedIssuer(ctx context.Context, req *IssuerRequest, parent *Resolution) (*x509.Certificate, error) {
	err := checkSignedIssuer(req, parent)
	if err != nil {
		return nil, err
	}
	algo, size, err := KeySpec(req.KeySpec)
	if err != nil {
		return nil, err
	}
	c := csr.NewProvider(inmemcrypto.NewProvider())
	creq := req.certificateRequest()
	creq.KeyRequest = c.NewKeyRequest(previewKeyLabel, algo, size, csr.SigningKey)
	csrPEM, _, _, err := c.GenerateKeyAndRequest(ctx, creq)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to preview issuer request")
	}
	crt, err := parent.Issuer.Preview(req.signedRequest(csrPEM, parent))
	if err != nil {
		return nil, errors.WithMessage(err, "unable to preview issuer certificate")
	}
	return crt, nil
}

// PreviewSubordinate returns the certificate SignSubordinate would sign for
// the request of a subordinate CA, after the checks of SignSubordinate,
// without a signature, with the parsed request: the key of the signing
// issuer is not used. The serial number and validity are those of the time
// of the call. Its errors are those of SignSubordinate.
func PreviewSubordinate(parent *Resolution, req *SubordinateRequest) (*x509.Certificate, *CertificateRequest, error) {
	cr, err := checkSubordinate(parent, req)
	if err != nil {
		return nil, nil, err
	}
	crt, err := parent.Issuer.Preview(subordinateRequest(parent, cr, req))
	if err != nil {
		return nil, nil, errors.WithMessage(err, "unable to preview issuer certificate")
	}
	return crt, cr, nil
}

// CertificatePreview returns what a reviewer of a ceremony needs to see of
// a certificate: one that is signed, or one a preview built without a
// signature. The digest of the certificate is the caller's: a preview has
// none to compare.
func CertificatePreview(crt *x509.Certificate) *pb.CeremonyPreview {
	p := &pb.CeremonyPreview{
		Subject:            crt.Subject.String(),
		Issuer:             crt.Issuer.String(),
		NotBefore:          crt.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           crt.NotAfter.UTC().Format(time.RFC3339),
		KeyUsages:          append(oid.KeyUsages(crt.KeyUsage), oid.ExtKeyUsages(crt.ExtKeyUsage...)...),
		IsCA:               crt.IsCA,
		PathLen:            noPathLen,
		IssuerURLs:         crt.IssuingCertificateURL,
		OcspURLs:           crt.OCSPServer,
		CrlURLs:            crt.CRLDistributionPoints,
		KeyAlgorithm:       keyAlgorithm(crt),
		SignatureAlgorithm: crt.SignatureAlgorithm.String(),
	}
	if n, ok := pathLenConstraint(crt); ok {
		p.PathLen = int32(n)
	}
	return p
}

// CertificateSha256 returns the SHA-256 of the DER of a certificate in hex:
// the digest people compare before an activation or an import
func CertificateSha256(crt *x509.Certificate) string {
	sum := sha256.Sum256(crt.Raw)
	return hex.EncodeToString(sum[:])
}

// keyAlgorithm names the key of a certificate with its size: the RSA
// modulus or ECDSA curve size in bits, or the ML-DSA parameter set
func keyAlgorithm(crt *x509.Certificate) string {
	ki, err := certutil.NewKeyInfo(crt.PublicKey)
	if err != nil {
		return crt.PublicKeyAlgorithm.String()
	}
	return ki.Type + " " + strconv.Itoa(ki.KeySize)
}
