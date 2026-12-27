package ca

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strconv"
	"sync"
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

const (
	// previewKeyLabel labels a key of the previews in memory
	previewKeyLabel = "preview"
	// noPreviewKeyMsg is the error of the callers that waited for a key of
	// the previews whose generation ended without a key and without an error
	noPreviewKeyMsg = "the key of the previews was not made"
)

// PreviewRootIssuer returns the certificate NewRootIssuer would sign for
// the request, after the checks of NewRootIssuer, without a signature: no
// key is made and no provider is used. Its public key and its key
// identifiers are placeholders of the algorithm and size of the request,
// and its serial number and validity are those of the time of the call
// (authority.PreviewRoot). The row NewRootIssuer would return for the
// certificate is checked as the registry checks it before it stores it
// (registrable).
func PreviewRootIssuer(req *IssuerRequest, profileName string, profile *authority.CertProfile) (*x509.Certificate, error) {
	creq, cfg, err := rootRequest(req, profileName, profile)
	if err != nil {
		return nil, err
	}
	crt, err := authority.PreviewRoot(profileName, cfg, creq)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to preview root certificate")
	}
	err = registrable(req.issuedRow(req.previewKeyRef(), crt, profileName, nil))
	if err != nil {
		return nil, err
	}
	return crt, nil
}

// PreviewSignedIssuer returns the certificate the parent would sign for the
// issuer NewSignedIssuer makes, after the checks of NewSignedIssuer, without
// a signature: the key of the parent is not used and no key is made in the
// provider of the request. A key of the previews (previewKeys), of the
// algorithm and size of the request, takes the place of the key of the
// issuer, so the public key and the subject key identifier are placeholders;
// the serial number and validity are those of the time of the call
// (authority.Issuer.Preview). The row NewSignedIssuer would return for the
// certificate is checked as the registry checks it before it stores it
// (registrable).
func PreviewSignedIssuer(ctx context.Context, req *IssuerRequest, parent *Resolution) (*x509.Certificate, error) {
	err := checkSignedIssuer(req, parent)
	if err != nil {
		return nil, err
	}
	csrPEM, _, err := previewRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	crt, err := parent.Issuer.Preview(req.signedRequest(csrPEM, parent))
	if err != nil {
		return nil, errors.WithMessage(err, "unable to preview issuer certificate")
	}
	err = registrable(req.issuedRow(req.previewKeyRef(), crt, parent.ProfileRow.Label, parent))
	if err != nil {
		return nil, err
	}
	return crt, nil
}

// PreviewPendingIssuer returns the certificate request NewPendingIssuer
// would make for the request, after the checks of NewPendingIssuer, as the
// party that signs it reads it: no key is made in the provider of the
// request. A key of the previews (previewKeys), of the algorithm and size of
// the request, takes the place of the key of the issuer, so the public key,
// the signature and the digest of the request are placeholders. The row
// NewPendingIssuer would return for the request is checked as the registry
// checks it before it stores it (registrable). What the party that signs the
// request refuses is not known here: its profile is its own.
func PreviewPendingIssuer(ctx context.Context, req *IssuerRequest) (*CertificateRequest, error) {
	err := checkPendingIssuer(req)
	if err != nil {
		return nil, err
	}
	csrPEM, pub, err := previewRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	cr, err := readableRequest(csrPEM)
	if err != nil {
		return nil, err
	}
	err = registrable(req.pendingRow(req.previewKeyRef(), pub, csrPEM))
	if err != nil {
		return nil, err
	}
	return cr, nil
}

// previewRequest returns the PKCS#10 request of a new issuer in PEM, with
// the public key that signed it. It is made as Keys.Generate makes it
// (csr.Provider.SignRequest, which csr.Provider.GenerateKeyAndRequest calls
// with the key it made) but for its key: the one of the previews for the
// algorithm and size of the request (previewKeys). Nothing is asked of the
// provider of the request.
func previewRequest(ctx context.Context, req *IssuerRequest) ([]byte, crypto.PublicKey, error) {
	algo, size, err := KeySpec(req.KeySpec)
	if err != nil {
		return nil, nil, err
	}
	signer, err := previewKeys.signer(ctx, algo, size)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "unable to preview issuer request")
	}
	csrPEM, err := csr.NewProvider(nil).SignRequest(ctx, signer, req.certificateRequest())
	if err != nil {
		return nil, nil, errors.WithMessage(err, "unable to preview issuer request: failed to sign request")
	}
	return csrPEM, signer.Public(), nil
}

// previewKeySpec names a key of the previews: an algorithm in the spelling
// of KeySpec and its size
type previewKeySpec struct {
	algo string
	size int
}

// previewKey is a key of the previews, or the wait for it
type previewKey struct {
	// ready is closed when the key is made, or failed to be
	ready chan struct{}
	// signer and err are set before ready is closed, and not after
	signer crypto.Signer
	err    error
}

// previewKeyCache keeps one throwaway key for each algorithm and size that
// KeySpec accepts, made in memory when a preview first needs it and kept
// for the life of the process: to make an RSA key takes up to seconds, and a
// preview runs for every check of a request. A key signs the certificate
// requests of the previews, and nothing that leaves the process: a preview
// returns what was built with its public key, which is a placeholder of the
// key of an issuer, and a request it signs is parsed and dropped. A key is
// in no key provider and in no row; it is not exported, stored, logged or
// returned, and no issuer gets one.
//
// The callers that need a key nobody has made yet get the same one: the
// first makes it and the others wait for it, or for the end of their
// request. A key that failed to be made is not kept, whether its generation
// returned an error or panicked: those who waited get an error, and the next
// caller makes it again.
type previewKeyCache struct {
	mu   sync.Mutex
	keys map[previewKeySpec]*previewKey
	// generate makes a key in memory; newPreviewKey but in the tests
	generate func(ctx context.Context, algo string, size int) (crypto.Signer, error)
}

// previewKeys are the keys of the previews of the process
var previewKeys = &previewKeyCache{generate: newPreviewKey}

// newPreviewKey makes a key in memory, in a provider of its own that is
// dropped with every reference to the key but the signer
func newPreviewKey(ctx context.Context, algo string, size int) (crypto.Signer, error) {
	kr := csr.NewKeyRequest(inmemcrypto.NewProvider(), previewKeyLabel, algo, size, csr.SigningKey)
	priv, err := kr.Generate(ctx)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("generated key of %T type does not sign", priv)
	}
	return signer, nil
}

// signer returns the key of the previews for the algorithm and size, which
// KeySpec returned: the set of the keys is the one of the specifications it
// accepts
func (c *previewKeyCache) signer(ctx context.Context, algo string, size int) (crypto.Signer, error) {
	spec := previewKeySpec{
		algo: algo,
		size: size,
	}
	c.mu.Lock()
	key, found := c.keys[spec]
	if !found {
		if c.keys == nil {
			c.keys = make(map[previewKeySpec]*previewKey)
		}
		key = &previewKey{ready: make(chan struct{})}
		c.keys[spec] = key
	}
	c.mu.Unlock()
	if !found {
		c.fill(ctx, spec, key)
	}
	select {
	case <-key.ready:
		return key.signer, key.err
	default:
	}
	select {
	case <-key.ready:
		return key.signer, key.err
	case <-ctx.Done():
		return nil, errors.WithStack(ctx.Err())
	}
}

// fill makes the key of the specification for the callers that wait for it.
// The key is the one of the process: the end of the request that happens to
// make it does not end it. Without a key, the entry is removed before those
// who wait are let go, with an error for them: also when the generation
// panicked, which is the caller's to handle and leaves no entry that has
// neither a key nor an error.
func (c *previewKeyCache) fill(ctx context.Context, spec previewKeySpec, key *previewKey) {
	defer func() {
		if key.signer == nil {
			if key.err == nil {
				key.err = errors.New(noPreviewKeyMsg)
			}
			c.mu.Lock()
			delete(c.keys, spec)
			c.mu.Unlock()
		}
		close(key.ready)
	}()
	key.signer, key.err = c.generate(context.WithoutCancel(ctx), spec.algo, spec.size)
}

// PreviewSubordinate returns the certificate SignSubordinate would sign for
// the request of a subordinate CA, after the checks of SignSubordinate,
// without a signature, with the parsed request: the key of the signing
// issuer is not used. The serial number and validity are those of the time
// of the call: SubordinateRequest.Pinned gives the validity to the
// signature. Its errors are those of SignSubordinate.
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
