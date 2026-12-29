package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
)

// IssuerRequest describes an issuer to create: its scope and identity, the
// key to generate and its runtime settings (DESIGN.md section 5.2). The
// certificate request is built from Subject, SAN and Extensions.
type IssuerRequest struct {
	// OrgID is the owning org; required
	OrgID xdb.ID
	// ProjectID is the owning project; zero is the org scope
	ProjectID xdb.ID
	// Label of the issuer, unique in its scope
	Label string
	// Type of the authority
	Type pb.AuthorityType_Enum
	// Subject of the issuer certificate; a common name or names are required
	Subject *csr.X509Subject
	// SAN of the issuer certificate
	SAN []string
	// Extensions of the issuer certificate
	Extensions []csr.X509Extension
	// KeySpec of the key to generate; nil takes the defaults
	KeySpec *pb.KeySpec
	// Provider generates and holds the key (Keys.Provider)
	Provider *KeyProvider
	// Config provides the runtime settings of the issuer
	Config *pb.IssuerConfig
}

const (
	// orgRequiredMsg refuses an issuer without an org before its key is
	// made: every issuer belongs to an org
	orgRequiredMsg = "org is required"
	// keyIDNotDerivedMsg refuses the certificate of an issuer that another
	// party signed with a subject key identifier of its choice
	keyIDNotDerivedMsg = "the subject key identifier of the certificate is not derived from its key"
)

// validate checks the fields every shape of issuer needs. What the request
// says is ErrInvalidIssuerRequest for errors.Is; the org and the key provider
// are the service's to set.
func (q *IssuerRequest) validate() error {
	if q == nil {
		return errors.New("issuer request is required")
	}
	if q.OrgID.IsZero() {
		return errors.New(orgRequiredMsg)
	}
	if q.Label == "" {
		return invalidIssuerRequest("label is required")
	}
	if q.Type == pb.AuthorityType_Unknown {
		return invalidIssuerRequest("type is required")
	}
	if q.Subject == nil || (q.Subject.CommonName == "" && len(q.Subject.Names) == 0) {
		return invalidIssuerRequest("subject is required")
	}
	if q.Provider == nil || q.Provider.Provider == nil {
		return errors.New("key provider is required")
	}
	return nil
}

// keyLabel is the label of the key in the provider
func (q *IssuerRequest) keyLabel() string {
	return KeyLabel(q.OrgID, q.ProjectID, q.Label)
}

// certificateRequest returns the request of the issuer certificate, without
// its key request
func (q *IssuerRequest) certificateRequest() *csr.CertificateRequest {
	return &csr.CertificateRequest{
		CommonName:   q.Subject.CommonName,
		Names:        slices.Clone(q.Subject.Names),
		SerialNumber: q.Subject.SerialNumber,
		SAN:          slices.Clone(q.SAN),
		Extensions:   slices.Clone(q.Extensions),
	}
}

// row returns the issuer row of the request with the status, the key
// reference and the runtime settings; the certificate columns are the
// caller's
func (q *IssuerRequest) row(status pb.IssuerStatus_Enum, ref *KeyRef) (*model.Issuer, error) {
	m := &model.Issuer{
		OrgID:     q.OrgID,
		ProjectID: q.ProjectID,
		Label:     q.Label,
		Type:      q.Type,
		Status:    status,
	}
	ref.Apply(m)
	err := m.SetConfig(q.Config)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// previewKeyRef is the reference of a key that is not made, in the row a
// preview checks: the key provider of the request, with the label of the key
// as its ID. What the provider says of the key it makes is known with the
// key only.
func (q *IssuerRequest) previewKeyRef() *KeyRef {
	return &KeyRef{
		Provider:   q.Provider.Name,
		ProviderID: q.Provider.RowID,
		KeyID:      q.keyLabel(),
	}
}

// issuedRow returns the Active row of an issuer with its certificate, of
// the CA profile with the label: a root, which is its own root, or with a
// parent the issuer it signed, whose chain is the parent and its chain and
// whose root is the one of the parent. It is the row NewRootIssuer and
// NewSignedIssuer return, and the one their previews check.
func (q *IssuerRequest) issuedRow(ref *KeyRef, crt *x509.Certificate, profile string, parent *Resolution) (*model.Issuer, error) {
	m, err := q.row(pb.IssuerStatus_Active, ref)
	if err != nil {
		return nil, err
	}
	pem, err := certutil.EncodeToPEMString(false, crt)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode issuer certificate")
	}
	chain, root := "", pem
	if parent != nil {
		// the parent row is shared with other requests: the new row gets its
		// own ID value, not the parent's cached one
		m.ParentID = xdb.NewID(parent.Row.ID.UInt64())
		// the chain holds the CA certificates between the issuer and the root
		chain, root = parentChain(parent)
	}
	m.SetCertificate(crt, pem, chain, root)
	m.CaProfile = profile
	return m, nil
}

// pendingRow returns the Pending row of an issuer with its certificate
// request, signed with the key of pub: the row NewPendingIssuer returns, and
// the one its preview checks
func (q *IssuerRequest) pendingRow(ref *KeyRef, pub crypto.PublicKey, csrPEM []byte) (*model.Issuer, error) {
	m, err := q.row(pb.IssuerStatus_Pending, ref)
	if err != nil {
		return nil, err
	}
	// the key identifies the issuer until its certificate does
	m.Skid, err = SubjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	m.SpkiSha256, err = model.PublicKeySha256(pub)
	if err != nil {
		return nil, err
	}
	m.CsrPem = string(csrPEM)
	name := q.Subject.Name()
	m.Subject = name.String()
	return m, nil
}

// registrable checks the row a preview built as the registry checks a row
// before it stores it (model.Issuer.Validate, which db.CaDb.RegisterIssuer
// runs): a subject the row does not hold, as one that is empty, too long or
// has a NUL character, settings with one, and any other column that is not
// valid. The key reference of the row is a placeholder (previewKeyRef), so
// what refuses the row is of the request: ErrInvalidIssuerRequest for
// errors.Is. It takes the result of the function that builds the row.
func registrable(m *model.Issuer, err error) error {
	if err != nil {
		return err
	}
	err = m.Validate()
	if err != nil {
		return &issuerRequestError{cause: errors.WithStack(err)}
	}
	return nil
}

// rootRequest checks the request of a self-signed root and returns the
// certificate request, with its key request, and the configuration
// authority.NewRoot signs it with: what NewRootIssuer makes and what
// PreviewRootIssuer shows
func rootRequest(req *IssuerRequest, profileName string, profile *authority.CertProfile) (*csr.CertificateRequest, *authority.Config, error) {
	err := req.validate()
	if err != nil {
		return nil, nil, err
	}
	if req.Type != pb.AuthorityType_Root {
		return nil, nil, invalidIssuerRequest("a self-signed issuer is of Root type, not %s", req.Type.String())
	}
	if profile == nil || !profile.CAConstraint.IsCA {
		return nil, nil, invalidIssuerRequest("profile %q is not a CA profile", profileName)
	}
	algo, size, err := KeySpec(req.KeySpec)
	if err != nil {
		return nil, nil, err
	}
	err = CheckOCSPSigner(req.Config)
	if err != nil {
		return nil, nil, err
	}
	creq := req.certificateRequest()
	creq.KeyRequest = csr.NewKeyRequest(req.Provider.Provider, req.keyLabel(), algo, size, csr.SigningKey)
	cfg := &authority.Config{
		Profiles: map[string]*authority.CertProfile{
			profileName: profile,
		},
	}
	return creq, cfg, nil
}

// NewRootIssuer generates the key of a self-signed root in the provider and
// signs its certificate with the CA profile, registered under profileName.
// The row is Active and its own trust anchor; the caller registers the root
// certificate. A failure after the key was made discards it (discardKey).
func (k *Keys) NewRootIssuer(ctx context.Context, req *IssuerRequest, profileName string, profile *authority.CertProfile) (_ *model.Issuer, err error) {
	creq, cfg, err := rootRequest(req, profileName, profile)
	if err != nil {
		return nil, err
	}
	keyLabel := req.keyLabel()
	made := &madeKey{Provider: req.Provider.Provider}
	// the key request makes the key with the provider it names, whichever
	// one authority.NewRoot is given
	kr := creq.KeyRequest
	creq.KeyRequest = csr.NewKeyRequest(made, kr.Label(), kr.Algo(), kr.Size(), csr.SigningKey)
	defer func() {
		if err != nil {
			discardKey(ctx, req.Provider, made.key, keyLabel)
		}
	}()
	certPEM, _, key, err := authority.NewRoot(ctx, profileName, cfg, made, creq)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to create root certificate")
	}
	ref, err := k.KeyRefFromExport(ctx, req.Provider, keyLabel, key)
	if err != nil {
		return nil, err
	}
	crt, err := certutil.ParseFromPEM(certPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid root certificate")
	}
	return req.issuedRow(ref, crt, profileName, nil)
}

// checkSignedIssuer checks the request of an issuer a parent of its scope
// signs, before a key is made: what NewSignedIssuer makes and what
// PreviewSignedIssuer shows
func checkSignedIssuer(req *IssuerRequest, parent *Resolution) error {
	err := req.validate()
	if err != nil {
		return err
	}
	if parent == nil || parent.Issuer == nil || parent.Row == nil || parent.Profile == nil || parent.ProfileRow == nil {
		return errors.New("parent issuer is required")
	}
	if !parent.Profile.CAConstraint.IsCA {
		return invalidIssuerRequest("profile %q is not a CA profile", parent.ProfileRow.Label)
	}
	if req.Type == pb.AuthorityType_Root {
		// a Root is its own trust anchor: a certificate a parent signed must
		// never be registered as one
		return invalidIssuerRequest("a Root issuer is self-signed, not signed by a parent")
	}
	err = checkPathLength(parent.Issuer.Bundle(), parent.Profile)
	if err != nil {
		return err
	}
	_, _, err = KeySpec(req.KeySpec)
	if err != nil {
		return err
	}
	return CheckOCSPSigner(req.Config)
}

// signedRequest returns the request the parent signs for the PKCS#10
// request of the issuer
func (q *IssuerRequest) signedRequest(csrPEM []byte, parent *Resolution) csr.SignRequest {
	return csr.SignRequest{
		Request:    string(csrPEM),
		Profile:    parent.ProfileName,
		SAN:        q.SAN,
		Subject:    q.Subject,
		Extensions: q.Extensions,
	}
}

// NewSignedIssuer generates the key of an issuer in the provider and has the
// parent sign its certificate with the CA profile the parent resolved. The
// row is Active, with the parent as its parent, the parent and its chain as
// its chain and the parent's root as its root. A Root is refused: it is
// self-signed by NewRootIssuer. The chain of the parent must allow a
// subordinate CA with the path length of the profile (checkPathLength), or
// the certificates the subordinate issues would never verify. A failure after
// the key was made discards it (discardKey).
func (k *Keys) NewSignedIssuer(ctx context.Context, req *IssuerRequest, parent *Resolution) (_ *model.Issuer, err error) {
	err = checkSignedIssuer(req, parent)
	if err != nil {
		return nil, err
	}
	keyLabel := req.keyLabel()
	csrPEM, signer, ref, err := k.Generate(ctx, req.Provider, keyLabel, req.KeySpec, req.certificateRequest())
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			discardKey(ctx, req.Provider, signer, keyLabel)
		}
	}()
	crt, _, err := parent.Issuer.Sign(ctx, req.signedRequest(csrPEM, parent))
	if err != nil {
		return nil, errors.WithMessage(err, "unable to sign issuer certificate")
	}
	return req.issuedRow(ref, crt, parent.ProfileRow.Label, parent)
}

// checkPathLength verifies that the chain of the parent allows a subordinate
// CA with the path length of the profile (RFC 5280 section 4.2.1.9). The
// pathLenConstraint of a CA bounds the CA certificates that may follow it
// in a path, so every ancestor with one must allow the subordinate, and the
// CAs the profile lets the subordinate sign in turn; otherwise the leaf
// certificates of the subordinate never verify. The ancestors are walked
// by issuer, so the order of the bundle does not matter.
func checkPathLength(bundle *certutil.Bundle, profile *authority.CertProfile) error {
	if bundle == nil || bundle.Cert == nil {
		return errors.New("parent certificate is required")
	}
	// remaining is the number of CAs that may follow the subordinate in a
	// path; negative while no ancestor constrains it
	remaining := -1
	crt := bundle.Cert
	for distance := 1; crt != nil && distance <= len(bundle.Chain)+2; distance++ {
		if n, ok := pathLenConstraint(crt); ok {
			allowed := n - distance
			if allowed < 0 {
				return invalidIssuerRequest("the path length of %q disallows a subordinate CA", crt.Subject.String())
			}
			if remaining < 0 || allowed < remaining {
				remaining = allowed
			}
		}
		if IsSelfSigned(crt) {
			break
		}
		crt = certutil.FindIssuer(crt, bundle.Chain, bundle.RootCert)
	}
	if p := profile.CAConstraint.MaxPathLen; p >= 0 && remaining >= 0 && p > remaining {
		return invalidIssuerRequest("the path length %d of the profile exceeds the %d the parent chain allows", p, remaining)
	}
	return nil
}

// pathLenConstraint returns the pathLenConstraint of a CA certificate and
// whether it has one: Go tells zero from absent with MaxPathLenZero
func pathLenConstraint(crt *x509.Certificate) (int, bool) {
	if !crt.BasicConstraintsValid || !crt.IsCA {
		return 0, false
	}
	if crt.MaxPathLen > 0 || (crt.MaxPathLen == 0 && crt.MaxPathLenZero) {
		return crt.MaxPathLen, true
	}
	return 0, false
}

// checkPendingIssuer checks the request of an issuer whose certificate
// another party signs, before a key is made: what NewPendingIssuer makes and
// what PreviewPendingIssuer shows
func checkPendingIssuer(req *IssuerRequest) error {
	err := req.validate()
	if err != nil {
		return err
	}
	if req.Type == pb.AuthorityType_Root {
		return invalidIssuerRequest("a Root issuer is self-signed, not pending")
	}
	err = CheckOCSPSigner(req.Config)
	if err != nil {
		return err
	}
	_, _, err = KeySpec(req.KeySpec)
	return err
}

// readableRequest returns the certificate request of a Pending issuer as the
// party that signs it reads it (ParseCertificateRequest). The request is made
// from the values of the caller, and crypto/x509 encodes some that it does
// not read back, such as two extensions with one identifier or subject
// alternative names that are not DER: a request that nobody can sign is
// refused, with ErrInvalidIssuerRequest for errors.Is.
func readableRequest(csrPEM []byte) (*CertificateRequest, error) {
	cr, err := ParseCertificateRequest(string(csrPEM))
	if err != nil {
		return nil, errors.WithMessage(err, "invalid certificate request")
	}
	return cr, nil
}

// NewPendingIssuer generates the key of an issuer in the provider and its
// certificate request, which must read back (readableRequest). The row is
// Pending with the CSR until ActivatedIssuer sets the certificate signed
// outside the CA. A failure after the key was made discards it (discardKey).
func (k *Keys) NewPendingIssuer(ctx context.Context, req *IssuerRequest) (_ *model.Issuer, err error) {
	err = checkPendingIssuer(req)
	if err != nil {
		return nil, err
	}
	creq := req.certificateRequest()
	keyLabel := req.keyLabel()
	csrPEM, signer, ref, err := k.Generate(ctx, req.Provider, keyLabel, req.KeySpec, creq)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			discardKey(ctx, req.Provider, signer, keyLabel)
		}
	}()
	_, err = readableRequest(csrPEM)
	if err != nil {
		return nil, err
	}
	return req.pendingRow(ref, signer.Public(), csrPEM)
}

// ImportRequest describes an issuer imported with an existing certificate
// and key: bring your own CA
type ImportRequest struct {
	// OrgID is the owning org; required
	OrgID xdb.ID
	// ProjectID is the owning project; zero is the org scope
	ProjectID xdb.ID
	// Label of the issuer, unique in its scope
	Label string
	// Type of the authority
	Type pb.AuthorityType_Enum
	// Certificate is the PEM encoded issuer certificate
	Certificate string
	// Intermediates are the PEM encoded intermediate CA certificates
	Intermediates string
	// Root is the PEM encoded root; empty for a self-signed certificate
	Root string
	// KeyURI references the key in a crypto provider; the label of the key of
	// an org there starts with the one of its scope (KeyLabel)
	KeyURI string
	// KeyPEM is the PEM encoded key, stored wrapped
	KeyPEM string
	// Provider is the key provider of the org that has the key of KeyURI
	// (Keys.Provider); nil is a provider of the deployment, which KeyURI
	// names
	Provider *KeyProvider
	// Config provides the runtime settings of the issuer
	Config *pb.IssuerConfig
}

// ImportIssuer verifies the certificate chain and the key of an imported
// issuer and returns its Active row; the chain and root columns hold the
// verified chain. An org imports a provider key of its own scope only, from
// a key provider that admits it and takes the authority type
// (ErrKeyNotInScope). The subject key identifier of the certificate becomes
// the key identifier of the issuer, of which the deployment has one: it
// must be derived from the key (KeyIDDerived), so that a certificate does
// not take the identifier of the key of another CA.
func (k *Keys) ImportIssuer(ctx context.Context, req *ImportRequest) (*model.Issuer, error) {
	if req == nil {
		return nil, errors.New("import request is required")
	}
	if req.OrgID.IsZero() {
		return nil, errors.New(orgRequiredMsg)
	}
	if req.Label == "" {
		return nil, errors.New("label is required")
	}
	if req.Type == pb.AuthorityType_Unknown {
		return nil, errors.New("type is required")
	}
	crt, err := certutil.ParseFromPEM([]byte(req.Certificate))
	if err != nil {
		return nil, errors.WithMessage(err, "invalid certificate")
	}
	if !crt.IsCA {
		return nil, errors.New("certificate is not a CA certificate")
	}
	if req.Type == pb.AuthorityType_Root && !IsSelfSigned(crt) {
		return nil, errors.New("a Root issuer certificate is self-signed")
	}
	if !KeyIDDerived(crt) {
		return nil, errors.New(keyIDNotDerivedMsg)
	}
	err = CheckOCSPSigner(req.Config)
	if err != nil {
		return nil, err
	}
	signer, ref, err := k.importKey(ctx, req.Provider, req.KeyURI, []byte(req.KeyPEM), KeyLabel(req.OrgID, req.ProjectID, req.Label), crt.PublicKey, &keyScope{
		orgID:     req.OrgID,
		projectID: req.ProjectID,
		typ:       req.Type,
	})
	if err != nil {
		return nil, err
	}
	m := &model.Issuer{
		OrgID:     req.OrgID,
		ProjectID: req.ProjectID,
		Label:     req.Label,
		Type:      req.Type,
		Status:    pb.IssuerStatus_Active,
	}
	ref.Apply(m)
	err = m.SetConfig(req.Config)
	if err != nil {
		return nil, err
	}
	err = setVerifiedCertificate(m, req.Config, crt, req.Intermediates, req.Root, signer)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// ActivatedIssuer returns the copy of a Pending row with the certificate
// signed outside the CA, after verifying that the certificate is for the
// key of the issuer, that its subject key identifier is derived from that
// key (as ImportIssuer requires) and that its chain verifies; the DB
// activates the row. A key that does not load is ErrKeyUnavailable.
func (k *Keys) ActivatedIssuer(ctx context.Context, row *model.Issuer, certPEM, intermediates, rootPEM string) (*model.Issuer, error) {
	if row == nil || row.Status != pb.IssuerStatus_Pending {
		return nil, errors.New("issuer is not pending")
	}
	crt, err := certutil.ParseFromPEM([]byte(certPEM))
	if err != nil {
		return nil, errors.WithMessage(err, "invalid certificate")
	}
	if !crt.IsCA {
		return nil, errors.New("certificate is not a CA certificate")
	}
	if !KeyIDDerived(crt) {
		return nil, errors.New(keyIDNotDerivedMsg)
	}
	signer, err := k.Signer(ctx, row)
	if err != nil {
		return nil, &keyError{cause: err}
	}
	if !PublicKeysEqual(signer.Public(), crt.PublicKey) {
		return nil, errors.New("certificate does not match the key of the issuer")
	}
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	err = CheckOCSPSigner(cfg)
	if err != nil {
		return nil, err
	}
	m := *row
	err = setVerifiedCertificate(&m, cfg, crt, intermediates, rootPEM, signer)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// IsSelfSigned reports whether the certificate is its own issuer: a CA
// certificate whose signature its own key verifies
func IsSelfSigned(crt *x509.Certificate) bool {
	return crt.IsCA &&
		bytes.Equal(crt.RawIssuer, crt.RawSubject) &&
		crt.CheckSignatureFrom(crt) == nil
}

// setVerifiedCertificate verifies the chain of the certificate the way the
// registry builds the issuer, and sets the certificate columns of the row
// with the chain and the root the verification found; a self-signed
// certificate is its own root. The OCSP settings are not checked here: the
// registry resolves the delegated OCSP profile when it builds the issuer
// (CheckOCSPSigner is the check of the caller).
//
// The root is the one the caller names, and the verification of a chain
// takes its root as given: it checks the name and the key of the root, not
// its signature. So the root must sign itself (ErrRootNotSelfSigned), which
// only the holder of its key can make it do: a certificate that someone
// else wrote with the name and the public key of a CA does not pass as the
// root, and cannot become what the deployment stores and serves for that
// CA (UpstreamIssuers).
func setVerifiedCertificate(m *model.Issuer, cfg *pb.IssuerConfig, crt *x509.Certificate, intermediates, rootPEM string, signer crypto.Signer) error {
	certPEM, err := certutil.EncodeToPEMString(false, crt)
	if err != nil {
		return errors.WithMessage(err, "unable to encode certificate")
	}
	acfg, err := pbconv.IssuerConfigFromPb(m.Label, cfg)
	if err != nil {
		return err
	}
	acfg.AIA.OcspURL = ""
	acfg.AIA.DelegatedOCSPProfile = ""
	issuer, err := createIssuer(acfg, []byte(certPEM), []byte(intermediates), []byte(rootPEM), signer)
	if err != nil {
		return errors.WithMessage(err, "invalid certificate chain")
	}
	bundle := issuer.Bundle()
	root := certPEM
	if !IsSelfSigned(crt) {
		if bundle.RootCert == nil {
			return errors.New("invalid certificate chain: no trust root")
		}
		if !IsSelfSigned(bundle.RootCert) {
			return errors.WithStack(ErrRootNotSelfSigned)
		}
		root, err = certutil.EncodeToPEMString(false, bundle.RootCert)
		if err != nil {
			return errors.WithMessage(err, "unable to encode root certificate")
		}
	}
	m.SetCertificate(crt, certPEM, bundle.CACertsPEM, root)
	return nil
}
