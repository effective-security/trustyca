package model

import (
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
)

// Validate returns error if the model is not valid.
// A Pending issuer needs its CSR; any other status needs the certificate.
// An External issuer, an upstream CA, is its certificate only: it names no
// key provider and no key.
func (m *Issuer) Validate() error {
	if err := validateTenancy(m.OrgID); err != nil {
		return err
	}
	if err := validateLength("label", m.Label, MaxLenForLabel, true); err != nil {
		return err
	}
	if m.Type == pb.AuthorityType_Unknown {
		return errors.New("invalid issuer type")
	}
	if m.Status == pb.IssuerStatus_Unknown {
		return errors.New("invalid issuer status")
	}
	if err := validateLength("skid", m.Skid, MaxLenForLabel, true); err != nil {
		return err
	}
	if m.Status == pb.IssuerStatus_External {
		if m.KeyProvider != "" || m.KeyID != "" || m.KeyProtected != "" || !m.KeyProviderID.IsZero() {
			return errors.New("invalid key: an upstream CA has no key in the deployment")
		}
		return m.validateCertificate()
	}
	if err := validateLength("key provider", m.KeyProvider, MaxLenForLabel, true); err != nil {
		return err
	}
	if err := validateLength("key ID", m.KeyID, MaxLenForName, true); err != nil {
		return err
	}
	if !m.KeyProviderID.IsZero() && m.KeyProtected != "" {
		return errors.New("invalid key: a key provider of an org keeps the key itself")
	}
	if m.Status == pb.IssuerStatus_Pending {
		if m.CsrPem == "" {
			return errors.New("invalid csr: required for a pending issuer")
		}
		return validateLength("subject", m.Subject, MaxLenForName, true)
	}
	return m.validateCertificate()
}

// validateCertificate checks the certificate columns of an issued issuer
func (m *Issuer) validateCertificate() error {
	if err := validateLength("ikid", m.Ikid, MaxLenForLabel, false); err != nil {
		return err
	}
	if err := validateLength("serial number", m.SerialNumber, MaxLenForLabel, true); err != nil {
		return err
	}
	if err := validateLength("subject", m.Subject, MaxLenForName, true); err != nil {
		return err
	}
	if err := validateLength("issuer", m.Issuer, MaxLenForName, true); err != nil {
		return err
	}
	if len(m.Sha256) != MaxLenForSha256 {
		return errors.New("invalid sha256 length")
	}
	if m.NotBefore.IsZero() || m.NotAfter.IsZero() || !m.NotAfter.UTC().After(m.NotBefore.UTC()) {
		return errors.New("invalid validity period")
	}
	if m.Pem == "" {
		return errors.New("invalid pem: required")
	}
	return nil
}

// SignsCRL says whether a CA with the certificate signs CRLs: the
// certificate has the cRLSign key usage, or no key usage extension, which
// limits nothing. A CA without it publishes no CRL: another party does, as
// the policy administrator of a STIR/SHAKEN authority.
func SignsCRL(crt *x509.Certificate) bool {
	return crt.KeyUsage == 0 || crt.KeyUsage&x509.KeyUsageCRLSign != 0
}

// digestSeparators are the characters people put between the bytes of a
// digest they copy from a screen or a printed sheet
const digestSeparators = ": \t\r\n"

// NormalizeDigest returns a digest in the form the service stores, compares
// and prints: lower case hex without the separators people copy with it
func NormalizeDigest(digest string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if strings.ContainsRune(digestSeparators, r) {
			return -1
		}
		return r
	}, digest))
}

// RequestSha256 returns the SHA-256 of the DER of a PEM encoded certificate
// request in hex: the digest people compare between the tier that makes a
// request and the tier that signs it. It is empty for a text that is not
// PEM, as the empty CSR of an issuer that has its certificate.
func RequestSha256(csrPem string) string {
	block, _ := pem.Decode([]byte(csrPem))
	if block == nil {
		return ""
	}
	return certutil.SHA256Hex(block.Bytes)
}

// SetCertificate sets the certificate columns from the parsed certificate and
// the PEM encodings of the certificate, its intermediates and its root.
// The status is not changed: a Pending issuer is activated by the DB.
func (m *Issuer) SetCertificate(crt *x509.Certificate, pem, chainPem, rootPem string) {
	m.CrlSign = SignsCRL(crt)
	m.Skid = certutil.GetSubjectKeyID(crt)
	m.Ikid = certutil.GetAuthorityKeyID(crt)
	m.SerialNumber = crt.SerialNumber.String()
	m.Subject = crt.Subject.String()
	m.Issuer = crt.Issuer.String()
	m.Sha256 = certutil.SHA256Hex(crt.Raw)
	m.NotBefore = xdb.UTC(crt.NotBefore)
	m.NotAfter = xdb.UTC(crt.NotAfter)
	m.Pem = pem
	m.ChainPem = chainPem
	m.RootPem = rootPem
}

// SetConfig stores the runtime settings; nil clears them
func (m *Issuer) SetConfig(cfg *pb.IssuerConfig) error {
	if cfg == nil {
		m.Config = nil
		return nil
	}
	j, err := MarshalJSONValue(cfg)
	if err != nil {
		return err
	}
	m.Config = j
	return nil
}

// GetConfig returns the runtime settings; an empty column returns an empty
// message, never nil
func (m *Issuer) GetConfig() (*pb.IssuerConfig, error) {
	return issuerConfig(m.ID, m.Config)
}

// issuerConfig decodes the settings of the issuer with the ID
func issuerConfig(id xdb.ID, config JSON) (*pb.IssuerConfig, error) {
	cfg := new(pb.IssuerConfig)
	err := config.Unmarshal(cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid config of issuer %s", id.String())
	}
	return cfg, nil
}

// Pb converts model to proto; the key ID and the protected key material are
// never returned
func (m *Issuer) Pb() (*pb.Issuer, error) {
	cfg, err := m.GetConfig()
	if err != nil {
		return nil, err
	}
	return &pb.Issuer{
		ID:            m.ID.String(),
		OrgID:         m.OrgID.String(),
		ProjectID:     m.ProjectID.String(),
		Label:         m.Label,
		Type:          m.Type,
		Status:        m.Status,
		ParentID:      m.ParentID.String(),
		SKID:          m.Skid,
		IKID:          m.Ikid,
		SerialNumber:  m.SerialNumber,
		Subject:       m.Subject,
		Issuer:        m.Issuer,
		Sha256:        m.Sha256,
		NotBefore:     m.NotBefore.String(),
		NotAfter:      m.NotAfter.String(),
		Certificate:   m.Pem,
		Intermediates: m.ChainPem,
		Root:          m.RootPem,
		Csr:           m.CsrPem,
		CsrSha256:     RequestSha256(m.CsrPem),
		KeyProvider:   m.KeyProvider,
		KeyProviderID: m.KeyProviderID.String(),
		Config:        cfg,
		CrlNumber:     strconv.FormatInt(m.CrlNumber, 10),
		CrlSign:       m.CrlSign,
		CreatedAt:     m.CreatedAt.String(),
		UpdatedAt:     m.UpdatedAt.String(),
	}, nil
}

// NextPage returns the next page of the result
func (v *IssuerResult) NextPage() *pb.NextPage {
	return nextPage(v.HasNextPage, v.Cursor)
}

// Pb converts model to proto
func (v *IssuerResult) Pb() (*pb.IssuersResponse, error) {
	res := &pb.IssuersResponse{
		Issuers:  make([]*pb.Issuer, len(v.Rows)),
		NextPage: v.NextPage(),
	}
	for i, r := range v.Rows {
		issuer, err := r.Pb()
		if err != nil {
			return nil, err
		}
		res.Issuers[i] = issuer
	}
	return res, nil
}
