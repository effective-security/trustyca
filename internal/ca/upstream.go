package ca

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
)

const (
	// UpstreamCrlRenewal is how long before the next update of the CRL of
	// an upstream CA the summary reports it as due, unless the settings of
	// its row say otherwise: a new one comes from another tier, as a file,
	// so the people who carry it need more notice than a task does
	UpstreamCrlRenewal = "720h"

	// UpstreamLabelPrefix starts the label of the row of an upstream CA,
	// which ends with the first upstreamLabelKeyLen characters of its key
	// identifier. The prefix is reserved: an org gives it to no issuer of
	// its own, so that the row of an upstream CA finds its label free.
	UpstreamLabelPrefix = "upstream-"
	upstreamLabelKeyLen = 16

	// MaxCrlSize bounds the PEM of an imported CRL: the CRL of a CA that
	// signs CAs has a few entries
	MaxCrlSize = 2 << 20

	// crlClockSkew is how far in the future an imported CRL may say it was
	// issued: the clock of the tier that signed it is another clock
	crlClockSkew = 5 * time.Minute

	// keyIDLen is the length of a key identifier that is a truncated hash
	// (RFC 7093 section 2)
	keyIDLen = 20

	// MaxKeyIDLen is the longest key identifier, in bytes, an issuer row
	// keeps: the SKID and IKID columns hold its hex form
	MaxKeyIDLen = sha256.Size
)

// The extensions of a CRL and of its entries the import reads or refuses
// (RFC 5280 sections 5.2 and 5.3)
var (
	oidCrlNumber              = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidCrlReason              = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidInvalidityDate         = asn1.ObjectIdentifier{2, 5, 29, 24}
	oidDeltaCrlIndicator      = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPt  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer      = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidAuthorityKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 35}
)

// UpstreamIssuers returns the External rows of the CAs above an issuer, as
// its verified chain and root name them: the upstream CAs of its org, whose
// keys may be in another deployment or in none. The rows are org-wide, with
// a label made of the key identifier, the chain above them and no key; the
// DB stores the ones the org lacks and skips a CA whose key an issuer of the
// deployment has (db.RegisterUpstreamIssuers). A self-signed issuer has
// none.
//
// The deployment serves the certificate and the CRL of a CA at addresses
// that name only its key identifier, and one certificate for all the orgs
// under that CA. So a CA is taken only when the holders of the keys vouch
// for its certificate: each certificate of the chain is signed by the key
// of the next one, the chain ends in a root that signs itself, and the
// identifier is derived from the key (KeyIDDerived). A certificate that an
// org wrote with the name and the public key of the CA of another org is
// then not taken, nor one that takes its identifier. The subjects of the
// others are returned in skipped; the deployment answers nothing for them.
func UpstreamIssuers(row *model.Issuer) (rows []*model.Issuer, skipped []string, err error) {
	_, chain, err := issuerChain(row)
	if err != nil {
		return nil, nil, err
	}
	if len(chain) == 0 {
		return nil, nil, nil
	}
	if !IsSelfSigned(chain[len(chain)-1]) {
		// nothing vouches for the top of a chain that does not end in a
		// root that signs itself, so nothing of it is taken
		for _, ca := range chain {
			skipped = append(skipped, ca.Subject.String())
		}
		return nil, skipped, nil
	}
	for i, ca := range chain {
		if !KeyIDDerived(ca) {
			skipped = append(skipped, ca.Subject.String())
			continue
		}
		m, err := upstreamIssuer(row.OrgID, ca, chain[i+1:])
		if err != nil {
			return nil, nil, err
		}
		rows = append(rows, m)
	}
	return rows, skipped, nil
}

// issuerChain returns the certificate of an issuer row and the certificates
// of the CAs above it, in the order of chainAbove; a self-signed issuer has
// none
func issuerChain(row *model.Issuer) (*x509.Certificate, []*x509.Certificate, error) {
	crt, err := certutil.ParseFromPEM([]byte(row.Pem))
	if err != nil {
		return nil, nil, errors.WithMessage(err, "invalid issuer certificate")
	}
	if IsSelfSigned(crt) {
		return crt, nil, nil
	}
	var pool []*x509.Certificate
	for _, text := range []string{row.ChainPem, row.RootPem} {
		if strings.TrimSpace(text) == "" {
			continue
		}
		certs, err := certutil.ParseChainFromPEM([]byte(text))
		if err != nil {
			return nil, nil, errors.WithMessage(err, "invalid issuer chain")
		}
		pool = append(pool, certs...)
	}
	return crt, chainAbove(crt, pool), nil
}

// chainAbove orders the CA certificates of the pool that are above the
// certificate, the one that signed it first and the root last: each one has
// the name and the key identifier the one below names, and its key verifies
// the signature of the one below. A certificate of the pool that is not on
// the way to the root is left out. A CA that changed its key can have a
// certificate with its own name as the issuer that its old key signed: that
// one is not the end of the chain. The last one is a root only when it signs
// itself, which the caller checks.
func chainAbove(crt *x509.Certificate, pool []*x509.Certificate) []*x509.Certificate {
	var chain []*x509.Certificate
	seen := map[string]bool{
		string(crt.Raw): true,
	}
	current := crt
	for {
		var parent *x509.Certificate
		for _, c := range pool {
			if seen[string(c.Raw)] || !c.IsCA || !bytes.Equal(c.RawSubject, current.RawIssuer) {
				continue
			}
			if len(current.AuthorityKeyId) > 0 && len(c.SubjectKeyId) > 0 && !bytes.Equal(current.AuthorityKeyId, c.SubjectKeyId) {
				continue
			}
			if current.CheckSignatureFrom(c) != nil {
				continue
			}
			parent = c
			break
		}
		if parent == nil {
			return chain
		}
		seen[string(parent.Raw)] = true
		chain = append(chain, parent)
		if IsSelfSigned(parent) {
			return chain
		}
		current = parent
	}
}

// upstreamIssuer returns the External row of an upstream CA of the org with
// the certificates above it, the root last
func upstreamIssuer(orgID xdb.ID, ca *x509.Certificate, above []*x509.Certificate) (*model.Issuer, error) {
	certPEM, err := certutil.EncodeToPEMString(false, ca)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode certificate")
	}
	typ := pb.AuthorityType_Intermediate
	chainPEM, rootPEM := "", ""
	switch {
	case IsSelfSigned(ca):
		typ = pb.AuthorityType_Root
		rootPEM = certPEM
	case len(above) > 0:
		last := len(above) - 1
		rootPEM, err = certutil.EncodeToPEMString(false, above[last])
		if err != nil {
			return nil, errors.WithMessage(err, "unable to encode root certificate")
		}
		if last > 0 {
			chainPEM, err = certutil.EncodeToPEMString(false, above[:last]...)
			if err != nil {
				return nil, errors.WithMessage(err, "unable to encode chain")
			}
		}
	}
	m := &model.Issuer{
		OrgID:  orgID,
		Type:   typ,
		Status: pb.IssuerStatus_External,
	}
	m.SetCertificate(ca, certPEM, chainPEM, rootPEM)
	m.Label = UpstreamLabelPrefix + m.Skid[:min(len(m.Skid), upstreamLabelKeyLen)]
	err = m.SetConfig(&pb.IssuerConfig{
		CrlRenewal: UpstreamCrlRenewal,
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// KeyIDDerived reports whether the subject key identifier of a certificate
// is derived from its public key by one of the methods in use: the SHA-1 of
// the key bits (RFC 5280 section 4.2.1.2, the first method), a SHA-2 of
// the key bits truncated to 160 bits, the whole SHA-256, or the same hashes
// of the whole SubjectPublicKeyInfo (RFC 7093 section 2). An identifier
// that is derived from the key cannot be given to another key, which an
// identifier chosen by the one who signs the certificate can. An identifier
// longer than MaxKeyIDLen is not one the deployment keeps, whatever it is
// derived from.
//
// The second method of RFC 5280 section 4.2.1.2, 0100 and the least
// significant 60 bits of the SHA-1, is not taken: the deployment has one
// certificate and one CRL for a key identifier, and 60 bits bind a CA to its
// key far less than the 160 bits or more of the other forms. An upstream CA
// with such an identifier gets no row, and an issuer with one is not
// imported or activated.
func KeyIDDerived(crt *x509.Certificate) bool {
	id := crt.SubjectKeyId
	if len(id) == 0 || len(id) > MaxKeyIDLen {
		return false
	}
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err := asn1.Unmarshal(crt.RawSubjectPublicKeyInfo, &spki)
	if err != nil {
		return false
	}
	for _, data := range [][]byte{spki.SubjectPublicKey.RightAlign(), crt.RawSubjectPublicKeyInfo} {
		s1 := sha1.Sum(data)
		s256 := sha256.Sum256(data)
		s384 := sha512.Sum384(data)
		s512 := sha512.Sum512(data)
		for _, sum := range [][]byte{
			s1[:],
			s256[:],
			s256[:keyIDLen],
			s384[:keyIDLen],
			s512[:keyIDLen],
		} {
			if bytes.Equal(id, sum) {
				return true
			}
		}
	}
	return false
}

// ParseCrl returns the CRL of a PEM text: one "X509 CRL" block and nothing
// after it, of MaxCrlSize at most. The error is ErrInvalidCrl for
// errors.Is and keeps its own message.
func ParseCrl(crlPEM string) (*x509.RevocationList, error) {
	if len(crlPEM) > MaxCrlSize {
		return nil, invalidCrl("the CRL is larger than %d bytes", MaxCrlSize)
	}
	block, rest := pem.Decode([]byte(crlPEM))
	if block == nil || block.Type != CrlPEMType {
		return nil, invalidCrl("the CRL is not a PEM %q block", CrlPEMType)
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, invalidCrl("the PEM has more than one block: a CRL is imported alone")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, invalidCrl("the CRL does not parse: %s", err.Error())
	}
	return crl, nil
}

// CrlIssuerKeyID returns the authority key identifier of a CRL in hex, the
// key identifier of the CA that signed it, or an empty string when the CRL
// has none
func CrlIssuerKeyID(crl *x509.RevocationList) string {
	return hex.EncodeToString(crl.AuthorityKeyId)
}

// UpstreamCrl verifies the CRL an org imports for an upstream CA, against
// the row the org has of that CA and the CRL the deployment serves for it,
// and returns the row to store (db.ImportCrl), which checks the order again
// in its transaction. The CRL must be:
//
//   - signed by the key of the certificate of the upstream CA, which must
//     be valid and allowed to sign CRLs, and named by its key identifier;
//   - a complete CRL: a delta CRL, a CRL of a part of the certificates
//     (issuing distribution point) or of another issuer (indirect), or one
//     with a critical extension this code does not know, is refused, since
//     the deployment serves one CRL at the address the certificates name;
//   - numbered, with a number greater than zero that fits the column;
//   - current: issued before now, with a next update after now;
//   - newer than the stored one: a greater number, issued not before it
//     (ErrCrlNotNewer).
//
// Any other refusal is ErrInvalidCrl for errors.Is and keeps its own
// message.
func UpstreamCrl(issuer *model.Issuer, current *model.Crl, crl *x509.RevocationList, now time.Time) (*model.Crl, error) {
	if issuer.Status != pb.IssuerStatus_External {
		return nil, errors.New("the issuer is not an upstream CA")
	}
	ca, err := certutil.ParseFromPEM([]byte(issuer.Pem))
	if err != nil {
		return nil, errors.WithMessage(err, "invalid issuer certificate")
	}
	if expiredAt(issuer.NotAfter, now) {
		return nil, invalidCrl("the certificate of the upstream CA has expired")
	}
	if !bytes.Equal(crl.AuthorityKeyId, ca.SubjectKeyId) || !bytes.Equal(crl.RawIssuer, ca.RawSubject) {
		return nil, invalidCrl("the CRL is not issued by %s", issuer.Subject)
	}
	err = crl.CheckSignatureFrom(ca)
	if err != nil {
		return nil, invalidCrl("the CRL is not signed by %s: %s", issuer.Subject, err.Error())
	}
	err = checkCompleteCrl(crl)
	if err != nil {
		return nil, err
	}
	if crl.Number == nil {
		return nil, invalidCrl("the CRL has no number")
	}
	if crl.Number.Sign() <= 0 || !crl.Number.IsInt64() {
		return nil, invalidCrl("the CRL number %s is not between 1 and the largest 63 bit number", crl.Number.String())
	}
	number := crl.Number.Int64()
	thisUpdate, nextUpdate := crl.ThisUpdate.UTC(), crl.NextUpdate.UTC()
	switch {
	case crl.NextUpdate.IsZero():
		return nil, invalidCrl("the CRL has no next update")
	case thisUpdate.After(now.Add(crlClockSkew)):
		return nil, invalidCrl("the CRL is issued in the future: %s", thisUpdate.Format(time.RFC3339))
	case !nextUpdate.After(now):
		return nil, invalidCrl("the CRL is past its next update: %s", nextUpdate.Format(time.RFC3339))
	case !nextUpdate.After(thisUpdate):
		return nil, invalidCrl("the next update of the CRL is not after its issue")
	}
	if current != nil {
		if number <= current.CrlNumber {
			return nil, crlNotNewer("its number %d is not greater than %d", number, current.CrlNumber)
		}
		if stored := current.ThisUpdate.UTC(); thisUpdate.Before(stored) {
			return nil, crlNotNewer("it was issued at %s, before the stored one at %s",
				thisUpdate.Format(time.RFC3339), stored.Format(time.RFC3339))
		}
	}
	return &model.Crl{
		OrgID:      issuer.OrgID,
		ProjectID:  issuer.ProjectID,
		IssuerID:   issuer.ID,
		Ikid:       issuer.Skid,
		CrlNumber:  number,
		ThisUpdate: xdb.UTC(thisUpdate),
		NextUpdate: xdb.UTC(nextUpdate),
		Issuer:     issuer.Subject,
		Pem:        string(pem.EncodeToMemory(&pem.Block{Type: CrlPEMType, Bytes: crl.Raw})),
	}, nil
}

// checkCompleteCrl refuses a CRL that does not list every revoked
// certificate of its issuer, or that this code cannot read in full
func checkCompleteCrl(crl *x509.RevocationList) error {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCrlIndicator):
			return invalidCrl("a delta CRL is not imported: the deployment serves complete CRLs")
		case ext.Id.Equal(oidIssuingDistributionPt):
			return invalidCrl("a CRL with an issuing distribution point is not imported: the deployment serves complete CRLs")
		case ext.Id.Equal(oidCrlNumber), ext.Id.Equal(oidAuthorityKeyIdentifier):
		case ext.Critical:
			return invalidCrl("the CRL has a critical extension that is not processed: %s", ext.Id.String())
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		// a delta CRL takes an entry of the complete one back with this
		// reason; a complete CRL leaves the certificate out
		if entry.ReasonCode == int(pb.ReasonCode_RemoveFromCRL) {
			return invalidCrl("a complete CRL has no removal entry: the entry of certificate %s has the reason %s",
				entry.SerialNumber.String(), pb.ReasonCode_RemoveFromCRL.String())
		}
		for _, ext := range entry.Extensions {
			switch {
			case ext.Id.Equal(oidCertificateIssuer):
				return invalidCrl("an indirect CRL is not imported: it lists the certificates of another issuer")
			case ext.Id.Equal(oidCrlReason), ext.Id.Equal(oidInvalidityDate):
			case ext.Critical:
				return invalidCrl("an entry of the CRL has a critical extension that is not processed: %s", ext.Id.String())
			}
		}
	}
	return nil
}
