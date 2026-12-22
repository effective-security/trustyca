package ca

import (
	"crypto/x509"
	"maps"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
)

// RevocableStatuses are the lifecycle statuses of the issuers whose
// revocation by the CA above them is for their org to act on: the Active
// ones, which still sign, and the External ones, which are upstream CAs
// themselves. An Archived or Destroyed issuer is out of use already.
var RevocableStatuses = []pb.IssuerStatus_Enum{
	pb.IssuerStatus_Active,
	pb.IssuerStatus_External,
}

// RevokedIssuer is an issuer of the deployment whose certificate the CRL of
// the CA above it lists
type RevokedIssuer struct {
	// Issuer is the row of the issuer
	Issuer *model.SignedIssuer
	// RevokedAt is the time of the revocation, as the CRL has it
	RevokedAt time.Time
	// Reason is the reason of the revocation, as the CRL has it
	Reason pb.ReasonCode_Enum
}

// Revocations are the entries of a verified CRL of an upstream CA, to find
// the issuers of the deployment that it revokes:
//
//	revocations, err := NewRevocations(upstream, crl)
//	// list the rows by revocations.Serials(), a page at a time
//	revoked, err := revocations.Issuers(page.Rows)
type Revocations struct {
	ca      *x509.Certificate
	entries map[string]*x509.RevocationListEntry
}

// NewRevocations returns the entries of the CRL, which UpstreamCrl verified
// for the upstream CA
func NewRevocations(upstream *model.Issuer, crl *x509.RevocationList) (*Revocations, error) {
	ca, err := issuerCertificate(upstream.ID, upstream.Pem)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]*x509.RevocationListEntry, len(crl.RevokedCertificateEntries))
	for i := range crl.RevokedCertificateEntries {
		entry := &crl.RevokedCertificateEntries[i]
		entries[entry.SerialNumber.String()] = entry
	}
	return &Revocations{
		ca:      ca,
		entries: entries,
	}, nil
}

// Serials returns the serial numbers of the entries, as the rows of issuers
// have them, in a stable order
func (r *Revocations) Serials() []string {
	return slices.Sorted(maps.Keys(r.entries))
}

// Issuers returns the issuers among the rows that the CRL revokes. A row
// counts when the upstream CA signed its certificate, not when it only names
// it. A row that does not parse is left out and is in the error, which comes
// with the issuers that were found.
func (r *Revocations) Issuers(rows []*model.SignedIssuer) ([]*RevokedIssuer, error) {
	var res []*RevokedIssuer
	var failed error
	for _, row := range rows {
		crt, err := issuerCertificate(row.ID, row.Pem)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		entry, ok := r.entries[crt.SerialNumber.String()]
		if !ok || crt.CheckSignatureFrom(r.ca) != nil {
			continue
		}
		res = append(res, &RevokedIssuer{
			Issuer:    row,
			RevokedAt: entry.RevocationTime.UTC(),
			Reason:    pb.ReasonCode_Enum(entry.ReasonCode),
		})
	}
	return res, failed
}

// issuerCertificate parses the certificate of an issuer row
func issuerCertificate(id xdb.ID, certPEM string) (*x509.Certificate, error) {
	crt, err := certutil.ParseFromPEM([]byte(certPEM))
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid certificate of issuer %s", id.String())
	}
	return crt, nil
}
