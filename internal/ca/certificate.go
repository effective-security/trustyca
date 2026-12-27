package ca

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"maps"
	"math/big"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
)

const (
	// validityPrecision is the precision of the validity of a certificate:
	// its encoding keeps whole seconds and drops the rest (RFC 5280 section
	// 4.1.2.5)
	validityPrecision = time.Second
	// What a call that misses an argument is refused with
	noSigningIssuerMsg      = "signing issuer is required"
	noCertificateRecordMsg  = "certificate record is required"
	noCertificateMsg        = "certificate is required"
	noCheckedCertificateMsg = "checked certificate is required"
	// otherProfileMsg refuses a request that names another profile than the
	// one of its resolution
	otherProfileMsg = "request names a profile other than the resolved one"
	// hexValuePrefix starts the value of an extension that is written in
	// hex (csr.X509Extension.Value)
	hexValuePrefix = "hex:"
)

// CertificateRecord is what the record of a certificate has that the
// certificate does not: its scope, the label of its profile, and the label
// and the metadata the client gives it. With a certificate it makes the row
// db.CaDb.RegisterCertificate stores (Row), and the same row for a
// certificate that is not signed yet, which is checked before the issuer
// signs (PreviewRow).
type CertificateRecord struct {
	// OrgID is the owning org; required
	OrgID xdb.ID
	// ProjectID is the owning project; zero is the org scope
	ProjectID xdb.ID
	// Profile is the label of the profile, as the caller names it
	Profile string
	// Label is given by the client for search and display
	Label string
	// Metadata is given by the client
	Metadata xdb.Metadata
}

// Row returns the row of a certificate of the issuer with its PEM: the one
// that is stored for a signed certificate, and the one PreviewRow checks
// for a certificate that is not signed yet. Nothing else builds the row of
// a certificate that is signed here, so what is checked is what is stored.
// The row has metadata of its own: a change of it is no change of the
// record, and a change of the record none of the row. A record, an issuer
// or a certificate that is missing is an error.
func (r *CertificateRecord) Row(issuer *authority.Issuer, crt *x509.Certificate, pem string) (*model.Certificate, error) {
	switch {
	case r == nil:
		return nil, errors.New(noCertificateRecordMsg)
	case issuer == nil:
		return nil, errors.New(noSigningIssuerMsg)
	case crt == nil:
		return nil, errors.New(noCertificateMsg)
	}
	return model.NewCertificate(crt, r.OrgID, r.ProjectID, r.Profile, pem, issuer.PEM(), r.Label, nil, maps.Clone(r.Metadata)), nil
}

// PreviewRow returns the row of a certificate the issuer has not signed yet
// (authority.Issuer.Preview), checked as the DB checks a row before it
// stores it (model.Certificate.Validate, which db.CaDb.RegisterCertificate
// runs): a subject the row does not hold, as one that is empty, too long or
// has a NUL character, a label or metadata with one, a validity that is
// empty once it is encoded, and any other column that the model refuses.
// The certificate has the subject, the names, the extensions and the
// validity of the signed one when the issuer signs the validity of the
// preview (CheckedCertificate.Sign, SubordinateRequest.Pinned), so the row
// differs from the stored one only in what a signature makes anew: the
// serial number, the digest and the PEM. What refuses the row is of the
// request: ErrInvalidIssuerRequest for errors.Is, with the message of the
// validation, which names the column and not its value. A record, an issuer
// or a certificate that is missing is an error that is not of the request.
func (r *CertificateRecord) PreviewRow(issuer *authority.Issuer, crt *x509.Certificate) (*model.Certificate, error) {
	if crt == nil {
		return nil, errors.New(noCertificateMsg)
	}
	pem, err := certutil.EncodeToPEMString(false, crt)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode certificate")
	}
	m, err := r.Row(issuer, crt, pem)
	if err != nil {
		return nil, err
	}
	err = m.Validate()
	if err != nil {
		return nil, &issuerRequestError{cause: errors.WithStack(err)}
	}
	return m, nil
}

// CheckedCertificate is a request of a certificate that PreviewCertificate
// checked: the row of the certificate the issuer would sign, and what signs
// that certificate and no other (Sign). It is made by PreviewCertificate
// only, so no certificate is signed here without a record whose row was
// checked. It holds the record and the request as they were checked, in
// copies of its own (ownRequest, ownRecord): what the caller does with its
// record, with its request or with Row after the check changes neither the
// certificate that is signed nor its row.
type CheckedCertificate struct {
	// Row is the row of the certificate, built without a signature: the
	// stored one has another serial number, digest and PEM, and is the same
	// in the rest. It is the caller's: Sign does not read it.
	Row *model.Certificate

	issuer *authority.Issuer
	// rec is the record that was checked
	rec CertificateRecord
	// req is the request that was checked, with the validity of the preview
	req csr.SignRequest
}

// ownRecord returns the record with metadata that no caller holds
func ownRecord(rec *CertificateRecord) CertificateRecord {
	own := *rec
	own.Metadata = maps.Clone(rec.Metadata)
	return own
}

// ownRequest returns the request of a certificate with nothing that its
// caller holds, for a check and a signature that happen at two times: the
// names, the subject with its names, the serial number and the extensions
// with their identifiers are copied; the request, the profile and the
// bounds are values. The typed content of an extension is a value of the
// caller that has no copy, so it is encoded here, once, and the extension
// keeps the encoding (csr.X509Extension.GetValue gives the issuer the same
// bytes for both forms). A content that does not encode refuses the
// request, also for an extension that the profile would leave out.
func ownRequest(req csr.SignRequest) (csr.SignRequest, error) {
	req.SAN = slices.Clone(req.SAN)
	if req.Subject != nil {
		subject := *req.Subject
		subject.Names = slices.Clone(subject.Names)
		req.Subject = &subject
	}
	if req.SerialNumber != nil {
		req.SerialNumber = new(big.Int).Set(req.SerialNumber)
	}
	if req.Extensions == nil {
		return req, nil
	}
	extensions := make([]csr.X509Extension, len(req.Extensions))
	for i, ext := range req.Extensions {
		ext.ID = slices.Clone(ext.ID)
		if ext.Content != nil {
			der, err := ext.GetValue()
			if err != nil {
				return req, &issuerRequestError{cause: errors.WithStack(err)}
			}
			ext.Value = hexValuePrefix + hex.EncodeToString(der)
			ext.Content = nil
		}
		extensions[i] = ext
	}
	req.Extensions = extensions
	return req, nil
}

// PreviewCertificate checks the request of a certificate before its
// signature and returns the row CheckedCertificate.Sign would return for it,
// without a signature: the issuer builds the certificate it would sign with
// the profile of the resolution (authority.Issuer.Preview, which runs the
// code of the signature up to the key), and its row is checked as the DB
// checks it (PreviewRow). The key of the issuer is not used, no key is made
// and nothing is read: the public key is the one of the request. A request
// the issuer or the row refuses is refused here, before a certificate
// exists that would not be stored. An error the request causes is
// csr.ErrInvalidRequest, as when it is signed, or ErrInvalidIssuerRequest
// for errors.Is; a resolution without its issuer and a record that is
// missing are errors that are not of the request, and so is a request that
// names another profile than the one of the resolution: an issuer in memory
// has every profile that was resolved for it, so the request would be
// signed with a profile that the record does not name.
//
// The validity of the preview is the one that is signed (pinnedValidity):
// the issuer computes a validity from the time of each call, so a signature
// that computed its own could have another one than the row that was
// checked, and one that is empty once it is encoded.
//
// The record and the request are copied before they are checked
// (ownRecord, ownRequest), and the copies are what is checked and what
// Sign signs and records: the map, the slices and the subject the caller
// gave stay the caller's, and so does the row that is returned.
func PreviewCertificate(res *Resolution, rec *CertificateRecord, req csr.SignRequest) (*CheckedCertificate, error) {
	if res == nil || res.Issuer == nil {
		return nil, errors.New(noSigningIssuerMsg)
	}
	if rec == nil {
		return nil, errors.New(noCertificateRecordMsg)
	}
	if req.Profile != res.ProfileName {
		return nil, errors.New(otherProfileMsg)
	}
	checked := &CheckedCertificate{
		issuer: res.Issuer,
		rec:    ownRecord(rec),
	}
	var err error
	checked.req, err = ownRequest(req)
	if err != nil {
		return nil, err
	}
	crt, err := checked.issuer.Preview(checked.req)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	checked.Row, err = checked.rec.PreviewRow(checked.issuer, crt)
	if err != nil {
		return nil, err
	}
	checked.req.NotBefore, checked.req.NotAfter = pinnedValidity(checked.req.NotBefore, crt)
	return checked, nil
}

// Sign signs the certificate of the checked request with the issuer and the
// profile it was checked with, and returns its row, which the caller
// stores: the row that was checked, with the serial number, the digest and
// the PEM of the signed certificate. It reads the copies the check made
// and not Row, which the caller may have changed. The validity is the one
// of the preview, so the issuer refuses a signature that starts more than
// half a minute after it, with the words of a NotBefore that is too early:
// the caller checks the request again. An error the request causes is
// csr.ErrInvalidRequest for errors.Is; a value that PreviewCertificate did
// not return is an error and signs nothing.
func (c *CheckedCertificate) Sign(ctx context.Context) (*model.Certificate, error) {
	if c == nil || c.issuer == nil {
		return nil, errors.New(noCheckedCertificateMsg)
	}
	crt, crtPEM, err := c.issuer.Sign(ctx, c.req)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return c.rec.Row(c.issuer, crt, string(crtPEM))
}

// pinnedValidity returns the bounds a request gives the issuer to sign the
// validity of the certificate a preview built for it, where requested is
// the NotBefore the request had. The issuer computes the validity from the
// time of the call: a NotBefore that is not requested is the minute of the
// call less the backdate of the profile, so a preview and a signature on
// two sides of a minute would not have the same one.
//
// The NotAfter is the one of the preview. A NotBefore that was requested is
// kept: the preview encoded it. One that was not is the last instant of the
// second of the preview: the issuer refuses a NotBefore that is earlier
// than the one it computes, which has a part of a second when the backdate
// of the profile has one, and the certificate keeps the second.
func pinnedValidity(requested time.Time, preview *x509.Certificate) (notBefore, notAfter time.Time) {
	notBefore = requested
	if notBefore.IsZero() {
		notBefore = preview.NotBefore.Add(validityPrecision - time.Nanosecond)
	}
	return notBefore, preview.NotAfter
}
