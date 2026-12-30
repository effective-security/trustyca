package ca

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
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
	noProfileMsg    = "profile of the resolution is required"
	// uriNameTag is the tag of a URI in the subject alternative names
	// (GeneralName, RFC 5280 section 4.2.1.6)
	uriNameTag = 6
)

// commonNameOID is the type of a common name in a subject (RFC 5280 appendix
// A.1)
var commonNameOID = asn1.ObjectIdentifier{2, 5, 4, 3}

// ownedExtensions are the extensions the CA writes in a certificate itself,
// from the profile, from the names of the request and from the settings of the
// issuer. The authority takes the one of a request in their place.
var ownedExtensions = []asn1.ObjectIdentifier{
	oid.ExtensionKeyUsage,
	oid.ExtensionExtendedKeyUsage,
	oid.ExtensionSubjectAltName,
	oid.ExtensionCertificatePolicies,
	oid.ExtensionAuthorityInfoAccess,
	oid.ExtensionCRLDistributionPoints,
	oid.OCSPNoCheck,
}

// checkRequestExtensions refuses an extension of a request that the CA writes
// itself (ownedExtensions) unless the profile lists it. The authority takes
// every extension of a request with a profile that lists none, since its
// caller is a trusted RA; the caller here is a member or an API key of the org,
// and the profile is what limits it. Any other extension is left to the
// authority. The basic constraints and the key identifiers are of no request
// (pbconv.ExtensionsFromPb).
//
// It returns the extensions that the authority takes: an issuer with
// OmitDisabledExtensions drops the ones that are not allowed, as the authority
// does with a list, instead of the refusal.
func checkRequestExtensions(res *Resolution, extensions []csr.X509Extension) ([]csr.X509Extension, error) {
	if len(res.Profile.AllowedExtensions) > 0 {
		// the authority checks the list
		return extensions, nil
	}
	owned := func(ext csr.X509Extension) bool {
		return slices.ContainsFunc(ownedExtensions, asn1.ObjectIdentifier(ext.ID).Equal)
	}
	i := slices.IndexFunc(extensions, owned)
	if i < 0 {
		return extensions, nil
	}
	if res.Row != nil {
		cfg, err := res.Row.GetConfig()
		if err != nil {
			return nil, err
		}
		if cfg.OmitDisabledExtensions {
			// a copy: the extensions are of the caller
			return slices.DeleteFunc(slices.Clone(extensions), owned), nil
		}
	}
	return nil, invalidIssuerRequest("extension %s is not allowed: the profile has to list it in its allowed extensions", extensions[i].ID.String())
}

// checkNamePatterns checks the names of a certificate that is not signed yet
// against the patterns of its profile. The authority checks the ones of the
// certificate request only, before it puts the names of the caller, or a raw
// extension with names, in their place, and of the common names of the subject
// the last one only, which is the one crypto/x509 names. The refusal has the kind and the place
// of the name and not its value, which may hold a secret and is logged.
func checkNamePatterns(profile *authority.CertProfile, crt *x509.Certificate) error {
	var uris []string
	if profile.AllowedURIRegex != nil {
		var err error
		uris, err = encodedURIs(crt)
		if err != nil {
			return err
		}
	}
	for _, names := range []struct {
		kind    string
		pattern *regexp.Regexp
		values  []string
	}{
		{kind: "common name", pattern: profile.AllowedNamesRegex, values: commonNames(crt)},
		{kind: "DNS name", pattern: profile.AllowedDNSRegex, values: crt.DNSNames},
		{kind: "email", pattern: profile.AllowedEmailRegex, values: crt.EmailAddresses},
		{kind: "URI", pattern: profile.AllowedURIRegex, values: uris},
	} {
		if names.pattern == nil {
			continue
		}
		for i, value := range names.values {
			if !names.pattern.MatchString(value) {
				return invalidIssuerRequest("%s %d does not match the allowed pattern of the profile", names.kind, i+1)
			}
		}
	}
	return nil
}

// commonNames returns every common name of the subject of the certificate
func commonNames(crt *x509.Certificate) []string {
	var names []string
	for _, attr := range crt.Subject.Names {
		if attr.Type.Equal(commonNameOID) {
			names = append(names, fmt.Sprint(attr.Value))
		}
	}
	return names
}

// encodedURIs returns the URIs of the subject alternative names as the
// certificate has them. The ones that crypto/x509 parsed may read otherwise:
// url.URL writes the scheme in lower case and drops an empty fragment.
func encodedURIs(crt *x509.Certificate) ([]string, error) {
	raw := certutil.FindExtensionValue(crt.Extensions, oid.ExtensionSubjectAltName)
	if raw == nil {
		return nil, nil
	}
	var names []asn1.RawValue
	_, err := asn1.Unmarshal(raw, &names)
	if err != nil {
		return nil, invalidIssuerRequest("invalid subject alternative names")
	}
	var uris []string
	for _, name := range names {
		if name.Class == asn1.ClassContextSpecific && name.Tag == uriNameTag {
			uris = append(uris, string(name.Bytes))
		}
	}
	return uris, nil
}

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
// validity of the signed one when the issuer signs the preview itself
// (CheckedCertificate.Sign) or its validity (SubordinateRequest.Pinned), so
// the row differs from the stored one only in what a signature makes anew:
// the digest and the PEM, and for a subordinate CA the serial number. What
// refuses the row is of the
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

// CheckedCertificate is a certificate that PreviewCertificate built and
// checked: its row, and what signs that certificate and no other (Sign). It is
// made by PreviewCertificate only, so no certificate is signed here without a
// record whose row was checked. The issuer keeps nothing of the request
// (authority.Issuer.Prepare), and the record is a copy (ownRecord): what the
// caller does with its record, with its request or with Row after the check
// changes neither the certificate that is signed nor its row.
type CheckedCertificate struct {
	// Row is the row of the certificate, built without a signature: the
	// stored one has another digest and PEM, and is the same in the rest,
	// with the serial number. It is the caller's: Sign does not read it.
	Row *model.Certificate

	issuer *authority.Issuer
	// rec is the record that was checked
	rec CertificateRecord
	// prepared is the certificate that was checked
	prepared *authority.PreparedCertificate
}

// ownRecord returns the record with metadata that no caller holds
func ownRecord(rec *CertificateRecord) CertificateRecord {
	own := *rec
	own.Metadata = maps.Clone(rec.Metadata)
	return own
}

// PreviewCertificate checks the request of a certificate before its
// signature and returns the row CheckedCertificate.Sign would return for it,
// without a signature: the issuer builds the certificate it would sign with
// the profile of the resolution (authority.Issuer.Prepare, which runs the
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
// The limits of the profile hold for what the caller gives as for the
// certificate request: its names match the patterns (checkNamePatterns), and an
// extension that the CA writes itself is taken only when the profile lists it,
// and otherwise refused, or dropped when the issuer omits what is not allowed
// (checkRequestExtensions).
//
// The certificate that is checked is the one that is signed, with its serial
// number and its validity: the request is parsed and its signature is
// verified once, here.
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
	if res.Profile == nil {
		return nil, errors.New(noProfileMsg)
	}
	extensions, err := checkRequestExtensions(res, req.Extensions)
	if err != nil {
		return nil, err
	}
	req.Extensions = extensions
	checked := &CheckedCertificate{
		issuer: res.Issuer,
		rec:    ownRecord(rec),
	}
	checked.prepared, err = checked.issuer.Prepare(req)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	err = checkNamePatterns(res.Profile, checked.prepared.Certificate())
	if err != nil {
		return nil, err
	}
	checked.Row, err = checked.rec.PreviewRow(checked.issuer, checked.prepared.Certificate())
	if err != nil {
		return nil, err
	}
	return checked, nil
}

// Sign signs the certificate that was checked and returns its row, which the
// caller stores: the row that was checked, with the digest and the PEM of the
// signed certificate. It does not read Row, which the caller may have changed.
//
// It succeeds once: another call is refused with authority.ErrPreparedSigned,
// since it would sign a second certificate with the serial number. One that is
// called more than authority.MaxPreparedAge after the check is refused with
// authority.ErrPreparedExpired: the caller checks the request again. Neither is
// an error of the request, and a value that PreviewCertificate did not return
// is an error too, and signs nothing.
func (c *CheckedCertificate) Sign(ctx context.Context) (*model.Certificate, error) {
	if c == nil || c.issuer == nil {
		return nil, errors.New(noCheckedCertificateMsg)
	}
	crt, crtPEM, err := c.prepared.Sign(ctx)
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
