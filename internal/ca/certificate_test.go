package ca_test

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Labels and texts of the tests of the record of a certificate
const (
	// peerNoSubject is a profile that takes the names of a request without
	// its subject
	peerNoSubject = "peer-nosubject"
	// peerOwn is a profile that takes two more extensions of a request:
	// ownExtension, which no package knows, and the TN authorization list,
	// which has a type
	peerOwn      = "peer-own"
	ownExtension = "1.3.6.1.4.1.55555.1.1"
	// noSubjectRow is the refusal of the row of a certificate without a
	// subject
	noSubjectRow = "invalid subject: required: a certificate without a subject, with its names in the SAN only, is not supported"
	// notStoredText ends the refusal of a value that the database does not
	// store
	notStoredText = ": a NUL character or bytes that are not UTF-8"
	// unknownProfile is the name of no profile of the issuer
	unknownProfile = "none"
	// noValidityRow is the refusal of the row of a certificate whose
	// validity is empty
	noValidityRow = "invalid validity period"
	// What a call without one of its arguments is refused with
	noSigningIssuer      = "signing issuer is required"
	noCertificateRecord  = "certificate record is required"
	noCertificate        = "certificate is required"
	noCheckedCertificate = "checked certificate is required"
	// otherProfile is the refusal of a request that names another profile
	// than the one of its resolution
	otherProfile = "request names a profile other than the resolved one"
	// serialDigits is the length of the longest serial number in decimal:
	// one of 20 bytes without its first bit
	serialDigits = 48
)

// peerCSR returns a certificate request of the template, of a new key
func peerCSR(t testing.TB, tmpl *x509.CertificateRequest) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return requestOf(t, key, tmpl)
}

// TestPreviewCertificate compares the row of a certificate that is not
// signed with the row of the certificate the issuer signs for the same
// request: they differ only in what a signature makes anew, the digest and
// the PEM, so the check of the first is the check of the second. The
// certificate is signed once.
func TestPreviewCertificate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID, projectID := xdb.NewID(1), xdb.NewID(7)
	h := f.org(orgID)
	res := f.signer(h.issuer, peerProfile)
	rec := &ca.CertificateRecord{
		OrgID:     orgID,
		ProjectID: projectID,
		Profile:   peerProfile,
		Label:     "edge-1",
		Metadata: xdb.Metadata{
			"requester": "ci",
		},
	}
	req := csr.SignRequest{
		Request: peerCSR(t, &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName:   "peer.example.com",
				Organization: []string{"Example"},
			},
			DNSNames: []string{"csr.example.com"},
		}),
		Profile: res.ProfileName,
		SAN:     []string{"peer.example.com", "10.1.2.3"},
	}

	given := *rec
	checked, err := ca.PreviewCertificate(res, &given, req)
	require.NoError(t, err)
	preview := checked.Row
	// the record that was checked is the one that is stored
	given.Label = "another"
	signed, err := checked.Sign(t.Context())
	require.NoError(t, err)
	require.NoError(t, signed.Validate())

	// what the signature makes anew
	assert.NotEqual(t, signed.Sha256, preview.Sha256)
	assert.NotEqual(t, signed.Pem, preview.Pem)
	assert.LessOrEqual(t, len(signed.SerialNumber), serialDigits)
	assert.Len(t, preview.Sha256, model.MaxLenForSha256)

	// and the rest of the row, which is the same: the serial number and the
	// validity too, which the issuer signs as they were checked
	same := *preview
	same.Sha256, same.Pem = signed.Sha256, signed.Pem
	same.CreatedAt = signed.CreatedAt
	assert.Equal(t, signed, &same)
	assert.Equal(t, preview.NotBefore, signed.NotBefore)
	assert.Equal(t, preview.NotAfter, signed.NotAfter)
	assert.Equal(t, "CN=peer.example.com,O=Example", signed.Subject)
	assert.Equal(t, h.issuer.Skid, signed.Ikid)
	assert.Equal(t, res.Issuer.PEM(), signed.IssuersPem)
	assert.Equal(t, pb.CertificateStatus_Active, signed.Status)
	assert.Equal(t, orgID, signed.OrgID)
	assert.Equal(t, projectID, signed.ProjectID)
	assert.Equal(t, peerProfile, signed.Profile)
	assert.Equal(t, "edge-1", signed.Label)
	assert.Equal(t, xdb.Metadata{"requester": "ci"}, signed.Metadata)

	// the certificates: the same names and extensions, one without a
	// signature
	unsigned, err := certutil.ParseFromPEM([]byte(preview.Pem))
	require.NoError(t, err)
	crt, err := certutil.ParseFromPEM([]byte(signed.Pem))
	require.NoError(t, err)
	assert.Empty(t, unsigned.Signature)
	assert.NotEmpty(t, crt.Signature)
	assert.Equal(t, crt.RawTBSCertificate, unsigned.RawTBSCertificate)
	assert.Equal(t, certutil.SHA256Hex(crt.Raw), signed.Sha256)

	// Row is the builder of both
	row, err := rec.Row(res.Issuer, crt, signed.Pem)
	require.NoError(t, err)
	row.CreatedAt = signed.CreatedAt
	assert.Equal(t, signed, row)

	// another signature would be a second certificate with the serial number
	again, err := checked.Sign(t.Context())
	require.ErrorIs(t, err, authority.ErrPreparedSigned)
	assert.NotErrorIs(t, err, csr.ErrInvalidRequest, "the request is not what is wrong")
	assert.Nil(t, again)
}

// ownedCheck is a request of a certificate that was checked, with what its
// caller still holds of it: the record, the request and the typed content
// of an extension of the request
type ownedCheck struct {
	checked *ca.CheckedCertificate
	rec     *ca.CertificateRecord
	req     *csr.SignRequest
	content *oid.TNAuthList
}

// TestCheckedCertificate_Own changes, after the check, everything the
// caller of PreviewCertificate holds: the row it got, and the record and the
// request it gave, with the map, the slices and the pointers in them. The
// certificate that is signed and its row are those of the check: a value
// that the row does not hold, or another subject, name or extension, does
// not reach the signature.
func TestCheckedCertificate_Own(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID, projectID := xdb.NewID(1), xdb.NewID(7)
	h := f.org(orgID)
	def := peerProfileDef(peerOwn, issuerLabel, "168h")
	def.AllowedExtensions = append(def.AllowedExtensions, ownExtension, oid.ExtensionTNAuthList.String())
	f.profile(orgID, xdb.ID(0), def)
	res := f.signer(h.issuer, peerOwn)
	ownID, err := csr.ParseObjectIdentifier(ownExtension)
	require.NoError(t, err)

	check := func(t *testing.T) *ownedCheck {
		t.Helper()
		// a second the profile allows a validity to start in
		start := time.Now().UTC().Truncate(time.Second)
		o := &ownedCheck{
			rec: &ca.CertificateRecord{
				OrgID:     orgID,
				ProjectID: projectID,
				Profile:   peerOwn,
				Label:     "edge-1",
				Metadata: xdb.Metadata{
					"requester": "ci",
				},
			},
			content: &oid.TNAuthList{
				{SPC: "709J"},
			},
		}
		o.req = &csr.SignRequest{
			Request: newCSR(t, "csr.example.com"),
			Profile: res.ProfileName,
			SAN:     []string{"own.example.com", "10.1.2.3"},
			Subject: &csr.X509Subject{
				CommonName: "own.example.com",
				Names: []csr.X509Name{
					{Organization: "Example"},
				},
			},
			SerialNumber: big.NewInt(77),
			Extensions: []csr.X509Extension{
				{
					ID:    slices.Clone(ownID),
					Value: "hex:0403010203",
				},
				{
					ID:      csr.OID(oid.ExtensionTNAuthList),
					Content: o.content,
				},
			},
			NotBefore: start,
			NotAfter:  start.Add(time.Hour),
		}
		var err error
		o.checked, err = ca.PreviewCertificate(res, o.rec, *o.req)
		require.NoError(t, err)
		return o
	}

	for _, tc := range []struct {
		name string
		// change is what the caller does after the check
		change func(t *testing.T, o *ownedCheck)
	}{
		{
			name:   "nothing",
			change: func(*testing.T, *ownedCheck) {},
		},
		// the row the check returned
		{
			name: "metadata of the row",
			change: func(_ *testing.T, o *ownedCheck) {
				o.checked.Row.Metadata["requester"] = "other\x00"
				o.checked.Row.Metadata["added"] = "later"
			},
		},
		{
			name: "label, subject and validity of the row",
			change: func(_ *testing.T, o *ownedCheck) {
				o.checked.Row.Label = "other\x00"
				o.checked.Row.Subject = ""
				o.checked.Row.Profile = unknownProfile
				o.checked.Row.NotAfter = o.checked.Row.NotBefore
			},
		},
		{
			name: "row that is another one",
			change: func(_ *testing.T, o *ownedCheck) {
				o.checked.Row = &model.Certificate{}
			},
		},
		// the record the caller gave
		{
			name: "metadata of the record",
			change: func(_ *testing.T, o *ownedCheck) {
				o.rec.Metadata["requester"] = "other\x00"
				o.rec.Metadata["added"] = "later"
			},
		},
		{
			name: "label, profile and scope of the record",
			change: func(_ *testing.T, o *ownedCheck) {
				o.rec.Label = "other\x00"
				o.rec.Profile = unknownProfile
				o.rec.OrgID, o.rec.ProjectID = xdb.NewID(2), xdb.NewID(8)
			},
		},
		// the request the caller gave
		{
			name: "subject of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.Subject.CommonName = "other.example.com"
				o.req.Subject.SerialNumber = "other"
				o.req.Subject.Names[0].Organization = "Other"
			},
		},
		{
			name: "names of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.SAN[0] = "other.example.com"
				o.req.SAN[1] = "10.9.9.9"
			},
		},
		{
			name: "value of an extension of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.Extensions[0].Value = "hex:0403090909"
				o.req.Extensions[0].Critical = true
			},
		},
		{
			name: "identifier of an extension of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.Extensions[0].ID[len(ownID)-1]++
			},
		},
		{
			name: "typed content of an extension of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				(*o.content)[0].SPC = "0000"
				*o.content = append(*o.content, oid.TNEntry{One: "12025550123"})
			},
		},
		{
			name: "serial number of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.SerialNumber.SetInt64(1)
			},
		},
		{
			name: "validity of the request",
			change: func(_ *testing.T, o *ownedCheck) {
				o.req.NotBefore = o.req.NotBefore.Add(time.Minute)
				o.req.NotAfter = o.req.NotBefore
			},
		},
		{
			name: "certificate request and profile of the request",
			change: func(t *testing.T, o *ownedCheck) {
				o.req.Request = newCSR(t, "other.example.com")
				o.req.Profile = unknownProfile
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			o := check(t)
			// the row and the certificate of the check
			want := *o.checked.Row
			want.Metadata = maps.Clone(want.Metadata)
			unsigned, err := certutil.ParseFromPEM([]byte(want.Pem))
			require.NoError(t, err)
			notBefore, notAfter := o.req.NotBefore, o.req.NotAfter

			tc.change(t, o)
			signed, err := o.checked.Sign(t.Context())
			require.NoError(t, err)
			require.NoError(t, signed.Validate(), "the row of the signed certificate is stored")

			// the row of the check, with what the signature makes anew
			want.Sha256, want.Pem = signed.Sha256, signed.Pem
			want.CreatedAt = signed.CreatedAt
			assert.Equal(t, &want, signed)
			assert.Equal(t, "CN=own.example.com,O=Example", signed.Subject)
			assert.Equal(t, "edge-1", signed.Label)
			assert.Equal(t, peerOwn, signed.Profile)
			assert.Equal(t, orgID, signed.OrgID)
			assert.Equal(t, projectID, signed.ProjectID)
			assert.Equal(t, xdb.Metadata{"requester": "ci"}, signed.Metadata)
			assert.WithinDuration(t, notBefore, signed.NotBefore.UTC(), 0)
			assert.WithinDuration(t, notAfter, signed.NotAfter.UTC(), 0)

			// the certificate of the check, signed
			crt, err := certutil.ParseFromPEM([]byte(signed.Pem))
			require.NoError(t, err)
			assert.Equal(t, unsigned.RawSubject, crt.RawSubject)
			assert.Equal(t, unsigned.RawSubjectPublicKeyInfo, crt.RawSubjectPublicKeyInfo)
			assert.Equal(t, unsigned.Extensions, crt.Extensions)
			assert.Equal(t, []string{"own.example.com"}, crt.DNSNames)
			require.Len(t, crt.IPAddresses, 1)
			assert.Equal(t, "10.1.2.3", crt.IPAddresses[0].String())
			assert.True(t, unsigned.NotBefore.Equal(crt.NotBefore))
			assert.True(t, unsigned.NotAfter.Equal(crt.NotAfter))
			own := certutil.FindExtension(crt.Extensions, asn1.ObjectIdentifier(ownID))
			require.NotNil(t, own, "the extension of the request")
			assert.Equal(t, []byte{4, 3, 1, 2, 3}, own.Value)
			assert.False(t, own.Critical)
			list := certutil.FindExtension(crt.Extensions, oid.ExtensionTNAuthList)
			require.NotNil(t, list, "the typed extension of the request")
			content, err := (oid.TNAuthList{{SPC: "709J"}}).MarshalDER()
			require.NoError(t, err)
			assert.Equal(t, content, list.Value)
		})
	}
}

// TestPreviewCertificate_Content refuses a request with an extension whose
// typed content does not encode, as an error of the request
func TestPreviewCertificate_Content(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	def := peerProfileDef(peerOwn, issuerLabel, "168h")
	def.AllowedExtensions = append(def.AllowedExtensions, oid.ExtensionTNAuthList.String())
	f.profile(orgID, xdb.ID(0), def)
	res := f.signer(h.issuer, peerOwn)
	checked, err := ca.PreviewCertificate(res, &ca.CertificateRecord{
		OrgID:   orgID,
		Profile: peerOwn,
	}, csr.SignRequest{
		Request: newCSR(t, "peer.example.com"),
		Profile: res.ProfileName,
		Extensions: []csr.X509Extension{
			{
				ID:      csr.OID(oid.ExtensionTNAuthList),
				Content: &oid.TNAuthList{},
			},
		},
	})
	require.ErrorIs(t, err, csr.ErrInvalidRequest)
	assert.ErrorContains(t, err, "tn auth list: no entries")
	assert.Nil(t, checked)
}

// TestPreviewCertificate_Refused covers the requests whose certificate the
// issuer or the row refuses: the preview refuses them as the signature and
// the DB would, for the request and with the name of the column
func TestPreviewCertificate_Refused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	noSubject := peerProfileDef(peerNoSubject, issuerLabel, "168h")
	noSubject.AllowedFields = &pb.CSRAllowedFields{
		Dns: true,
	}
	f.profile(orgID, xdb.ID(0), noSubject)
	longest := model.MaxLenForName - len("CN=")
	// a second the profile allows a validity to start in
	start := time.Now().UTC().Truncate(time.Second)
	const tenth = time.Second / 10

	for _, tc := range []struct {
		name string
		// profile is the profile of the resolution, the peer profile when
		// empty
		profile string
		tmpl    *x509.CertificateRequest
		subject *csr.X509Subject
		rec     ca.CertificateRecord
		// notBefore and notAfter are the validity the request asks for
		notBefore, notAfter time.Time
		// err is the refusal, empty for a request that is accepted, and
		// request is true for a refusal of the signature
		err     string
		request bool
	}{
		{
			name: "valid",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
		},
		{
			name: "longest subject",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: strings.Repeat("a", longest)}},
		},
		{
			name: "subject that is too long",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: strings.Repeat("a", longest+1)}},
			err:  "invalid subject length: 261",
		},
		{
			name:    "subject of the caller that is too long",
			tmpl:    &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			subject: &csr.X509Subject{CommonName: strings.Repeat("a", longest+1)},
			err:     "invalid subject length: 261",
		},
		{
			name: "no subject",
			tmpl: &x509.CertificateRequest{DNSNames: []string{"peer.example.com"}},
			err:  noSubjectRow,
		},
		{
			name:    "subject the profile does not take",
			profile: peerNoSubject,
			tmpl: &x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "peer.example.com"},
				DNSNames: []string{"peer.example.com"},
			},
			err: noSubjectRow,
		},
		{
			name: "subject with a NUL character",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer\x00.example.com"}},
			err:  "invalid subject" + notStoredText,
		},
		{
			name: "label with a NUL character",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			rec:  ca.CertificateRecord{Label: "edge\x001"},
			err:  "invalid label" + notStoredText,
		},
		{
			name: "label that is too long",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			rec:  ca.CertificateRecord{Label: strings.Repeat("l", model.MaxLenForName+1)},
			err:  "invalid label length: 261",
		},
		{
			name: "metadata with a NUL character",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			rec: ca.CertificateRecord{
				Metadata: xdb.Metadata{
					"requester": "c\x00i",
				},
			},
			err: "invalid metadata" + notStoredText,
		},
		{
			name: "metadata that is not UTF-8",
			tmpl: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			rec: ca.CertificateRecord{
				Metadata: xdb.Metadata{
					"requester": "c\xffi",
				},
			},
			err: "invalid metadata" + notStoredText,
		},
		{
			// a certificate keeps the seconds of its validity
			name:      "validity that ends in the second it starts in",
			tmpl:      &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			notBefore: start.Add(tenth),
			notAfter:  start.Add(9 * tenth),
			err:       noValidityRow,
		},
		{
			name:      "validity that ends in the second after the one it starts in",
			tmpl:      &x509.CertificateRequest{Subject: pkix.Name{CommonName: "peer.example.com"}},
			notBefore: start.Add(9 * tenth),
			notAfter:  start.Add(11 * tenth),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := f.signer(h.issuer, cmp.Or(tc.profile, peerProfile))
			rec := tc.rec
			rec.OrgID, rec.Profile = orgID, res.ProfileRow.Label
			req := csr.SignRequest{
				Request:   peerCSR(t, tc.tmpl),
				Profile:   res.ProfileName,
				Subject:   tc.subject,
				NotBefore: tc.notBefore,
				NotAfter:  tc.notAfter,
			}
			checked, err := ca.PreviewCertificate(res, &rec, req)
			if tc.err == "" {
				require.NoError(t, err)
				row := checked.Row
				require.NoError(t, row.Validate())
				signed, err := checked.Sign(t.Context())
				require.NoError(t, err)
				require.NoError(t, signed.Validate(), "the row of the signed certificate is stored")
				assert.Equal(t, row.Subject, signed.Subject)
				assert.Equal(t, row.NotBefore, signed.NotBefore)
				assert.Equal(t, row.NotAfter, signed.NotAfter)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.Nil(t, checked)
			if tc.request {
				assert.ErrorIs(t, err, csr.ErrInvalidRequest)
				_, _, err = res.Issuer.Sign(t.Context(), req)
				assert.EqualError(t, err, tc.err, "the signature refuses it with the same words")
				return
			}
			assert.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
			assert.False(t, ca.IsProviderError(err))
			// the issuer signs it: only the row refuses it
			crt, crtPEM, err := res.Issuer.Sign(t.Context(), req)
			require.NoError(t, err)
			signed, err := rec.Row(res.Issuer, crt, string(crtPEM))
			require.NoError(t, err)
			assert.EqualError(t, signed.Validate(), tc.err, "the row the DB would refuse")
		})
	}
}

// TestPreviewCertificate_Incomplete calls the check and the signature of a
// certificate without one of their arguments: each is refused with an error
// that is not of the request, and nothing is signed
func TestPreviewCertificate_Incomplete(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	res := f.signer(h.issuer, peerProfile)
	rec := &ca.CertificateRecord{
		OrgID:   orgID,
		Profile: peerProfile,
	}
	req := csr.SignRequest{
		Request: newCSR(t, "peer.example.com"),
		Profile: res.ProfileName,
	}
	crt, crtPEM, err := res.Issuer.Sign(t.Context(), req)
	require.NoError(t, err)
	noRecord := (*ca.CertificateRecord)(nil)
	// a second profile of the same issuer: the issuer in memory has both
	f.profile(orgID, xdb.ID(0), peerProfileDef(peerOwn, issuerLabel, "168h"))
	other := f.signer(h.issuer, peerOwn)
	require.Same(t, res.Issuer, other.Issuer)
	require.NotEqual(t, res.ProfileName, other.ProfileName)

	for _, tc := range []struct {
		name string
		call func() (any, error)
		err  string
	}{
		{
			name: "check without a resolution",
			call: func() (any, error) { return ca.PreviewCertificate(nil, rec, req) },
			err:  noSigningIssuer,
		},
		{
			name: "check with a resolution without its issuer",
			call: func() (any, error) {
				return ca.PreviewCertificate(&ca.Resolution{
					Row:         res.Row,
					Profile:     res.Profile,
					ProfileName: res.ProfileName,
				}, rec, req)
			},
			err: noSigningIssuer,
		},
		{
			name: "check without a record",
			call: func() (any, error) { return ca.PreviewCertificate(res, nil, req) },
			err:  noCertificateRecord,
		},
		{
			name: "check of a request that names another profile of the issuer",
			call: func() (any, error) {
				return ca.PreviewCertificate(res, rec, csr.SignRequest{
					Request: req.Request,
					Profile: other.ProfileName,
				})
			},
			err: otherProfile,
		},
		{
			name: "check of a request that names no profile of the issuer",
			call: func() (any, error) {
				return ca.PreviewCertificate(res, rec, csr.SignRequest{
					Request: req.Request,
					Profile: unknownProfile,
				})
			},
			err: otherProfile,
		},
		{
			name: "check of a request that names no profile",
			call: func() (any, error) {
				return ca.PreviewCertificate(res, rec, csr.SignRequest{
					Request: req.Request,
				})
			},
			err: otherProfile,
		},
		{
			name: "signature of no check",
			call: func() (any, error) { return (*ca.CheckedCertificate)(nil).Sign(t.Context()) },
			err:  noCheckedCertificate,
		},
		{
			name: "signature of a check that was not made",
			call: func() (any, error) { return (&ca.CheckedCertificate{}).Sign(t.Context()) },
			err:  noCheckedCertificate,
		},
		{
			name: "row of no record",
			call: func() (any, error) { return noRecord.Row(res.Issuer, crt, string(crtPEM)) },
			err:  noCertificateRecord,
		},
		{
			name: "row without an issuer",
			call: func() (any, error) { return rec.Row(nil, crt, string(crtPEM)) },
			err:  noSigningIssuer,
		},
		{
			name: "row without a certificate",
			call: func() (any, error) { return rec.Row(res.Issuer, nil, "") },
			err:  noCertificate,
		},
		{
			name: "preview row of no record",
			call: func() (any, error) { return noRecord.PreviewRow(res.Issuer, crt) },
			err:  noCertificateRecord,
		},
		{
			name: "preview row without an issuer",
			call: func() (any, error) { return rec.PreviewRow(nil, crt) },
			err:  noSigningIssuer,
		},
		{
			name: "preview row without a certificate",
			call: func() (any, error) { return rec.PreviewRow(res.Issuer, nil) },
			err:  noCertificate,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var (
				got any
				err error
			)
			require.NotPanics(t, func() { got, err = tc.call() })
			require.EqualError(t, err, tc.err)
			switch v := got.(type) {
			case *model.Certificate:
				assert.Nil(t, v)
			case *ca.CheckedCertificate:
				assert.Nil(t, v)
			default:
				require.Failf(t, "unexpected result", "%T", got)
			}
			assert.NotErrorIs(t, err, ca.ErrInvalidIssuerRequest, "the request is not what is wrong")
			assert.NotErrorIs(t, err, csr.ErrInvalidRequest)
		})
	}

	// a request of a subordinate is pinned to a preview when there is one
	sub := &ca.SubordinateRequest{Request: req.Request}
	assert.Same(t, sub, sub.Pinned(nil))
	assert.Nil(t, (*ca.SubordinateRequest)(nil).Pinned(crt))
}
