package ca_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// peerOpen is a profile without a list of allowed extensions
	peerOpen = "peer_open"
	// peerListed is a profile that lists the key usage, and has patterns
	peerListed = "peer_listed"
	// unlistedExtension is an extension that the CA does not write
	unlistedExtension = "1.3.6.1.4.1.99999.1"
)

// rawExtension returns an extension of a request with a DER value
func rawExtension(t *testing.T, id asn1.ObjectIdentifier, value any) csr.X509Extension {
	t.Helper()
	der, err := asn1.Marshal(value)
	require.NoError(t, err)
	return csr.X509Extension{
		ID:    csr.OID(id),
		Value: "base64:" + base64.StdEncoding.EncodeToString(der),
	}
}

// the tags of the names of a subject alternative name extension
const (
	tagDNSName = 2
	tagURI     = 6
)

// rawNames returns the value of a subject alternative name extension with
// names of one kind
func rawNames(tag int, names ...string) []asn1.RawValue {
	res := make([]asn1.RawValue, 0, len(names))
	for _, name := range names {
		res = append(res, asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   tag,
			Bytes: []byte(name),
		})
	}
	return res
}

// TestPreviewCertificate_RequestExtensions checks which extensions a request
// may supply: one that the CA writes itself only when the profile lists it,
// and any other as before
func TestPreviewCertificate_RequestExtensions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	open := peerProfileDef(peerOpen, issuerLabel, "168h")
	open.AllowedExtensions = nil
	f.profile(orgID, xdb.ID(0), open)
	listed := peerProfileDef(peerListed, issuerLabel, "168h")
	listed.AllowedExtensions = []string{oid.ExtensionKeyUsage.String()}
	f.profile(orgID, xdb.ID(0), listed)

	keyUsage := rawExtension(t, oid.ExtensionKeyUsage, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	own, err := csr.ParseObjectIdentifier(unlistedExtension)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		profile string
		ext     csr.X509Extension
		err     string
	}{
		{
			name:    "key usage that is not listed",
			profile: peerOpen,
			ext:     keyUsage,
			err:     "extension 2.5.29.15 is not allowed: the profile has to list it in its allowed extensions",
		},
		{
			name:    "extended key usage that is not listed",
			profile: peerOpen,
			ext:     rawExtension(t, oid.ExtensionExtendedKeyUsage, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}}),
			err:     "extension 2.5.29.37 is not allowed: the profile has to list it in its allowed extensions",
		},
		{
			name:    "raw names that are not listed",
			profile: peerOpen,
			ext:     rawExtension(t, oid.ExtensionSubjectAltName, rawNames(tagDNSName, "raw.example.com")),
			err:     "extension 2.5.29.17 is not allowed: the profile has to list it in its allowed extensions",
		},
		{
			name:    "distribution point that is not listed",
			profile: peerOpen,
			ext:     rawExtension(t, oid.ExtensionCRLDistributionPoints, []asn1.RawValue{}),
			err:     "extension 2.5.29.31 is not allowed: the profile has to list it in its allowed extensions",
		},
		{
			name:    "key usage that is listed",
			profile: peerListed,
			ext:     keyUsage,
		},
		{
			name:    "extension that the CA does not write",
			profile: peerOpen,
			ext:     rawExtension(t, asn1.ObjectIdentifier(own), "value"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := f.signer(h.issuer, tc.profile)
			checked, err := ca.PreviewCertificate(res, &ca.CertificateRecord{
				OrgID:   orgID,
				Profile: tc.profile,
			}, csr.SignRequest{
				Request:    newCSR(t, "peer.example.com"),
				Profile:    res.ProfileName,
				Extensions: []csr.X509Extension{tc.ext},
			})
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				require.ErrorIs(t, err, ca.ErrInvalidIssuerRequest)
				assert.Nil(t, checked)
				return
			}
			require.NoError(t, err)
			signed, err := checked.Sign(t.Context())
			require.NoError(t, err)
			assert.Equal(t, h.issuer.Skid, signed.Ikid)
		})
	}
}

// TestPreviewCertificate_OmitExtensions checks that an issuer that omits what
// is not allowed signs without the extension it would otherwise refuse, keeps
// the others, and leaves the request of the caller as it was
func TestPreviewCertificate_OmitExtensions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	open := peerProfileDef(peerOpen, issuerLabel, "168h")
	open.AllowedExtensions = nil
	f.profile(orgID, xdb.ID(0), open)

	res := f.signer(h.issuer, peerOpen)
	row := *res.Row
	cfg, err := row.GetConfig()
	require.NoError(t, err)
	cfg.OmitDisabledExtensions = true
	require.NoError(t, row.SetConfig(cfg))
	res.Row = &row

	own, err := csr.ParseObjectIdentifier(unlistedExtension)
	require.NoError(t, err)
	extensions := []csr.X509Extension{
		rawExtension(t, oid.ExtensionExtendedKeyUsage, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 9}}),
		rawExtension(t, asn1.ObjectIdentifier(own), "value"),
	}
	checked, err := ca.PreviewCertificate(res, &ca.CertificateRecord{
		OrgID:   orgID,
		Profile: peerOpen,
	}, csr.SignRequest{
		Request:    newCSR(t, "peer.example.com"),
		Profile:    res.ProfileName,
		Extensions: extensions,
	})
	require.NoError(t, err)
	signed, err := checked.Sign(t.Context())
	require.NoError(t, err)
	crt, err := certutil.ParseFromPEM([]byte(signed.Pem))
	require.NoError(t, err)
	assert.NotContains(t, crt.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning)
	assert.True(t, slices.ContainsFunc(crt.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(asn1.ObjectIdentifier(own))
	}))
	assert.Equal(t, csr.OID(oid.ExtensionExtendedKeyUsage), extensions[0].ID)
	assert.Len(t, extensions, 2)
}

// TestPreviewCertificate_NamePatterns checks that the patterns of a profile
// hold for every name of the certificate, whatever gave it: the request of
// the key, the names of the caller, or a raw extension that the profile lists
func TestPreviewCertificate_NamePatterns(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	orgID := xdb.NewID(1)
	h := f.org(orgID)
	def := peerProfileDef(peerListed, issuerLabel, "168h")
	def.AllowedNames = `^[a-z.]+\.example\.com$`
	def.AllowedDns = `^[a-z]+\.example\.com$`
	def.AllowedEmail = `@example\.com$`
	def.AllowedUri = `^spiffe://example\.com/`
	f.profile(orgID, xdb.ID(0), def)
	require.Equal(t, []string{oid.ExtensionSubjectAltName.String()}, def.AllowedExtensions)

	for _, tc := range []struct {
		name string
		// dns are the names of the certificate request
		dns []string
		// names are common names of the certificate request, before its own
		names []string
		san   []string
		ext   []csr.X509Extension
		err   string
		// authority is set when the refusal is the one of xpki
		authority bool
	}{
		{
			name: "names that match",
			san:  []string{"peer.example.com", "ops@example.com", "spiffe://example.com/peer", "10.1.2.3"},
		},
		{
			name: "DNS name of the caller",
			san:  []string{"peer.example.com", "example.org"},
			err:  "DNS name 2 does not match the allowed pattern of the profile",
		},
		{
			name: "email of the caller",
			san:  []string{"ops@example.org"},
			err:  "email 1 does not match the allowed pattern of the profile",
		},
		{
			name: "URI of the caller",
			san:  []string{"spiffe://example.org/peer"},
			err:  "URI 1 does not match the allowed pattern of the profile",
		},
		{
			// crypto/x509 reads the last one as the common name; the authority
			// checks every one before this package does
			name:      "another common name of the request",
			names:     []string{"peer.example.org"},
			err:       "CommonName does not match allowed list: peer.example.org",
			authority: true,
		},
		{
			name:  "common names that match",
			names: []string{"other.example.com"},
		},
		{
			name: "raw extension",
			ext:  []csr.X509Extension{rawExtension(t, oid.ExtensionSubjectAltName, rawNames(tagDNSName, "raw.example.org"))},
			err:  "DNS name 1 does not match the allowed pattern of the profile",
		},
		{
			name: "raw extension that matches",
			ext:  []csr.X509Extension{rawExtension(t, oid.ExtensionSubjectAltName, rawNames(tagDNSName, "raw.example.com"))},
		},
		{
			name: "raw URI that matches",
			ext:  []csr.X509Extension{rawExtension(t, oid.ExtensionSubjectAltName, rawNames(tagURI, "spiffe://example.com/peer"))},
		},
		{
			// crypto/x509 reads it back with the scheme in lower case
			name: "raw URI that matches only as it is parsed",
			ext:  []csr.X509Extension{rawExtension(t, oid.ExtensionSubjectAltName, rawNames(tagURI, "SPIFFE://example.com/peer"))},
			err:  "URI 1 does not match the allowed pattern of the profile",
		},
		{
			// the names of the caller take the place of those of the request
			name: "names of the caller over the ones of the request",
			dns:  []string{"csr.example.com"},
			san:  []string{"example.org"},
			err:  "DNS name 1 does not match the allowed pattern of the profile",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := f.signer(h.issuer, peerListed)
			subject := pkix.Name{CommonName: "peer.example.com"}
			if len(tc.names) > 0 {
				subject = pkix.Name{}
				for _, name := range append(slices.Clone(tc.names), "peer.example.com") {
					subject.ExtraNames = append(subject.ExtraNames, pkix.AttributeTypeAndValue{
						Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
						Value: name,
					})
				}
			}
			checked, err := ca.PreviewCertificate(res, &ca.CertificateRecord{
				OrgID:   orgID,
				Profile: peerListed,
			}, csr.SignRequest{
				Request: peerCSR(t, &x509.CertificateRequest{
					Subject:  subject,
					DNSNames: tc.dns,
				}),
				Profile:    res.ProfileName,
				SAN:        tc.san,
				Extensions: tc.ext,
			})
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				refusal := ca.ErrInvalidIssuerRequest
				if tc.authority {
					refusal = csr.ErrInvalidRequest
				}
				require.ErrorIs(t, err, refusal)
				assert.Nil(t, checked)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, pb.CertificateStatus_Active, checked.Row.Status)
		})
	}
}
