package model_test

import (
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Certificate(t *testing.T) {
	t.Parallel()

	root := testutils.NewTestCA(t, "Test Root", nil)
	ca := testutils.NewTestCA(t, "Test L2", root)
	now := time.Now().Truncate(time.Second)
	crt := ca.Issue(t, "peer.example.com", now.Add(-time.Minute), now.Add(time.Hour))
	pem := testutils.CertPEM(crt)
	issuers := testutils.CertPEM(ca.Cert) + ca.ChainPEM()

	m := model.NewCertificate(crt, xdb.NewID(1), xdb.NewID(2), "peer", pem, issuers, "edge-1", []string{"https://cis/v1/cert/1"}, xdb.Metadata{"requester": "ci"})
	m.Status = pb.CertificateStatus_Active
	require.NoError(t, m.Validate())
	assert.Equal(t, certutil.GetSubjectKeyID(crt), m.Skid)
	assert.Equal(t, certutil.GetSubjectKeyID(ca.Cert), m.Ikid)
	assert.Equal(t, crt.SerialNumber.String(), m.SerialNumber)
	assert.Equal(t, "CN=peer.example.com,O=trustyca tests", m.Subject)
	assert.Equal(t, "CN=Test L2,O=trustyca tests", m.Issuer)
	assert.Equal(t, certutil.SHA256Hex(crt.Raw), m.Sha256)
	assert.Equal(t, now.Add(time.Hour).UnixMilli(), m.NotAfter.UnixMilli())
	assert.False(t, m.IsExpired(now))
	assert.True(t, m.IsExpired(now.Add(2*time.Hour)))

	m.ID = xdb.NewID(3)
	m.Label = "edge-1"
	m.Locations = []string{"https://cis/v1/cert/3"}
	m.Metadata = xdb.Metadata{"requester": "ci"}
	p := m.Pb()
	assert.Equal(t, "3", p.ID)
	assert.Equal(t, "1", p.OrgID)
	assert.Equal(t, "2", p.ProjectID)
	assert.Equal(t, m.Skid, p.SKID)
	assert.Equal(t, m.Ikid, p.IKID)
	assert.Equal(t, m.SerialNumber, p.SerialNumber)
	assert.Equal(t, m.NotBefore.String(), p.NotBefore)
	assert.Equal(t, m.NotAfter.String(), p.NotAfter)
	assert.Equal(t, "peer", p.Profile)
	assert.Equal(t, pem, p.Pem)
	assert.Equal(t, issuers, p.IssuersPem)
	assert.Equal(t, []string{"https://cis/v1/cert/3"}, p.Locations)
	assert.Equal(t, "edge-1", p.Label)
	assert.Equal(t, map[string]string{"requester": "ci"}, p.Metadata)
	assert.Equal(t, pb.CertificateStatus_Active, p.Status)

	tcases := []struct {
		name string
		mod  func(m *model.Certificate)
		err  string
	}{
		{"no org", func(m *model.Certificate) { m.OrgID = xdb.ID(0) }, "invalid org ID: required"},
		{"skid", func(m *model.Certificate) { m.Skid = "" }, "invalid skid: required"},
		{"ikid", func(m *model.Certificate) { m.Ikid = "" }, "invalid ikid: required"},
		{"serial", func(m *model.Certificate) { m.SerialNumber = "" }, "invalid serial number: required"},
		{"subject", func(m *model.Certificate) { m.Subject = "" }, "invalid subject: required: a certificate without a subject, with its names in the SAN only, is not supported"},
		{"subject length", func(m *model.Certificate) { m.Subject = "CN=" + strings.Repeat("a", 258) }, "invalid subject length: 261"},
		{"subject NUL", func(m *model.Certificate) { m.Subject = "CN=a\x00b" }, "invalid subject" + notText},
		{"subject not UTF-8", func(m *model.Certificate) { m.Subject = "CN=a\xffb" }, "invalid subject" + notText},
		{"issuer", func(m *model.Certificate) { m.Issuer = "" }, "invalid issuer: required"},
		{"sha256", func(m *model.Certificate) { m.Sha256 = "abc" }, "invalid sha256 length"},
		{"profile", func(m *model.Certificate) { m.Profile = "" }, "invalid profile: required"},
		{"label length", func(m *model.Certificate) { m.Label = string(make([]byte, 261)) }, "invalid label length: 261"},
		{"label NUL", func(m *model.Certificate) { m.Label = "edge\x001" }, "invalid label" + notText},
		{"label not UTF-8", func(m *model.Certificate) { m.Label = "edge\xff1" }, "invalid label" + notText},
		{"metadata value NUL", func(m *model.Certificate) { m.Metadata = xdb.Metadata{"requester": "c\x00i"} }, "invalid metadata" + notText},
		{"metadata name NUL", func(m *model.Certificate) { m.Metadata = xdb.Metadata{"reque\x00ster": "ci"} }, "invalid metadata" + notText},
		{"metadata value not UTF-8", func(m *model.Certificate) { m.Metadata = xdb.Metadata{"requester": "c\xffi"} }, "invalid metadata" + notText},
		{"metadata name not UTF-8", func(m *model.Certificate) { m.Metadata = xdb.Metadata{"reque\xffster": "ci"} }, "invalid metadata" + notText},
		{"location", func(m *model.Certificate) { m.Locations = []string{""} }, "invalid location: required"},
		{"validity", func(m *model.Certificate) { m.NotAfter = m.NotBefore }, "invalid validity period"},
		{"pem", func(m *model.Certificate) { m.Pem = "" }, "invalid pem: required"},
		{"status", func(m *model.Certificate) { m.Status = pb.CertificateStatus_Unknown }, "invalid certificate status"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			m := model.NewCertificate(crt, xdb.NewID(1), xdb.NewID(2), "peer", pem, issuers, "edge-1", []string{"https://cis/v1/cert/1"}, xdb.Metadata{"requester": "ci"})
			m.Status = pb.CertificateStatus_Active
			tc.mod(m)
			assert.EqualError(t, m.Validate(), tc.err)
		})
	}

	// the longest values of the columns the client fills, and text that an
	// encoding escapes, are valid: they are stored as they are
	longest := model.NewCertificate(crt, xdb.NewID(1), xdb.NewID(2), "peer", pem, issuers, strings.Repeat("l", model.MaxLenForName), nil, xdb.Metadata{
		"escaped": "a \"quoted\" \\u0000 value\n",
		"ünïcode": "日本語",
	})
	longest.Subject = "CN=" + strings.Repeat("a", model.MaxLenForName-len("CN="))
	require.NoError(t, longest.Validate())

	res := &model.CertificateResult{Rows: model.CertificateSlice{m}, HasNextPage: true, Cursor: "c"}
	pres := res.Pb()
	require.Len(t, pres.Certificates, 1)
	assert.Equal(t, "c", pres.NextPage.Cursor)
	res.HasNextPage = false
	assert.Nil(t, res.Pb().NextPage)
}

// Test_ValidateCertificateUpdate covers what an update gives the row of a
// certificate: it is checked as the row is when it is registered
func Test_ValidateCertificateUpdate(t *testing.T) {
	t.Parallel()
	const notText = ": a NUL character or bytes that are not UTF-8"
	label := func(s string) *string { return &s }
	for _, tc := range []struct {
		name      string
		label     *string
		metadata  xdb.Metadata
		locations []string
		// err is the refusal; empty for an update that is stored
		err string
	}{
		{
			name: "nothing",
		},
		{
			name:  "label that clears it",
			label: label(""),
		},
		{
			name:  "longest label",
			label: label(strings.Repeat("l", model.MaxLenForName)),
		},
		{
			name:  "label that is too long",
			label: label(strings.Repeat("l", model.MaxLenForName+1)),
			err:   "invalid label length: 261",
		},
		{
			name:  "label with a NUL character",
			label: label("edge\x00"),
			err:   "invalid label" + notText,
		},
		{
			name:  "label that is not UTF-8",
			label: label("edge\xff"),
			err:   "invalid label" + notText,
		},
		{
			name: "metadata",
			metadata: xdb.Metadata{
				"team": "edge",
			},
		},
		{
			name: "metadata value with a NUL character",
			metadata: xdb.Metadata{
				"team": "ed\x00ge",
			},
			err: "invalid metadata" + notText,
		},
		{
			name: "metadata name with a NUL character",
			metadata: xdb.Metadata{
				"te\x00am": "edge",
			},
			err: "invalid metadata" + notText,
		},
		{
			name: "metadata that is not UTF-8",
			metadata: xdb.Metadata{
				"team": "ed\xffge",
			},
			err: "invalid metadata" + notText,
		},
		{
			name:      "locations",
			locations: []string{"https://cis/v1/cert/1"},
		},
		{
			name:      "empty location",
			locations: []string{""},
			err:       "invalid location: required",
		},
		{
			name:      "location that is too long",
			locations: []string{strings.Repeat("u", model.MaxLenForName+1)},
			err:       "invalid location length: 261",
		},
		{
			name:      "location with a NUL character",
			locations: []string{"https://cis/v1/cert/\x00"},
			err:       "invalid location" + notText,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := model.ValidateCertificateUpdate(tc.label, tc.metadata, tc.locations)
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.err)
		})
	}
}
