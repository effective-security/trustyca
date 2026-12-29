package model_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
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

// TestPublicKeySha256 covers the digest that names a key in the issuer
// table: the SHA-256 of its SubjectPublicKeyInfo, which is what a
// certificate of the key has, so a key has one digest before and after its
// certificate, and under every key identifier
func TestPublicKeySha256(t *testing.T) {
	t.Parallel()
	ca := testutils.NewTestCA(t, "Key Digest Root", nil)
	digest, err := model.PublicKeySha256(ca.Key.Public())
	require.NoError(t, err)
	assert.Equal(t, certutil.SHA256Hex(ca.Cert.RawSubjectPublicKeyInfo), digest)
	assert.Len(t, digest, 64)

	other := testutils.NewTestCA(t, "Key Digest Other", nil)
	otherDigest, err := model.PublicKeySha256(other.Key.Public())
	require.NoError(t, err)
	assert.NotEqual(t, digest, otherDigest)

	_, err = model.PublicKeySha256(struct{}{})
	assert.ErrorContains(t, err, "unable to encode public key")
}

func validIssuer(t *testing.T) (*model.Issuer, *testutils.TestCA) {
	t.Helper()
	root := testutils.NewTestCA(t, "Test Root", nil)
	ca := testutils.NewTestCA(t, "Test L1", root)
	m := &model.Issuer{
		OrgID:       xdb.NewID(1),
		ProjectID:   xdb.NewID(2),
		Label:       "L1",
		Type:        pb.AuthorityType_Intermediate,
		Status:      pb.IssuerStatus_Active,
		KeyProvider: "inmem",
		KeyID:       "trustyca/1/2/L1",
	}
	m.SetCertificate(ca.Cert, testutils.CertPEM(ca.Cert), ca.ChainPEM(), testutils.CertPEM(root.Cert))
	return m, ca
}

// TestSignsCRL covers the CAs that sign CRLs: the certificate has the
// cRLSign key usage, or no key usage extension at all
func TestNormalizeDigest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in  string
		exp string
	}{
		{"", ""},
		{"ab12", "ab12"},
		{"AB12", "ab12"},
		{"AB:12:cd", "ab12cd"},
		{" ab 12\tcd\r\n", "ab12cd"},
		{"sha256:ab", "sha256ab"},
	} {
		assert.Equal(t, tc.exp, model.NormalizeDigest(tc.in), tc.in)
	}
}

func TestRequestSha256(t *testing.T) {
	t.Parallel()
	der := []byte("the DER of a request")
	reqPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	sum := sha256.Sum256(der)
	exp := hex.EncodeToString(sum[:])

	assert.Equal(t, exp, model.RequestSha256(reqPEM))
	assert.Equal(t, exp, model.RequestSha256("\n"+reqPEM+"\n"), "the text around the request is not part of it")
	assert.Empty(t, model.RequestSha256(""), "an issuer with its certificate has no request")
	assert.Empty(t, model.RequestSha256("junk"))

	// the issuer shows the digest of its request while it is Pending
	pending := &model.Issuer{Status: pb.IssuerStatus_Pending, CsrPem: reqPEM}
	res, err := pending.Pb()
	require.NoError(t, err)
	assert.Equal(t, reqPEM, res.Csr)
	assert.Equal(t, exp, res.CsrSha256)
	active, err := (&model.Issuer{Status: pb.IssuerStatus_Active}).Pb()
	require.NoError(t, err)
	assert.Empty(t, active.CsrSha256)
}

func TestSignsCRL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		usage x509.KeyUsage
		exp   bool
	}{
		{"cert and crl sign", x509.KeyUsageCertSign | x509.KeyUsageCRLSign, true},
		{"crl sign", x509.KeyUsageCRLSign, true},
		{"no key usage extension", 0, true},
		{"cert sign", x509.KeyUsageCertSign, false},
		{"cert sign and digital signature", x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, false},
	} {
		crt := &x509.Certificate{KeyUsage: tc.usage}
		assert.Equal(t, tc.exp, model.SignsCRL(crt), tc.name)
	}

	// the column follows the certificate of the issuer: a CA whose
	// certificate has no cRLSign key usage publishes no CRL
	m, ca := validIssuer(t)
	require.True(t, m.CrlSign)
	noCrl := *ca.Cert
	noCrl.KeyUsage = x509.KeyUsageCertSign
	m.SetCertificate(&noCrl, m.Pem, m.ChainPem, m.RootPem)
	assert.False(t, m.CrlSign)
	res, err := m.Pb()
	require.NoError(t, err)
	assert.False(t, res.CrlSign)
	assert.False(t, new(model.Issuer).CrlSign, "a Pending issuer has no certificate")
}

// notText ends the error of a column value that PostgreSQL does not store
const notText = ": a NUL character or bytes that are not UTF-8"

// halfPair ends the error of a document with an escape that is no character
const halfPair = ": an escape of half a surrogate pair"

func Test_Issuer_Validate(t *testing.T) {
	t.Parallel()

	m, ca := validIssuer(t)
	require.NoError(t, m.Validate())
	assert.Equal(t, certutil.GetSubjectKeyID(ca.Cert), m.Skid)
	assert.Equal(t, certutil.GetSubjectKeyID(ca.Parent.Cert), m.Ikid, "the IKID is the parent's SKID")
	assert.Equal(t, ca.Cert.SerialNumber.String(), m.SerialNumber)
	assert.Equal(t, "CN=Test L1,O=trustyca tests", m.Subject)
	assert.Equal(t, "CN=Test Root,O=trustyca tests", m.Issuer)
	assert.Equal(t, certutil.SHA256Hex(ca.Cert.Raw), m.Sha256)
	assert.Equal(t, certutil.SHA256Hex(ca.Cert.RawSubjectPublicKeyInfo), m.SpkiSha256, "the key, whatever identifier the certificate gives it")
	assert.Equal(t, ca.Cert.NotAfter.Truncate(time.Millisecond).UnixMilli(), m.NotAfter.UnixMilli())
	assert.Equal(t, testutils.CertPEM(ca.Parent.Cert), m.ChainPem)
	assert.True(t, m.CrlSign, "the certificate has the cRLSign key usage")
	res, err := m.Pb()
	require.NoError(t, err)
	assert.True(t, res.CrlSign)

	tcases := []struct {
		name string
		mod  func(m *model.Issuer)
		err  string
	}{
		{"no org", func(m *model.Issuer) { m.OrgID = xdb.ID(0) }, "invalid org ID: required"},
		{"label", func(m *model.Issuer) { m.Label = "" }, "invalid label: required"},
		{"label length", func(m *model.Issuer) { m.Label = string(make([]byte, 65)) }, "invalid label length: 65"},
		{"type", func(m *model.Issuer) { m.Type = pb.AuthorityType_Unknown }, "invalid issuer type"},
		{"status", func(m *model.Issuer) { m.Status = pb.IssuerStatus_Unknown }, "invalid issuer status"},
		{"skid", func(m *model.Issuer) { m.Skid = "" }, "invalid skid: required"},
		{"skid length", func(m *model.Issuer) { m.Skid = string(make([]byte, 65)) }, "invalid skid length: 65"},
		{"ikid length", func(m *model.Issuer) { m.Ikid = string(make([]byte, 65)) }, "invalid ikid length: 65"},
		{"key provider", func(m *model.Issuer) { m.KeyProvider = "" }, "invalid key provider: required"},
		{"key id", func(m *model.Issuer) { m.KeyID = "" }, "invalid key ID: required"},
		{"ca profile length", func(m *model.Issuer) { m.CaProfile = string(make([]byte, 65)) }, "invalid CA profile length: 65"},
		{"serial", func(m *model.Issuer) { m.SerialNumber = "" }, "invalid serial number: required"},
		{"subject", func(m *model.Issuer) { m.Subject = "" }, "invalid subject: required"},
		{"issuer", func(m *model.Issuer) { m.Issuer = "" }, "invalid issuer: required"},
		{"sha256", func(m *model.Issuer) { m.Sha256 = "abc" }, "invalid sha256 length"},
		{"validity", func(m *model.Issuer) { m.NotAfter = m.NotBefore }, "invalid validity period"},
		{"pem", func(m *model.Issuer) { m.Pem = "" }, "invalid pem: required"},
		{"pending csr", func(m *model.Issuer) { m.Status = pb.IssuerStatus_Pending }, "invalid csr: required for a pending issuer"},
		// what PostgreSQL does not store as text is refused before it is asked
		{"label NUL", func(m *model.Issuer) { m.Label = "L\x001" }, "invalid label" + notText},
		{"subject NUL", func(m *model.Issuer) { m.Subject = "CN=Test\x00L1" }, "invalid subject" + notText},
		{"subject not UTF-8", func(m *model.Issuer) { m.Subject = "CN=Test \xff" }, "invalid subject" + notText},
		{"issuer NUL", func(m *model.Issuer) { m.Issuer = "CN=Test\x00Root" }, "invalid issuer" + notText},
		{"key ID NUL", func(m *model.Issuer) { m.KeyID = "trustyca/1/0/\x00" }, "invalid key ID" + notText},
		// nor in a document, however JSON escapes it
		{"config NUL", func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":"http://aia.example.com/\u0000"}`) }, "invalid config" + notText},
		{"config NUL in a list", func(m *model.Issuer) { m.Config = model.JSON(`{"AllowedProfiles":["peer","a\u0000b"]}`) }, "invalid config" + notText},
		{"config NUL in a name", func(m *model.Issuer) { m.Config = model.JSON(`{"a\u0000b":1}`) }, "invalid config" + notText},
		{"config NUL in a name of an inner object", func(m *model.Issuer) { m.Config = model.JSON(`{"a":[{"b\u0000":1}]}`) }, "invalid config" + notText},
		{"config not JSON", func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":`) }, "invalid config: not a JSON document"},
		// bytes that are not UTF-8 in a string, which the JSON decoder would
		// replace
		{"config not UTF-8", func(m *model.Issuer) { m.Config = model.JSON("{\"AiaURL\":\"http://aia.example.com/\xff\"}") }, "invalid config" + notText},
		// a number that no float64 holds does not end the check
		{"config NUL after a large number", func(m *model.Issuer) { m.Config = model.JSON(`{"n":1e400,"AiaURL":"a\u0000b"}`) }, "invalid config" + notText},
		// half a surrogate pair is no character
		{"config high surrogate alone", func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":"\ud800"}`) }, "invalid config" + halfPair},
		{"config low surrogate alone", func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":"a\udc00"}`) }, "invalid config" + halfPair},
		{"config high surrogate before a character", func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":"\ud800\u0041"}`) }, "invalid config" + halfPair},
		{"config high surrogate in a name", func(m *model.Issuer) { m.Config = model.JSON(`{"\ud83d":1}`) }, "invalid config" + halfPair},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			m, _ := validIssuer(t)
			tc.mod(m)
			assert.EqualError(t, m.Validate(), tc.err)
		})
	}

	// a backslash that JSON escapes before u0000 is text, not a NUL
	m.Config = model.JSON(`{"AiaURL":"http://aia.example.com/\\u0000","CrlExpiry":"1h"}`)
	require.NoError(t, m.Validate())
	// as are a surrogate pair, the text of an escape after an escaped
	// backslash, and a number that no float64 holds
	m.Config = model.JSON(`{"AiaURL":"\ud83d\ude00 \\ud800","n":1e400}`)
	require.NoError(t, m.Validate())
	m.Config = nil
	require.NoError(t, m.Validate(), "no settings")
	// the certificate of a root names no key of an issuer
	m.Ikid = ""
	require.NoError(t, m.Validate(), "no IKID")

	// a pending issuer needs the CSR and subject, not the certificate
	pending := &model.Issuer{
		OrgID:       xdb.NewID(1),
		Label:       "pending",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Pending,
		Skid:        "0102",
		SpkiSha256:  m.SpkiSha256,
		Subject:     "CN=pending",
		KeyProvider: "inmem",
		KeyID:       "trustyca/1/0/pending",
		CsrPem:      "-----BEGIN CERTIFICATE REQUEST-----",
	}
	require.NoError(t, pending.Validate())
	// the key of a pending issuer is known before its certificate is
	keyless := *pending
	keyless.SpkiSha256 = ""
	require.EqualError(t, keyless.Validate(), "invalid spki sha256 length")
	keyless.SpkiSha256 = "0102"
	require.EqualError(t, keyless.Validate(), "invalid spki sha256 length")
	pending.Subject = "CN=pend\x00ing"
	require.EqualError(t, pending.Validate(), "invalid subject"+notText)

	// an upstream CA is a certificate only: the deployment has no key of it
	external := func() *model.Issuer {
		m, _ := validIssuer(t)
		m.Status = pb.IssuerStatus_External
		m.KeyProvider = ""
		m.KeyID = ""
		m.KeyProtected = ""
		return m
	}
	require.NoError(t, external().Validate())
	const noKey = "invalid key: an upstream CA has no key in the deployment"
	for _, tc := range []struct {
		name string
		mod  func(m *model.Issuer)
		err  string
	}{
		{"key provider", func(m *model.Issuer) { m.KeyProvider = "inmem" }, noKey},
		{"key id", func(m *model.Issuer) { m.KeyID = "trustyca/1/0/l1" }, noKey},
		{"wrapped key", func(m *model.Issuer) { m.KeyProtected = "wrapped" }, noKey},
		{"skid", func(m *model.Issuer) { m.Skid = "" }, "invalid skid: required"},
		{"pem", func(m *model.Issuer) { m.Pem = "" }, "invalid pem: required"},
		{"sha256", func(m *model.Issuer) { m.Sha256 = "" }, "invalid sha256 length"},
		{"spki sha256", func(m *model.Issuer) { m.SpkiSha256 = "" }, "invalid spki sha256 length"},
	} {
		t.Run("external "+tc.name, func(t *testing.T) {
			m := external()
			tc.mod(m)
			assert.EqualError(t, m.Validate(), tc.err)
		})
	}

	// an org-wide issuer has no project; one without an org is not valid
	m.ProjectID = xdb.ID(0)
	require.NoError(t, m.Validate())
	m.OrgID = xdb.ID(0)
	require.EqualError(t, m.Validate(), "invalid org ID: required")
}

func Test_Issuer_Config_Pb(t *testing.T) {
	t.Parallel()

	m, _ := validIssuer(t)
	m.ID = xdb.NewID(10)
	m.ParentID = xdb.NewID(9)
	m.KeyProtected = "wrapped"
	m.CrlNumber = 7
	m.CaProfile = "INTERMEDIATE_CA"

	cfg, err := m.GetConfig()
	require.NoError(t, err)
	require.NotNil(t, cfg, "an empty config is an empty message")
	assert.Empty(t, cfg.AllowedProfiles)

	require.NoError(t, m.SetConfig(&pb.IssuerConfig{
		CrlURL:          "https://cis/v1/crl/${ISSUER_ID}",
		AllowedProfiles: []string{"peer"},
	}))
	cfg, err = m.GetConfig()
	require.NoError(t, err)
	assert.Equal(t, "https://cis/v1/crl/${ISSUER_ID}", cfg.CrlURL)
	assert.Equal(t, []string{"peer"}, cfg.AllowedProfiles)

	p, err := m.Pb()
	require.NoError(t, err)
	assert.Equal(t, "10", p.ID)
	assert.Equal(t, "1", p.OrgID)
	assert.Equal(t, "2", p.ProjectID)
	assert.Equal(t, "9", p.ParentID)
	assert.Equal(t, "L1", p.Label)
	assert.Equal(t, pb.AuthorityType_Intermediate, p.Type)
	assert.Equal(t, pb.IssuerStatus_Active, p.Status)
	assert.Equal(t, m.Skid, p.SKID)
	assert.Equal(t, m.Ikid, p.IKID)
	assert.Equal(t, m.Pem, p.Certificate)
	assert.Equal(t, m.ChainPem, p.Intermediates)
	assert.Equal(t, m.RootPem, p.Root)
	assert.Equal(t, "inmem", p.KeyProvider)
	assert.Equal(t, "7", p.CrlNumber)
	assert.Equal(t, "INTERMEDIATE_CA", p.CAProfile)
	assert.Equal(t, []string{"peer"}, p.Config.AllowedProfiles)

	// the config is cleared with nil
	require.NoError(t, m.SetConfig(nil))
	assert.True(t, m.Config.IsEmpty())

	m.Config = model.JSON(`{`)
	_, err = m.GetConfig()
	assert.ErrorContains(t, err, "invalid config of issuer 10")
	_, err = m.Pb()
	assert.Error(t, err)

	res := &model.IssuerResult{Rows: model.IssuerSlice{m}, HasNextPage: true, Cursor: "c"}
	_, err = res.Pb()
	assert.Error(t, err)
	m.Config = nil
	pres, err := res.Pb()
	require.NoError(t, err)
	require.Len(t, pres.Issuers, 1)
	require.NotNil(t, pres.NextPage)
	assert.Equal(t, "c", pres.NextPage.Cursor)
	res.HasNextPage = false
	assert.Nil(t, res.NextPage())
}

// requestPEM returns a PKCS#10 request for the key
func requestPEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Pending CA"},
	}, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// selfSignedPEM returns the PEM of a self-signed CA certificate of the key
func selfSignedPEM(t *testing.T, key crypto.Signer) string {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Self-signed CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Test_Issuer_KeySpec covers the key an issuer reports: the one of its
// certificate, or of its request while it is Pending, as a request for a new
// issuer specifies one
func Test_Issuer_KeySpec(t *testing.T) {
	t.Parallel()

	m, _ := validIssuer(t)
	res, err := m.Pb()
	require.NoError(t, err)
	require.NotNil(t, res.KeySpec, "the key of the certificate")
	assert.Equal(t, "ECDSA", res.KeySpec.Algo)
	assert.EqualValues(t, 256, res.KeySpec.Size)

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		row  *model.Issuer
		exp  *pb.KeySpec
	}{
		{
			name: "pending ECDSA request",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Pending,
				CsrPem: requestPEM(t, p384),
			},
			exp: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 384,
			},
		},
		{
			name: "pending RSA request",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Pending,
				CsrPem: requestPEM(t, rsa2048),
			},
			exp: &pb.KeySpec{
				Algo: "RSA",
				Size: 2048,
			},
		},
		{
			// a post-quantum key reports its parameter set, as a request
			// for a new issuer names it
			name: "pending ML-DSA request",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Pending,
				CsrPem: requestPEM(t, mldsa65),
			},
			exp: &pb.KeySpec{
				Algo: "ML-DSA",
				Size: 65,
			},
		},
		{
			name: "ML-DSA certificate",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Active,
				Pem:    selfSignedPEM(t, mldsa87),
			},
			exp: &pb.KeySpec{
				Algo: "ML-DSA",
				Size: 87,
			},
		},
		{
			// the key is reported as it is, also one that the service does
			// not generate: an imported root
			name: "P-521 certificate",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Active,
				Pem:    selfSignedPEM(t, p521),
			},
			exp: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 521,
			},
		},
		{
			// the certificate of an issuer is read before its request
			name: "certificate and request",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Active,
				Pem:    m.Pem,
				CsrPem: requestPEM(t, p384),
			},
			exp: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 256,
			},
		},
		{
			name: "no certificate and no request",
			row:  &model.Issuer{Status: pb.IssuerStatus_Active},
		},
		{
			name: "certificate that does not parse",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Active,
				Pem:    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
			},
		},
		{
			name: "request that does not parse",
			row: &model.Issuer{
				Status: pb.IssuerStatus_Pending,
				CsrPem: "-----BEGIN CERTIFICATE REQUEST-----",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := tc.row.Pb()
			require.NoError(t, err)
			if tc.exp == nil {
				assert.Nil(t, res.KeySpec)
				return
			}
			require.NotNil(t, res.KeySpec)
			assert.Equal(t, tc.exp.Algo, res.KeySpec.Algo)
			assert.Equal(t, tc.exp.Size, res.KeySpec.Size)
		})
	}
}
