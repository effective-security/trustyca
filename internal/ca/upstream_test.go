package ca_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The extensions the tests put in CRLs
var (
	testOidDeltaCrl          = asn1.ObjectIdentifier{2, 5, 29, 27}
	testOidIssuingDistPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	testOidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
	testOidPrivate           = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
)

// issuerRowOf returns the issuer row of a CA with its chain: the
// intermediates above it, and its root
func issuerRowOf(orgID, projectID xdb.ID, c *testutils.TestCA, status pb.IssuerStatus_Enum) *model.Issuer {
	var chain strings.Builder
	for p := c.Parent; p != nil && p.Parent != nil; p = p.Parent {
		chain.WriteString(testutils.CertPEM(p.Cert))
	}
	m := &model.Issuer{
		ID:        xdb.NewID(7001),
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     "row",
		Type:      pb.AuthorityType_Issuing,
		Status:    status,
	}
	m.SetCertificate(c.Cert, testutils.CertPEM(c.Cert), chain.String(), testutils.CertPEM(c.Root().Cert))
	return m
}

// caWithKeyID returns a CA under the parent whose certificate signs
// certificates and CRLs and has the subject key identifier the function
// derives from its key; a nil function leaves the choice to the standard
// library
func caWithKeyID(t *testing.T, cn string, parent *testutils.TestCA, keyID func(spki, keyBits []byte) []byte) *testutils.TestCA {
	t.Helper()
	return caWithUsage(t, cn, parent, keyID, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
}

// caWithUsage returns a CA under the parent with the key usage and the
// subject key identifier of caWithKeyID
func caWithUsage(t *testing.T, cn string, parent *testutils.TestCA, keyID func(spki, keyBits []byte) []byte, usage x509.KeyUsage) *testutils.TestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spkiDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(spkiDER, &spki)
	require.NoError(t, err)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"trustyca tests"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if keyID != nil {
		template.SubjectKeyId = keyID(spkiDER, spki.SubjectPublicKey.Bytes)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.Cert, &key.PublicKey, parent.Key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testutils.TestCA{
		Key:    key,
		Cert:   crt,
		Parent: parent,
	}
}

// forgedCA returns a certificate with the name and the public key of a CA
// that the key of another party signed: what someone who knows the
// certificate of the CA, and not its key, can write. It is issued in the
// name of the signer, or in the name of the CA itself when selfIssued.
func forgedCA(t *testing.T, victim, signer *testutils.TestCA, selfIssued bool) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               victim.Cert.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          victim.Cert.SubjectKeyId,
	}
	parent := signer.Cert
	if selfIssued {
		// the name of the CA with the key of the signer
		parent = &x509.Certificate{
			Subject:      victim.Cert.Subject,
			RawSubject:   victim.Cert.RawSubject,
			PublicKey:    &signer.Key.PublicKey,
			SubjectKeyId: victim.Cert.SubjectKeyId,
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &victim.Key.PublicKey, signer.Key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

// shortKeyID returns the key identifier of the second method of RFC 5280
// section 4.2.1.2: 0100 and the least significant 60 bits of the SHA-1 of
// the key bits
func shortKeyID(_, keyBits []byte) []byte {
	sum := sha1.Sum(keyBits)
	short := append([]byte{}, sum[len(sum)-8:]...)
	short[0] = 0x40 | short[0]&0x0f
	return short
}

func TestKeyIDDerived(t *testing.T) {
	t.Parallel()

	root := testutils.NewTestCA(t, "KeyID Root", nil)
	tcases := []struct {
		name  string
		keyID func(spki, keyBits []byte) []byte
		exp   bool
	}{
		{"standard library", nil, true},
		{"sha1 of the key bits", func(_, bits []byte) []byte {
			sum := sha1.Sum(bits)
			return sum[:]
		}, true},
		// derived from the key, and too short to bind a CA to it: the second
		// method of RFC 5280 section 4.2.1.2
		{"60 bits of the sha1", shortKeyID, false},
		{"60 bits of the sha1 of the key info", func(spki, _ []byte) []byte {
			return shortKeyID(nil, spki)
		}, false},
		{"sha256 of the key bits", func(_, bits []byte) []byte {
			sum := sha256.Sum256(bits)
			return sum[:]
		}, true},
		{"truncated sha256 of the key bits", func(_, bits []byte) []byte {
			sum := sha256.Sum256(bits)
			return sum[:20]
		}, true},
		{"truncated sha384 of the key bits", func(_, bits []byte) []byte {
			sum := sha512.Sum384(bits)
			return sum[:20]
		}, true},
		{"truncated sha512 of the key bits", func(_, bits []byte) []byte {
			sum := sha512.Sum512(bits)
			return sum[:20]
		}, true},
		{"sha256 of the key info", func(spki, _ []byte) []byte {
			sum := sha256.Sum256(spki)
			return sum[:]
		}, true},
		{"sha1 of the key info", func(spki, _ []byte) []byte {
			sum := sha1.Sum(spki)
			return sum[:]
		}, true},
		{"chosen by the signer", func(_, _ []byte) []byte {
			return []byte("0123456789abcdefghij")
		}, false},
		{"the identifier of another key", func(_, _ []byte) []byte {
			return root.Cert.SubjectKeyId
		}, false},
		{"another truncation", func(_, bits []byte) []byte {
			sum := sha256.Sum256(bits)
			return sum[:16]
		}, false},
		// derived from the key, and longer than an issuer row keeps
		{"sha384 of the key bits", func(_, bits []byte) []byte {
			sum := sha512.Sum384(bits)
			return sum[:]
		}, false},
		{"sha512 of the key info", func(spki, _ []byte) []byte {
			sum := sha512.Sum512(spki)
			return sum[:]
		}, false},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := caWithKeyID(t, "KeyID CA", root, tc.keyID)
			require.NotEmpty(t, c.Cert.SubjectKeyId)
			assert.Equal(t, tc.exp, ca.KeyIDDerived(c.Cert))
			if tc.exp {
				assert.LessOrEqual(t, len(c.Cert.SubjectKeyId), ca.MaxKeyIDLen, "an identifier that is taken fits an issuer row")
			}
		})
	}

	assert.True(t, ca.KeyIDDerived(root.Cert), "the test CAs use the SHA-1 of the key")
	noID := *root.Cert
	noID.SubjectKeyId = nil
	assert.False(t, ca.KeyIDDerived(&noID), "a certificate without the extension")
	broken := *root.Cert
	broken.RawSubjectPublicKeyInfo = []byte{0x30, 0x01}
	assert.False(t, ca.KeyIDDerived(&broken))
}

func TestUpstreamIssuers(t *testing.T) {
	t.Parallel()

	orgID, projectID := xdb.NewID(11), xdb.NewID(12)
	root := testutils.NewTestCA(t, "Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream L1", root)
	l2 := testutils.NewTestCA(t, "Upstream L2", l1)

	t.Run("a root has none", func(t *testing.T) {
		t.Parallel()
		rows, skipped, err := ca.UpstreamIssuers(issuerRowOf(orgID, xdb.ID(0), root, pb.IssuerStatus_Active))
		require.NoError(t, err)
		assert.Empty(t, rows)
		assert.Empty(t, skipped)
	})

	t.Run("the chain of an issuing CA", func(t *testing.T) {
		t.Parallel()
		row := issuerRowOf(orgID, projectID, l2, pb.IssuerStatus_Active)
		// a certificate that is not on the way to the root is left out
		row.ChainPem += testutils.CertPEM(testutils.NewTestCA(t, "Unrelated", nil).Cert)
		rows, skipped, err := ca.UpstreamIssuers(row)
		require.NoError(t, err)
		assert.Empty(t, skipped)
		require.Len(t, rows, 2)

		up1, upRoot := rows[0], rows[1]
		assert.Equal(t, certutil.GetSubjectKeyID(l1.Cert), up1.Skid)
		assert.Equal(t, "upstream-"+up1.Skid[:16], up1.Label)
		assert.Equal(t, pb.AuthorityType_Intermediate, up1.Type)
		assert.Equal(t, pb.IssuerStatus_External, up1.Status)
		assert.Equal(t, orgID.UInt64(), up1.OrgID.UInt64())
		assert.True(t, up1.ProjectID.IsZero(), "an upstream CA is org-wide, whatever the project of the issuer")
		assert.True(t, up1.ID.IsZero(), "the DB gives the ID")
		assert.Equal(t, storedPEM(t, l1.Cert), up1.Pem)
		assert.Empty(t, up1.ChainPem)
		assert.Equal(t, storedPEM(t, root.Cert), up1.RootPem)
		assert.Equal(t, certutil.GetSubjectKeyID(root.Cert), up1.Ikid)
		assert.Empty(t, up1.KeyProvider)
		assert.Empty(t, up1.KeyID)
		assert.True(t, up1.CrlSign)
		assert.JSONEq(t, `{"CrlRenewal":"720h"}`, string(up1.Config))
		require.NoError(t, up1.Validate())

		assert.Equal(t, certutil.GetSubjectKeyID(root.Cert), upRoot.Skid)
		assert.Equal(t, pb.AuthorityType_Root, upRoot.Type)
		assert.Equal(t, pb.IssuerStatus_External, upRoot.Status)
		assert.Equal(t, storedPEM(t, root.Cert), upRoot.Pem)
		assert.Equal(t, storedPEM(t, root.Cert), upRoot.RootPem)
		assert.Empty(t, upRoot.ChainPem)
		require.NoError(t, upRoot.Validate())
	})

	t.Run("a longer chain keeps the intermediates", func(t *testing.T) {
		t.Parallel()
		l3 := testutils.NewTestCA(t, "Upstream L3", l2)
		rows, _, err := ca.UpstreamIssuers(issuerRowOf(orgID, xdb.ID(0), l3, pb.IssuerStatus_Active))
		require.NoError(t, err)
		require.Len(t, rows, 3)
		assert.Equal(t, certutil.GetSubjectKeyID(l2.Cert), rows[0].Skid)
		assert.Equal(t, storedPEM(t, l1.Cert), rows[0].ChainPem)
		assert.Equal(t, storedPEM(t, root.Cert), rows[0].RootPem)
		assert.Equal(t, certutil.GetSubjectKeyID(l1.Cert), rows[1].Skid)
		assert.Empty(t, rows[1].ChainPem)
		assert.Equal(t, certutil.GetSubjectKeyID(root.Cert), rows[2].Skid)
	})

	t.Run("a CA that changed its key", func(t *testing.T) {
		t.Parallel()
		// the new key is certified by the old one, under the same name
		newKey := testutils.NewTestCA(t, "Rollover Root", testutils.NewTestCA(t, "Rollover Root", nil))
		sub := testutils.NewTestCA(t, "Under Rollover Root", newKey)
		rows, skipped, err := ca.UpstreamIssuers(issuerRowOf(orgID, xdb.ID(0), sub, pb.IssuerStatus_Active))
		require.NoError(t, err)
		assert.Empty(t, skipped)
		require.Len(t, rows, 2)
		assert.Equal(t, certutil.GetSubjectKeyID(newKey.Cert), rows[0].Skid)
		assert.Equal(t, pb.AuthorityType_Intermediate, rows[0].Type)
		assert.Equal(t, storedPEM(t, newKey.Parent.Cert), rows[0].RootPem)
		assert.Equal(t, certutil.GetSubjectKeyID(newKey.Parent.Cert), rows[1].Skid)
		assert.Equal(t, pb.AuthorityType_Root, rows[1].Type)
	})

	t.Run("a key identifier that is not of the key", func(t *testing.T) {
		t.Parallel()
		chosen := caWithKeyID(t, "Chosen KeyID", root, func(_, _ []byte) []byte {
			return []byte("0123456789abcdefghij")
		})
		sub := testutils.NewTestCA(t, "Under Chosen", chosen)
		rows, skipped, err := ca.UpstreamIssuers(issuerRowOf(orgID, xdb.ID(0), sub, pb.IssuerStatus_Active))
		require.NoError(t, err)
		require.Len(t, rows, 1, "the root is taken, the CA with the chosen identifier is not")
		assert.Equal(t, certutil.GetSubjectKeyID(root.Cert), rows[0].Skid)
		assert.Equal(t, []string{chosen.Cert.Subject.String()}, skipped)
	})

	t.Run("a root that the holder of its key did not sign", func(t *testing.T) {
		t.Parallel()
		// the issuing CA is under the real L1. Its org names, as the root, a
		// certificate with the name and the public key of the L1 that its
		// own CA signed: every signature below it verifies
		attacker := testutils.NewTestCA(t, "Attacker", nil)
		for _, selfIssued := range []bool{false, true} {
			forged := forgedCA(t, l1, attacker, selfIssued)
			require.NoError(t, l2.Cert.CheckSignatureFrom(forged), "the key of the forged certificate is the key of the L1")
			require.False(t, ca.IsSelfSigned(forged))

			row := issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
			row.ChainPem, row.RootPem = "", testutils.CertPEM(forged)
			rows, skipped, err := ca.UpstreamIssuers(row)
			require.NoError(t, err)
			assert.Empty(t, rows, "self-issued %t: nothing vouches for the certificate, so it is not the one of the L1", selfIssued)
			assert.Equal(t, []string{l1.Cert.Subject.String()}, skipped)
		}

		// the same forgery of the root, above the real L1
		forged := forgedCA(t, root, attacker, true)
		row := issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
		row.RootPem = testutils.CertPEM(forged)
		rows, skipped, err := ca.UpstreamIssuers(row)
		require.NoError(t, err)
		assert.Empty(t, rows, "a chain without a root that signs itself gives nothing")
		assert.Equal(t, []string{l1.Cert.Subject.String(), root.Cert.Subject.String()}, skipped)
	})

	t.Run("a certificate of the chain with another key", func(t *testing.T) {
		t.Parallel()
		// a CA with the name and the key identifier of the L1, and its own
		// key: it did not sign the issuing CA, so it is not above it
		impostor := caWithKeyID(t, "Upstream L1", root, func(_, _ []byte) []byte {
			return l1.Cert.SubjectKeyId
		})
		require.Equal(t, l1.Cert.RawSubject, impostor.Cert.RawSubject)
		row := issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
		row.ChainPem = testutils.CertPEM(impostor.Cert) + row.ChainPem
		rows, skipped, err := ca.UpstreamIssuers(row)
		require.NoError(t, err)
		assert.Empty(t, skipped)
		require.Len(t, rows, 2)
		assert.Equal(t, storedPEM(t, l1.Cert), rows[0].Pem)
		assert.Equal(t, storedPEM(t, root.Cert), rows[1].Pem)

		// alone, it leads nowhere
		row.ChainPem = testutils.CertPEM(impostor.Cert)
		rows, skipped, err = ca.UpstreamIssuers(row)
		require.NoError(t, err)
		assert.Empty(t, rows)
		assert.Empty(t, skipped)
	})

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		row := issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
		row.Pem = "not a certificate"
		_, _, err := ca.UpstreamIssuers(row)
		assert.ErrorContains(t, err, "invalid issuer certificate")
		row = issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
		row.ChainPem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
		_, _, err = ca.UpstreamIssuers(row)
		assert.ErrorContains(t, err, "invalid issuer chain")
		// without its chain, nothing is above the issuer
		row = issuerRowOf(orgID, xdb.ID(0), l2, pb.IssuerStatus_Active)
		row.ChainPem, row.RootPem = "", "  "
		rows, skipped, err := ca.UpstreamIssuers(row)
		require.NoError(t, err)
		assert.Empty(t, rows)
		assert.Empty(t, skipped)
	})
}

// crlPEM returns the PEM of the DER of a CRL
func crlPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: ca.CrlPEMType, Bytes: der}))
}

// signCrl returns the CRL of the template, signed by the CA
func signCrl(t *testing.T, c *testutils.TestCA, template *x509.RevocationList) *x509.RevocationList {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, template, c.Cert, c.Key)
	require.NoError(t, err)
	crl, err := ca.ParseCrl(crlPEM(der))
	require.NoError(t, err)
	return crl
}

func TestParseCrl(t *testing.T) {
	t.Parallel()

	root := testutils.NewTestCA(t, "Parse CRL Root", nil)
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	}, root.Cert, root.Key)
	require.NoError(t, err)
	valid := crlPEM(der)

	crl, err := ca.ParseCrl(valid)
	require.NoError(t, err)
	assert.Equal(t, certutil.GetSubjectKeyID(root.Cert), ca.CrlIssuerKeyID(crl))
	crl, err = ca.ParseCrl(valid + "\n  \n")
	require.NoError(t, err, "white space after the block")
	assert.EqualValues(t, 1, crl.Number.Int64())
	assert.Empty(t, ca.CrlIssuerKeyID(&x509.RevocationList{}))

	tcases := []struct {
		name string
		text string
		exp  string
	}{
		{"empty", "", `the CRL is not a PEM "X509 CRL" block`},
		{"DER", string(der), `the CRL is not a PEM "X509 CRL" block`},
		{"a certificate", testutils.CertPEM(root.Cert), `the CRL is not a PEM "X509 CRL" block`},
		{"two CRLs", valid + valid, "the PEM has more than one block: a CRL is imported alone"},
		{"text after the CRL", valid + "trailing", "the PEM has more than one block: a CRL is imported alone"},
		{"not a CRL", crlPEM([]byte{0x30, 0x03, 0x02, 0x01, 0x01}), "the CRL does not parse: "},
		{"too large", valid + strings.Repeat(" ", ca.MaxCrlSize), "the CRL is larger than 2097152 bytes"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := ca.ParseCrl(tc.text)
			require.Error(t, err)
			assert.ErrorIs(t, err, ca.ErrInvalidCrl)
			assert.Contains(t, err.Error(), tc.exp)
		})
	}
}

func TestUpstreamCrl(t *testing.T) {
	t.Parallel()

	orgID := xdb.NewID(21)
	root := testutils.NewTestCA(t, "CRL Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "CRL Upstream L1", root)
	other := testutils.NewTestCA(t, "CRL Other L1", root)
	issuer := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_External)
	now := time.Now().UTC().Truncate(time.Second)

	template := func(mod func(tpl *x509.RevocationList)) *x509.RevocationList {
		tpl := &x509.RevocationList{
			Number:     big.NewInt(5),
			ThisUpdate: now.Add(-time.Hour),
			NextUpdate: now.Add(30 * 24 * time.Hour),
			RevokedCertificateEntries: []x509.RevocationListEntry{
				{
					SerialNumber:   big.NewInt(1001),
					RevocationTime: now.Add(-2 * time.Hour),
					ReasonCode:     1,
				},
			},
		}
		if mod != nil {
			mod(tpl)
		}
		return tpl
	}

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		crl := signCrl(t, l1, template(nil))
		m, err := ca.UpstreamCrl(issuer, nil, crl, now)
		require.NoError(t, err)
		assert.Equal(t, orgID.UInt64(), m.OrgID.UInt64())
		assert.True(t, m.ProjectID.IsZero())
		assert.Equal(t, issuer.ID.UInt64(), m.IssuerID.UInt64())
		assert.Equal(t, issuer.Skid, m.Ikid)
		assert.EqualValues(t, 5, m.CrlNumber)
		assert.Equal(t, now.Add(-time.Hour).UnixMilli(), m.ThisUpdate.UnixMilli())
		assert.Equal(t, now.Add(30*24*time.Hour).UnixMilli(), m.NextUpdate.UnixMilli())
		assert.Equal(t, issuer.Subject, m.Issuer)
		assert.Equal(t, crlPEM(crl.Raw), m.Pem)
		assert.Empty(t, m.Locations)
		m.ID = xdb.NewID(1)
		require.NoError(t, m.Validate())

		// newer than the stored one: a greater number, issued not before it
		current := &model.Crl{
			CrlNumber:  4,
			ThisUpdate: xdb.UTC(now.Add(-time.Hour)),
		}
		_, err = ca.UpstreamCrl(issuer, current, crl, now)
		require.NoError(t, err)
		// a few minutes of clock difference between the tiers are allowed
		ahead := signCrl(t, l1, template(func(tpl *x509.RevocationList) {
			tpl.ThisUpdate = now.Add(2 * time.Minute)
		}))
		_, err = ca.UpstreamCrl(issuer, nil, ahead, now)
		require.NoError(t, err)
	})

	t.Run("a removal entry", func(t *testing.T) {
		t.Parallel()
		// removeFromCRL is for a delta CRL: a complete one leaves the
		// certificate out (RFC 5280, 5.3.1)
		crl := signCrl(t, l1, template(func(tpl *x509.RevocationList) {
			tpl.RevokedCertificateEntries = append(tpl.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber:   big.NewInt(1002),
				RevocationTime: now.Add(-2 * time.Hour),
				ReasonCode:     int(pb.ReasonCode_RemoveFromCRL),
			})
		}))
		_, err := ca.UpstreamCrl(issuer, nil, crl, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.EqualError(t, err, "a complete CRL has no removal entry: the entry of certificate 1002 has the reason RemoveFromCRL")
	})

	t.Run("not newer", func(t *testing.T) {
		t.Parallel()
		crl := signCrl(t, l1, template(nil))
		for name, current := range map[string]*model.Crl{
			"its number 5 is not greater than 5": {
				CrlNumber:  5,
				ThisUpdate: xdb.UTC(now.Add(-2 * time.Hour)),
			},
			"its number 5 is not greater than 9": {
				CrlNumber:  9,
				ThisUpdate: xdb.UTC(now.Add(-2 * time.Hour)),
			},
			"before the stored one at": {
				CrlNumber:  4,
				ThisUpdate: xdb.UTC(now.Add(-time.Minute)),
			},
		} {
			_, err := ca.UpstreamCrl(issuer, current, crl, now)
			require.Error(t, err, name)
			assert.ErrorIs(t, err, ca.ErrCrlNotNewer, name)
			assert.NotErrorIs(t, err, ca.ErrInvalidCrl, name)
			assert.Contains(t, err.Error(), "the CRL is not newer than the stored one: ")
			assert.Contains(t, err.Error(), name)
		}
	})

	t.Run("the issuer", func(t *testing.T) {
		t.Parallel()
		crl := signCrl(t, l1, template(nil))

		withKey := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_Active)
		_, err := ca.UpstreamCrl(withKey, nil, crl, now)
		assert.EqualError(t, err, "the issuer is not an upstream CA")
		assert.NotErrorIs(t, err, ca.ErrInvalidCrl)

		broken := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_External)
		broken.Pem = "not a certificate"
		_, err = ca.UpstreamCrl(broken, nil, crl, now)
		assert.ErrorContains(t, err, "invalid issuer certificate")

		expired := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_External)
		expired.NotAfter = xdb.UTC(now.Add(-time.Minute))
		_, err = ca.UpstreamCrl(expired, nil, crl, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.EqualError(t, err, "the certificate of the upstream CA has expired")

		// the CRL of another CA, and of the CA above
		for _, signer := range []*testutils.TestCA{other, root} {
			foreign := signCrl(t, signer, template(nil))
			_, err = ca.UpstreamCrl(issuer, nil, foreign, now)
			assert.ErrorIs(t, err, ca.ErrInvalidCrl)
			assert.EqualError(t, err, "the CRL is not issued by "+issuer.Subject)
		}

		// the name and the key identifier of the CA, the key of another
		forged, err := x509.CreateRevocationList(rand.Reader, template(nil), l1.Cert, other.Key)
		require.NoError(t, err)
		parsed, err := ca.ParseCrl(crlPEM(forged))
		require.NoError(t, err)
		_, err = ca.UpstreamCrl(issuer, nil, parsed, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.ErrorContains(t, err, "the CRL is not signed by "+issuer.Subject)

		// a CA whose certificate does not allow it to sign CRLs, which
		// signs one with its key all the same: the standard library does
		// not sign it for the certificate as issued, so it is given a copy
		// with the key usage
		noCrlSign := caWithUsage(t, "No CRL Sign", root, nil, x509.KeyUsageCertSign)
		allowed := *noCrlSign.Cert
		allowed.KeyUsage |= x509.KeyUsageCRLSign
		der, err := x509.CreateRevocationList(rand.Reader, template(nil), &allowed, noCrlSign.Key)
		require.NoError(t, err)
		parsed, err = ca.ParseCrl(crlPEM(der))
		require.NoError(t, err)
		row := issuerRowOf(orgID, xdb.ID(0), noCrlSign, pb.IssuerStatus_External)
		assert.False(t, row.CrlSign)
		_, err = ca.UpstreamCrl(row, nil, parsed, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.ErrorContains(t, err, "the CRL is not signed by "+row.Subject)
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		ext := func(id asn1.ObjectIdentifier, critical bool) pkix.Extension {
			value, err := asn1.Marshal(1)
			require.NoError(t, err)
			return pkix.Extension{
				Id:       id,
				Critical: critical,
				Value:    value,
			}
		}
		tcases := []struct {
			name string
			mod  func(tpl *x509.RevocationList)
			exp  string
		}{
			{"number zero", func(tpl *x509.RevocationList) {
				tpl.Number = big.NewInt(0)
			}, "the CRL number 0 is not between 1 and the largest 63 bit number"},
			{"number too large", func(tpl *x509.RevocationList) {
				tpl.Number = new(big.Int).Lsh(big.NewInt(1), 70)
			}, "is not between 1 and the largest 63 bit number"},
			{"issued in the future", func(tpl *x509.RevocationList) {
				tpl.ThisUpdate = now.Add(time.Hour)
				tpl.NextUpdate = now.Add(48 * time.Hour)
			}, "the CRL is issued in the future: "},
			{"past its next update", func(tpl *x509.RevocationList) {
				tpl.ThisUpdate = now.Add(-48 * time.Hour)
				tpl.NextUpdate = now.Add(-time.Minute)
			}, "the CRL is past its next update: "},
			{"next update at now", func(tpl *x509.RevocationList) {
				tpl.NextUpdate = now
			}, "the CRL is past its next update: "},
			{"delta CRL", func(tpl *x509.RevocationList) {
				tpl.ExtraExtensions = []pkix.Extension{ext(testOidDeltaCrl, true)}
			}, "a delta CRL is not imported: the deployment serves complete CRLs"},
			{"issuing distribution point", func(tpl *x509.RevocationList) {
				tpl.ExtraExtensions = []pkix.Extension{ext(testOidIssuingDistPoint, true)}
			}, "a CRL with an issuing distribution point is not imported: the deployment serves complete CRLs"},
			{"issuing distribution point that is not critical", func(tpl *x509.RevocationList) {
				tpl.ExtraExtensions = []pkix.Extension{ext(testOidIssuingDistPoint, false)}
			}, "a CRL with an issuing distribution point is not imported"},
			{"unknown critical extension", func(tpl *x509.RevocationList) {
				tpl.ExtraExtensions = []pkix.Extension{ext(testOidPrivate, true)}
			}, "the CRL has a critical extension that is not processed: 1.3.6.1.4.1.99999.1"},
			{"indirect CRL", func(tpl *x509.RevocationList) {
				tpl.RevokedCertificateEntries[0].ExtraExtensions = []pkix.Extension{ext(testOidCertificateIssuer, true)}
			}, "an indirect CRL is not imported: it lists the certificates of another issuer"},
			{"unknown critical extension of an entry", func(tpl *x509.RevocationList) {
				tpl.RevokedCertificateEntries[0].ExtraExtensions = []pkix.Extension{ext(testOidPrivate, true)}
			}, "an entry of the CRL has a critical extension that is not processed: 1.3.6.1.4.1.99999.1"},
		}
		for _, tc := range tcases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				crl := signCrl(t, l1, template(tc.mod))
				_, err := ca.UpstreamCrl(issuer, nil, crl, now)
				require.Error(t, err)
				assert.ErrorIs(t, err, ca.ErrInvalidCrl)
				assert.NotErrorIs(t, err, ca.ErrCrlNotNewer)
				assert.Contains(t, err.Error(), tc.exp)
			})
		}

		// extensions that are not critical and not known are ignored, and
		// so is an empty CRL
		crl := signCrl(t, l1, template(func(tpl *x509.RevocationList) {
			tpl.ExtraExtensions = []pkix.Extension{ext(testOidPrivate, false)}
			tpl.RevokedCertificateEntries[0].ExtraExtensions = []pkix.Extension{ext(testOidPrivate, false)}
		}))
		_, err := ca.UpstreamCrl(issuer, nil, crl, now)
		require.NoError(t, err)
		empty := signCrl(t, l1, template(func(tpl *x509.RevocationList) {
			tpl.RevokedCertificateEntries = nil
		}))
		_, err = ca.UpstreamCrl(issuer, nil, empty, now)
		require.NoError(t, err)

		// a CRL without a number or a next update is not one the standard
		// library signs: the parsed form is changed instead
		noNumber := *signCrl(t, l1, template(nil))
		noNumber.Number = nil
		_, err = ca.UpstreamCrl(issuer, nil, &noNumber, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.EqualError(t, err, "the CRL has no number")
		noNext := *signCrl(t, l1, template(nil))
		noNext.NextUpdate = time.Time{}
		_, err = ca.UpstreamCrl(issuer, nil, &noNext, now)
		assert.ErrorIs(t, err, ca.ErrInvalidCrl)
		assert.EqualError(t, err, "the CRL has no next update")
	})
}
