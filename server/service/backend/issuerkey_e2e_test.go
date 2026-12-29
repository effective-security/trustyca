package backend_test

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// keyRegistered is the answer for a key that an issuer has
const keyRegistered = "issuer key is already registered"

// rootByKeyDigest returns a self-signed root of the key whose subject key
// identifier is the SHA-256 of the SubjectPublicKeyInfo, which is another
// method than the one of the roots of the tests
func rootByKeyDigest(t *testing.T, key crypto.Signer, cn string) *x509.Certificate {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	skid := sha256.Sum256(spki)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skid[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

// TestService_ImportIssuer_OneKey_EndToEnd imports, over the configured
// database, a key that an issuer has with a certificate that names it by
// another key identifier: it is refused as the key of an issuer, whichever
// org or label, and also after that issuer is archived, so that no issuer
// loses its key when another one is destroyed
func TestService_ImportIssuer_OneKey_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, false)
	o := e.org(t, svc, "One Key")
	other := e.org(t, svc, "One Key Other")

	first := testutils.NewTestCA(t, "One Key Root", nil)
	der, err := x509.MarshalPKCS8PrivateKey(first.Key)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	held, err := svc.ImportIssuer(o.ctx, &privpb.ImportIssuerRequest{
		Label:       "ONE_KEY",
		Type:        pb.AuthorityType_Root,
		Certificate: testutils.CertPEM(first.Cert),
		KeyPem:      keyPEM,
	})
	require.NoError(t, err)

	again := rootByKeyDigest(t, first.Key, "One Key Root Again")
	require.NotEqual(t, first.Cert.SubjectKeyId, again.SubjectKeyId)
	refused := func(t *testing.T) {
		t.Helper()
		for _, org := range []*ownerOrg{o, other} {
			_, err := svc.ImportIssuer(org.ctx, &privpb.ImportIssuerRequest{
				Label:       "ONE_KEY_AGAIN",
				Type:        pb.AuthorityType_Root,
				Certificate: testutils.CertPEM(again),
				KeyPem:      keyPEM,
			})
			requireStatus(t, err, codes.AlreadyExists, keyRegistered)
		}
	}
	refused(t)

	archived, err := svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: held.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, archived.Status)
	refused(t)
}
