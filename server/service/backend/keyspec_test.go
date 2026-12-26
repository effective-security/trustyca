package backend

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// signedCAPEM returns the PEM of a CA certificate of the key, signed by the
// parent
func signedCAPEM(t testing.TB, key *ecdsa.PrivateKey, parent *testutils.TestCA) string {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "Import L1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.Cert, &key.PublicKey, parent.Key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestService_ImportIssuer_KeySpec covers the key that an imported issuer
// reports: the one of its certificate as it is, and whether a request for a
// new issuer may name it. The service imports a key of a curve that it does
// not generate.
func TestService_ImportIssuer_KeySpec(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		curve       elliptic.Curve
		size        int32
		unsupported bool
	}{
		{
			name:  "P-384",
			curve: elliptic.P384(),
			size:  384,
		},
		{
			name:        "P-521",
			curve:       elliptic.P521(),
			size:        521,
			unsupported: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			tca := newTestCA(t, ctrl)
			svc := tca.service()
			ctx := testCtx("42", "1")
			root := testutils.NewTestCA(t, "Import Root", nil)
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			storeIssuer(tca, nil)
			res, err := svc.ImportIssuer(ctx, &privpb.ImportIssuerRequest{
				Label:       "BYO",
				Type:        pb.AuthorityType_Issuing,
				Certificate: signedCAPEM(t, key, root),
				Root:        testutils.CertPEM(root.Cert),
				KeyPem:      keyPEM(t, key),
			})
			require.NoError(t, err)
			require.NotNil(t, res.KeySpec)
			assert.Equal(t, core.KeyAlgoECDSA, res.KeySpec.Algo)
			assert.Equal(t, tc.size, res.KeySpec.Size)
			assert.Equal(t, tc.unsupported, res.KeySpecUnsupported)
			// the report is the check of a registration
			_, _, err = core.KeySpec(res.KeySpec)
			assert.Equal(t, tc.unsupported, err != nil, "%v", err)

			read, err := svc.GetIssuer(ctx, &privpb.GetIssuerRequest{ID: res.ID})
			require.NoError(t, err)
			assert.Equal(t, tc.unsupported, read.KeySpecUnsupported)
		})
	}
}
