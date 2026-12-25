package ca_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// the KMS emulator of `make start-localstack`
	kmsEmulatorAddr   = "localhost:54551"
	kmsEmulatorConfig = "../../etc/dev/kms/aws-dev-kms-unitest.yaml"
	// the SoftHSM token that `make hsmconfig` of xpki sets up, under the
	// home directory
	softHSMConfig  = ".xpki/softhsm_unittest.json"
	softHSMConf    = ".xpki/softhsm2pqc/softhsm2.conf"
	softHSMConfEnv = "SOFTHSM2_CONF"
)

// The key of an issuer and the key of the one that replaces it have one
// label, and the old key lives on until its issuer is destroyed: a provider
// must take the second key, tell the two apart by the URIs of the rows, and
// destroy one of them only.

func TestKeys_SameLabel_AWSKMS(t *testing.T) {
	conn, err := net.DialTimeout("tcp", kmsEmulatorAddr, time.Second)
	if err != nil {
		t.Skipf("the KMS emulator is not running: %v", err)
	}
	require.NoError(t, conn.Close())
	t.Setenv("AWS_ACCESS_KEY_ID", "notusedbyemulator")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "notusedbyemulator")

	cfg, err := cryptoprov.LoadTokenConfig(kmsEmulatorConfig)
	require.NoError(t, err)
	prov, err := awskmscrypto.KmsLoader(cfg)
	require.NoError(t, err)
	testSameLabel(t, prov)
}

func TestKeys_SameLabel_SoftHSM(t *testing.T) {
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	cfg := filepath.Join(home, softHSMConfig)
	_, err = os.Stat(cfg)
	if err != nil {
		t.Skipf("SoftHSM is not installed: %v", err)
	}
	if os.Getenv(softHSMConfEnv) == "" {
		t.Setenv(softHSMConfEnv, filepath.Join(home, softHSMConf))
	}
	prov, err := crypto11.ConfigureFromFile(cfg)
	require.NoError(t, err)
	testSameLabel(t, prov)
}

// Google KMS has no emulator: a key there is named by its ID, which is the
// label and a random suffix
func TestKeys_SameLabel_GCPKMS(t *testing.T) {
	t.Parallel()
	keyLabel := ca.KeyLabel(xdb.NewID(5), xdb.NewID(7), "issuing")
	label, id := gcpkmscrypto.KeyLabelAndID(keyLabel)
	label2, id2 := gcpkmscrypto.KeyLabelAndID(keyLabel)
	assert.Equal(t, label, label2)
	assert.NotEqual(t, id, id2)
}

// testSameLabel generates two keys with one label in the provider
func testSameLabel(t *testing.T, prov cryptoprov.Provider) {
	if closer, ok := prov.(io.Closer); ok {
		t.Cleanup(func() { assert.NoError(t, closer.Close()) })
	}
	keys := newKeys(t, nil, prov)
	kp := keys.KeyProviders()[0]
	// a label of this run: the provider keeps the keys of an interrupted one
	keyLabel := ca.KeyLabel(xdb.NewID(5), xdb.NewID(7), "renewed-"+rand.Text())

	generate := func(id uint64) (*model.Issuer, crypto.PublicKey) {
		_, signer, ref, err := keys.Generate(t.Context(), kp, keyLabel, &pb.KeySpec{Algo: ca.KeyAlgoECDSA, Size: csr.CurveP256},
			&csr.CertificateRequest{CommonName: "Renewed CA"})
		require.NoError(t, err)
		row := &model.Issuer{ID: xdb.NewID(id)}
		ref.Apply(row)
		require.True(t, ca.IsKeyURI(row.KeyID), "the provider keeps the key")
		return row, signer.Public()
	}
	digest := sha256.Sum256([]byte("to be signed"))
	sign := func(row *model.Issuer) ([]byte, error) {
		signer, err := keys.Signer(t.Context(), row)
		if err != nil {
			return nil, err
		}
		return signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	}
	signs := func(row *model.Issuer, pub crypto.PublicKey) {
		t.Helper()
		sig, err := sign(row)
		require.NoError(t, err)
		cert := &x509.Certificate{PublicKey: pub}
		assert.NoError(t, cert.CheckSignature(x509.ECDSAWithSHA256, []byte("to be signed"), sig))
	}

	replaced, replacedPub := generate(101)
	renewed, renewedPub := generate(102)
	destroyed := false
	t.Cleanup(func() {
		// the context of the test is done
		ctx := context.WithoutCancel(t.Context())
		if !destroyed {
			assert.NoError(t, keys.Destroy(ctx, replaced))
		}
		assert.NoError(t, keys.Destroy(ctx, renewed))
	})
	assert.NotEqual(t, replaced.KeyID, renewed.KeyID)
	assert.False(t, ca.PublicKeysEqual(replacedPub, renewedPub))
	signs(replaced, replacedPub)
	signs(renewed, renewedPub)

	require.NoError(t, keys.Destroy(t.Context(), replaced))
	destroyed = true
	_, err := sign(replaced)
	assert.Error(t, err, "a destroyed key does not sign")
	signs(renewed, renewedPub)
}
