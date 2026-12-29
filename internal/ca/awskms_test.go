package ca_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// the Region and the credentials of the KMS emulator, which checks
	// neither
	kmsEmulatorRegion = "us-west-2"
	kmsEmulatorSecret = "notusedbyemulator"
	// the prefix of the alias that AWS KMS has for the label of a key
	kmsAliasPrefix = "alias/"
	// the resource of a key in its ARN, before its ID
	kmsKeyResource = "key/"
)

// kmsEmulator returns the AWS KMS provider of the emulator of
// `make start-localstack`. Without the emulator the test is skipped, and
// fails where the fixtures are required.
func kmsEmulator(t *testing.T) cryptoprov.Provider {
	t.Helper()
	conn, err := net.DialTimeout("tcp", kmsEmulatorAddr, time.Second)
	if err != nil {
		if os.Getenv(testutils.IntegrationEnv) == testutils.IntegrationRequired {
			require.NoError(t, err, "the KMS emulator is required")
		}
		t.Skipf("the KMS emulator is not running: %v", err)
	}
	require.NoError(t, conn.Close())
	t.Setenv("AWS_ACCESS_KEY_ID", kmsEmulatorSecret)
	t.Setenv("AWS_SECRET_ACCESS_KEY", kmsEmulatorSecret)

	cfg, err := cryptoprov.LoadTokenConfig(kmsEmulatorConfig)
	require.NoError(t, err)
	prov, err := awskmscrypto.KmsLoader(cfg)
	require.NoError(t, err)
	return prov
}

// kmsEmulatorClient returns a client of the KMS emulator for what the
// provider does not do: it moves no alias
func kmsEmulatorClient() *kms.Client {
	return kms.New(kms.Options{
		Region:       kmsEmulatorRegion,
		BaseEndpoint: aws.String("http://" + kmsEmulatorAddr),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{
				AccessKeyID:     kmsEmulatorSecret,
				SecretAccessKey: kmsEmulatorSecret,
			}, nil
		}),
	})
}

// TestKeys_ImportIssuer_AWSKMSAlias imports an issuer by the alias of its key
// in AWS KMS: the row has the ID of the key, and the issuer keeps its key when
// the alias is moved to another key
func TestKeys_ImportIssuer_AWSKMSAlias(t *testing.T) {
	prov := kmsEmulator(t)
	if closer, ok := prov.(io.Closer); ok {
		t.Cleanup(func() { assert.NoError(t, closer.Close()) })
	}
	f := newFixtureOver(t, prov)
	km, ok := prov.(cryptoprov.KeyManager)
	require.True(t, ok)
	org, none := xdbID(2401), xdb.ID(0)
	// a label of this run: the emulator keeps the keys of an interrupted one
	label := importedLabel + "-" + rand.Text()
	keyLabel := ca.KeyLabel(org, none, label)
	alias := kmsAliasPrefix + keyLabel
	newKey := func() (crypto.Signer, string) {
		t.Helper()
		priv, err := prov.GenerateKey(f.ctx, &cryptoprov.GenerateKeyRequest{
			Label: keyLabel,
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		require.NoError(t, err)
		keyID, _, err := prov.IdentifyKey(f.ctx, priv)
		require.NoError(t, err)
		t.Cleanup(func() {
			// the context of the test is done
			assert.NoError(t, km.DestroyKey(context.WithoutCancel(f.ctx), keyID))
		})
		return priv.(crypto.Signer), keyID
	}
	// the provider gives the alias of the label to the first key
	key, keyID := newKey()
	_, movedTo := newKey()
	require.NotContains(t, keyID, kmsAliasPrefix)
	keyURI, _, err := prov.ExportKey(f.ctx, keyID)
	require.NoError(t, err)
	aliasURI, _, err := prov.ExportKey(f.ctx, alias)
	require.NoError(t, err)
	require.NotEqual(t, keyURI, aliasURI)
	cert := newSelfSignedCA(t, key, "Imported Root")

	m, err := f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       org,
		Label:       label,
		Type:        pb.AuthorityType_Root,
		Certificate: cert,
		KeyURI:      aliasURI,
	})
	require.NoError(t, err)
	assert.Equal(t, keyURI, m.KeyID, "the ID of the key, not its alias")
	// the ARN of the key names its account, and the ARN of the alias too: it
	// gives the ID of a key that the provider has under it
	described, err := km.KeyInfo(f.ctx, keyID, 0)
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(described.Name, kmsKeyResource+keyID), "the ARN of the key: %s", described.Name)
	aliasARNURI, _, err := prov.ExportKey(f.ctx, strings.TrimSuffix(described.Name, kmsKeyResource+keyID)+alias)
	require.NoError(t, err)
	byAliasARN, err := f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       org,
		Label:       label,
		Type:        pb.AuthorityType_Root,
		Certificate: cert,
		KeyURI:      aliasARNURI,
	})
	require.NoError(t, err)
	assert.Equal(t, keyURI, byAliasARN.KeyID, "the ID of the key, not the ARN of its alias")
	row := registerRoot(t, f, m)
	f.profile(org, none, peerProfileDef(peerProfile, label, "1h"))
	crt, err := certutil.ParseFromPEM([]byte(cert))
	require.NoError(t, err)

	_, err = kmsEmulatorClient().UpdateAlias(f.ctx, &kms.UpdateAliasInput{
		AliasName:   aws.String(alias),
		TargetKeyId: aws.String(movedTo),
	})
	require.NoError(t, err)
	moved, err := km.KeyInfo(f.ctx, alias, 0)
	require.NoError(t, err)
	require.Equal(t, movedTo, moved.ID, "the alias gives the other key")

	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
	require.NoError(t, err)
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "leaf"),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(crt))
	crl, published, err := ca.NewCrlPublisher(f.db, f.registry).PublishCrl(f.ctx, row, true)
	require.NoError(t, err)
	assert.True(t, published)
	parseCRL(t, crl, row)

	// the ARN of the key gives that key only, and names its account: it stays
	arnURI, _, err := prov.ExportKey(f.ctx, described.Name)
	require.NoError(t, err)
	byARN, err := f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       org,
		Label:       label,
		Type:        pb.AuthorityType_Root,
		Certificate: cert,
		KeyURI:      arnURI,
	})
	require.NoError(t, err)
	assert.Equal(t, arnURI, byARN.KeyID)

	// and the alias does not import the certificate any more
	_, err = f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       org,
		Label:       label,
		Type:        pb.AuthorityType_Root,
		Certificate: cert,
		KeyURI:      aliasURI,
	})
	require.ErrorContains(t, err, "key does not match the certificate")
}
