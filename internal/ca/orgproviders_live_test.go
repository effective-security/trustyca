package ca_test

import (
	"context"
	"crypto"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The variables of the tests against the real clouds, which are skipped
// without them. The emulators of the local stack have no STS and take any
// credentials, so only these tests cover a role and a service account. The
// README says how to run them.
const (
	// liveAWSRole is the ARN of a role that requires liveAWSExternalID, and
	// liveAWSOpenRole of one that requires none (optional). The process signs
	// in as liveAWSPrincipal, with the default credentials of the AWS SDK
	liveAWSRole       = "TRUSTYCA_LIVE_AWS_ROLE_ARN"
	liveAWSExternalID = "TRUSTYCA_LIVE_AWS_EXTERNAL_ID"
	liveAWSPrincipal  = "TRUSTYCA_LIVE_AWS_PRINCIPAL"
	liveAWSRegion     = "TRUSTYCA_LIVE_AWS_REGION"
	liveAWSOpenRole   = "TRUSTYCA_LIVE_AWS_OPEN_ROLE_ARN"
	// liveGCPKeyFile is the path of the key file of a service account that
	// has access to liveGCPKeyRing
	liveGCPKeyRing = "TRUSTYCA_LIVE_GCP_KEY_RING"
	liveGCPKeyFile = "TRUSTYCA_LIVE_GCP_KEY_FILE"
	// liveCreateKey is set to 1 to make a key in the account, sign with it
	// and destroy it, which the cloud does days later
	liveCreateKey = "TRUSTYCA_LIVE_CREATE_KEY"
)

// liveEnv returns the values of the variables, and skips the test when one is
// not set
func liveEnv(t *testing.T, names ...string) []string {
	t.Helper()
	vals := make([]string, len(names))
	for i, name := range names {
		vals[i] = os.Getenv(name)
		if vals[i] == "" {
			t.Skipf("%s is not set", name)
		}
	}
	return vals
}

// newLiveFixture is an orgFixture over the real clouds
func newLiveFixture(t *testing.T, principal string) *orgFixture {
	t.Helper()
	return newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		cfg.AWSPrincipal = principal
		cfg.Load = destroyAfter(t, cryptoprov.LoadProviderWithCredentials)
		cfg.CheckRole = nil
		cfg.Account = nil
	})
}

// destroyTimeout bounds the destruction of a key after a test
const destroyTimeout = time.Minute

// loadProvider loads a crypto provider with the credentials of an org
type loadProvider = func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error)

// destroyAfter returns the loader with providers that destroy each key they
// make after the test, also when the test fails right after the key is made.
// A provider the test has can be closed by then, so another one does it. A key
// that its provider destroyed before is left alone.
func destroyAfter(t testing.TB, load loadProvider) loadProvider {
	var destroyed sync.Map
	return func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
		prov, err := load(cfg, creds)
		if err != nil {
			return nil, err
		}
		km, ok := prov.(cryptoprov.KeyManager)
		if !ok {
			return nil, errors.New("the provider does not manage keys")
		}
		return &temporaryKeys{
			Provider:   prov,
			KeyManager: km,
			destroyed:  &destroyed,
			destroy: func(keyID string) {
				t.Cleanup(func() {
					if _, ok := destroyed.Load(keyID); ok {
						return
					}
					// the context of the test has ended
					ctx, cancel := context.WithTimeout(context.Background(), destroyTimeout)
					defer cancel()
					err := destroyKey(ctx, load, cfg, creds, keyID)
					if err != nil {
						t.Errorf("destroy the key %s by hand: %v", keyID, err)
					}
				})
			},
		}, nil
	}
}

// destroyKey destroys a key with a provider of its own
func destroyKey(ctx context.Context, load loadProvider, cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials, keyID string) error {
	prov, err := load(cfg, creds)
	if err != nil {
		return err
	}
	if c, ok := prov.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	return prov.(cryptoprov.KeyManager).DestroyKey(ctx, keyID)
}

// temporaryKeys is a crypto provider that has each key it makes destroyed
type temporaryKeys struct {
	cryptoprov.Provider
	cryptoprov.KeyManager
	// destroy has the key destroyed after the test
	destroy func(keyID string)
	// destroyed has the IDs of the keys that were destroyed before that
	destroyed *sync.Map
}

func (p *temporaryKeys) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	priv, err := p.Provider.GenerateKey(ctx, req)
	if err != nil {
		// the providers of xpki leave no key behind then
		return nil, err
	}
	// makes no request, and knows every key that its provider made
	keyID, _, err := p.IdentifyKey(ctx, priv)
	if err != nil {
		return nil, errors.WithMessagef(err, "destroy the key with the label %s by hand", req.Label)
	}
	p.destroy(keyID)
	return priv, nil
}

func (p *temporaryKeys) DestroyKey(ctx context.Context, keyID string) error {
	err := p.KeyManager.DestroyKey(ctx, keyID)
	if err != nil {
		return err
	}
	p.destroyed.Store(keyID, true)
	return nil
}

// Close ends the client of the provider
func (p *temporaryKeys) Close() error {
	c, ok := p.Provider.(io.Closer)
	if !ok {
		return nil
	}
	return c.Close()
}

// signlessClient is a cloud whose credentials make keys and may not use them
type signlessClient struct {
	*cloudClient
}

func (p *signlessClient) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	priv, err := p.cloudClient.GenerateKey(ctx, req)
	if err != nil {
		return nil, err
	}
	return &refusedSigner{Signer: priv.(crypto.Signer)}, nil
}

func (p *signlessClient) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	if refused, ok := key.(*refusedSigner); ok {
		key = refused.Signer
	}
	return p.cloudClient.IdentifyKey(ctx, key)
}

// refusedSigner is a key that the cloud does not sign with
type refusedSigner struct {
	crypto.Signer
}

func (*refusedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.WithStack(&cloudError{code: kmsDeniedCode})
}

// TestDestroyAfter covers a live test that fails between the key and its first
// signature: the keys it made are destroyed, once, and no other
func TestDestroyAfter(t *testing.T) {
	t.Parallel()
	account := &cloudAccount{Provider: inmemcrypto.NewProvider()}
	keyIDs := func() []string {
		list, err := account.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
		require.NoError(t, err)
		var ids []string
		for _, key := range list.Keys {
			ids = append(ids, key.ID)
		}
		return ids
	}
	_, err := account.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: "kept",
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	kept := keyIDs()
	require.Len(t, kept, 1)

	t.Run("failed", func(t *testing.T) {
		f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
			load := cfg.Load
			cfg.Load = destroyAfter(t, func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
				prov, err := load(cfg, creds)
				if err != nil {
					return nil, err
				}
				client := prov.(*cloudClient)
				client.account = account
				return &signlessClient{cloudClient: client}, nil
			})
		})
		f.role(5, 1, ownKMS)
		kp, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(1), pb.AuthorityType_Root)
		require.NoError(t, err)
		profile, err := pbconv.ProfileFromPb(rootProfileDef(rootProfile))
		require.NoError(t, err)
		_, err = f.keys.NewRootIssuer(f.ctx, &ca.IssuerRequest{
			OrgID:    xdb.NewID(1),
			Label:    "root",
			Type:     pb.AuthorityType_Root,
			Subject:  &csr.X509Subject{CommonName: "root"},
			Provider: kp,
		}, rootProfile, profile)
		require.ErrorContains(t, err, "cloud says no")
		require.Equal(t, kept, keyIDs(), "the key of a root that is not made is destroyed at once")
		_, err = kp.Provider.GenerateKey(f.ctx, &cryptoprov.GenerateKeyRequest{
			Label: "left",
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		require.NoError(t, err)
		require.Len(t, keyIDs(), 2, "the key is there until the end of the test")
		// the provider the test used is of no use by then
		f.orgs.Forget(1, 5)
	})
	assert.Equal(t, kept, keyIDs())
}

// requireKey makes a root with its key in the key provider, when the
// environment asks for it; destroyAfter destroys the key
func (f *orgFixture) requireKey(row *model.KeyProvider) {
	f.t.Helper()
	if os.Getenv(liveCreateKey) != "1" {
		f.t.Logf("no key is made: %s is not 1", liveCreateKey)
		return
	}
	root := f.ownRoot(row.OrgID.UInt64(), row.Name, "live-test")
	assert.Equal(f.t, row.ID, root.KeyProviderID)
	_, err := f.keys.Signer(f.ctx, root)
	require.NoError(f.t, err)
	// the key is the one of the certificate, with the credentials of the row
	_, err = f.orgs.Verify(f.ctx, row, root)
	require.NoError(f.t, err)
}

// TestLive_AWSRole verifies a role of an AWS account and checks it again
func TestLive_AWSRole(t *testing.T) {
	env := liveEnv(t, liveAWSRole, liveAWSExternalID, liveAWSPrincipal, liveAWSRegion)
	f := newLiveFixture(t, env[2])
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)
	register := func(id uint64, arn, externalID string) *model.KeyProvider {
		row, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
			ID:     xdb.NewID(id),
			OrgID:  xdb.NewID(1),
			Name:   ownKMS,
			Cloud:  pb.KeyProviderCloud_AWS,
			Region: env[3],
		})
		require.NoError(t, err)
		// the role trusts an ID that was chosen before the test
		row.ExternalID = externalID
		return f.active(row, &pb.KeyProviderCredentials{RoleARN: arn})
	}

	row := register(5, env[0], env[1])
	_, err := f.orgs.Verify(f.ctx, row, nil)
	require.NoError(t, err)
	res, err := checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Passed: 1}, res)
	f.requireKey(row)

	// the wrong external ID is denied
	denied := register(5, env[0], secretMarker)
	_, err = f.orgs.Verify(f.ctx, denied, nil)
	require.ErrorIs(t, err, ca.ErrKeyProviderAccess)
	res, err = checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Denied: 1}, res)

	openRole := os.Getenv(liveAWSOpenRole)
	if openRole == "" {
		t.Logf("no open role is checked: %s is not set", liveAWSOpenRole)
		return
	}
	open := register(5, openRole, env[1])
	_, err = f.orgs.Verify(f.ctx, open, nil)
	require.ErrorContains(t, err, "must require the external ID")
	res, err = checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Open: 1}, res)
}

// TestLive_GCPServiceAccount verifies the key of a Google service account
func TestLive_GCPServiceAccount(t *testing.T) {
	env := liveEnv(t, liveGCPKeyRing, liveGCPKeyFile)
	key, err := os.ReadFile(env[1])
	require.NoError(t, err)
	f := newLiveFixture(t, "")
	row, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
		ID:      xdb.NewID(6),
		OrgID:   xdb.NewID(1),
		Name:    ownKMS,
		Cloud:   pb.KeyProviderCloud_GCP,
		KeyRing: env[0],
	})
	require.NoError(t, err)
	row = f.active(row, &pb.KeyProviderCredentials{ServiceAccountKey: string(key)})
	_, err = f.orgs.Verify(f.ctx, row, nil)
	require.NoError(t, err)
	f.requireKey(row)
}
