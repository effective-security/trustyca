package ca_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Values of the key providers of the test orgs
const (
	ownKMS       = "own-kms"
	awsRegion    = "us-west-2"
	gcpKeyRing   = "projects/acme-prod/locations/europe-west1/keyRings/ca"
	awsPrincipal = "arn:aws:iam::210987654321:role/trustyca-signer"
	orgRoleARN   = "arn:aws:iam::123456789012:role/trustyca"
	secretMarker = "do-not-show-this-secret"
	accountA     = "AKIAAAAAAAAAAAAAAAAA"
	accountB     = "AKIABBBBBBBBBBBBBBBB"
	accountANext = "AKIAAAAAAAAAAAAAAAA2"
	unknownKeyID = "AKIAZZZZZZZZZZZZZZZZ"
	lockedKeyID  = "AKIALLLLLLLLLLLLLLLL"
	// the IDs of the AWS accounts of A, which has the role, and of B
	accountAID    = "123456789012"
	accountBID    = "345678901234"
	kmsDeniedCode = "AccessDeniedException"
)

// cloudError is the answer of a cloud that refuses a request
type cloudError struct {
	code string
}

func (e *cloudError) Error() string     { return "cloud says no: " + secretMarker }
func (e *cloudError) ErrorCode() string { return e.code }

// cloudAccount is the KMS of an account
type cloudAccount struct {
	*inmemcrypto.Provider
	requests atomic.Int64
}

// fakeCloud has the accounts that credentials sign in to
type fakeCloud struct {
	mu       sync.Mutex
	accounts map[string]*cloudAccount
	configs  []cryptoprov.TokenConfig
	opened   []*cloudClient
	// roleErr is the answer of the check of a role
	roleErr   error
	roleCheck []*cryptoprov.AWSCredentials
}

func newFakeCloud() *fakeCloud {
	a := &cloudAccount{Provider: inmemcrypto.NewProvider()}
	return &fakeCloud{
		accounts: map[string]*cloudAccount{
			accountA:     a,
			accountANext: a,
			accountB:     {Provider: inmemcrypto.NewProvider()},
			orgRoleARN:   a,
		},
	}
}

func (c *fakeCloud) load(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	client := &cloudClient{cfg: cfg}
	if creds.AWS != nil {
		client.account = c.accounts[creds.AWS.AccessKeyID+creds.AWS.RoleARN]
	}
	c.configs = append(c.configs, cfg)
	c.opened = append(c.opened, client)
	return client, nil
}

func (c *fakeCloud) checkRole(_ context.Context, _ cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roleCheck = append(c.roleCheck, creds)
	return c.roleErr
}

// accountID is the STS of the cloud. The locked key signs in to account A and
// may not use its KMS.
func (c *fakeCloud) accountID(_ context.Context, region string, creds *cryptoprov.AWSCredentials) (string, error) {
	if region != awsRegion {
		return "", errors.New("another region: " + region)
	}
	switch creds.AccessKeyID {
	case accountA, accountANext, lockedKeyID:
		return accountAID, nil
	case accountB:
		return accountBID, nil
	}
	return "", errors.WithStack(&cloudError{code: "InvalidClientTokenId"})
}

// open returns how many clients are not closed
func (c *fakeCloud) open() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	count := 0
	for _, client := range c.opened {
		if !client.closed.Load() {
			count++
		}
	}
	return count
}

// cloudClient is a crypto provider signed in to an account; without one the
// account refuses every request
type cloudClient struct {
	cryptoprov.Provider
	cfg     cryptoprov.TokenConfig
	account *cloudAccount
	closed  atomic.Bool
}

func (p *cloudClient) request() error {
	if p.closed.Load() {
		return awskmscrypto.ErrClosed
	}
	if p.account == nil {
		return errors.WithStack(&cloudError{code: kmsDeniedCode})
	}
	p.account.requests.Add(1)
	return nil
}

func (p *cloudClient) Manufacturer() string          { return p.cfg.Manufacturer() }
func (p *cloudClient) Model() string                 { return p.cfg.Model() }
func (p *cloudClient) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypeAWS }

func (p *cloudClient) Close() error {
	p.closed.Store(true)
	return nil
}

func (p *cloudClient) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	if err := p.request(); err != nil {
		return nil, err
	}
	return p.account.GenerateKey(ctx, req)
}

func (p *cloudClient) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if err := p.request(); err != nil {
		return nil, err
	}
	return p.account.GetKey(ctx, keyID)
}

func (p *cloudClient) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	return p.account.IdentifyKey(ctx, key)
}

func (p *cloudClient) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	return inmemURI(p, keyID), nil, nil
}

func (p *cloudClient) ListKeys(ctx context.Context, req *cryptoprov.ListKeysRequest) (*cryptoprov.ListKeysResponse, error) {
	if err := p.request(); err != nil {
		return nil, err
	}
	return p.account.ListKeys(ctx, req)
}

func (p *cloudClient) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	if err := p.request(); err != nil {
		return nil, err
	}
	return p.account.KeyInfo(ctx, keyID, fields)
}

func (p *cloudClient) DestroyKey(ctx context.Context, keyID string) error {
	if err := p.request(); err != nil {
		return err
	}
	return p.account.DestroyKey(ctx, keyID)
}

// maxTestProviders is the largest ID of a key provider that is listed
const maxTestProviders = 300

// The reads of the key providers that providerRows counts and holds, by the
// ID of the row and by the ID of the org (idArg)
const (
	readGetKeyProvider     = "GetKeyProvider"
	readGetOrgKeyProviders = "GetOrgKeyProviders"
)

// idArg is the ID of a row or of an org as the argument of a read
func idArg(id uint64) string {
	return strconv.FormatUint(id, 10)
}

// providerRows is the store of the key providers. Its reads are counted and
// can be held once they have their rows (heldReader).
type providerRows struct {
	heldReader

	mu   sync.Mutex
	rows map[uint64]model.KeyProvider
	err  error
	// setErr fails SetKeyProviderCheck when set, and events are the ones it
	// stored
	setErr error
	events []*model.Event
}

func (s *providerRows) put(row *model.KeyProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rows[row.ID.UInt64()] = *row
}

func (s *providerRows) GetKeyProvider(_ context.Context, orgID, id uint64) (*model.KeyProvider, error) {
	row, err := s.keyProvider(orgID, id)
	s.read(readGetKeyProvider, idArg(id))
	return row, err
}

// keyProvider is GetKeyProvider without the count and the wait
func (s *providerRows) keyProvider(orgID, id uint64) (*model.KeyProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, ok := s.rows[id]
	if s.err != nil {
		return nil, s.err
	}
	if !ok || row.OrgID.UInt64() != orgID {
		return nil, xdb.CheckNotFoundError(sql.ErrNoRows, "key_provider", id)
	}
	return &row, nil
}

func (s *providerRows) GetOrgKeyProviders(_ context.Context, orgID uint64) (model.KeyProviderSlice, error) {
	rows, err := s.orgKeyProviders(orgID)
	s.read(readGetOrgKeyProviders, idArg(orgID))
	return rows, err
}

// orgKeyProviders is GetOrgKeyProviders without the count and the wait
func (s *providerRows) orgKeyProviders(orgID uint64) (model.KeyProviderSlice, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	var list model.KeyProviderSlice
	for id := range uint64(100) {
		if row, ok := s.rows[id]; ok && row.OrgID.UInt64() == orgID {
			list = append(list, &row)
		}
	}
	return list, nil
}

func (s *providerRows) ListRoleKeyProviders(_ context.Context, req *query.ListRoleKeyProvidersRequest) (*model.KeyProviderResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	// a page has one row, so that every run reads several
	res := &model.KeyProviderResult{}
	for id := uint64(maxTestProviders); id > 0; id-- {
		row, ok := s.rows[id]
		if !ok || row.Status != pb.KeyProviderStatus_Active || row.Credentials != "" {
			continue
		}
		if last := req.Cursor.LastID(); last != 0 && id >= last {
			continue
		}
		if len(res.Rows) == 1 {
			res.HasNextPage = true
			res.Cursor = query.EncodeCursor(res.Rows[0].ID)
			break
		}
		res.Rows = append(res.Rows, &row)
	}
	return res, nil
}

func (s *providerRows) SetKeyProviderCheck(_ context.Context, req *query.SetKeyProviderCheckRequest, evt *model.Event) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setErr != nil {
		return false, s.setErr
	}
	row, ok := s.rows[req.ID]
	if !ok || row.OrgID.UInt64() != req.OrgID || !row.UpdatedAt.UTC().Equal(req.Version) ||
		!row.CheckedAt.UTC().Equal(req.LastCheckedAt.UTC()) {
		return false, nil
	}
	row.RoleCheck = req.Result
	// later than the last check, as the DB has it
	now := time.Now()
	if next := row.CheckedAt.UTC().Add(time.Millisecond); now.Before(next) {
		now = next
	}
	row.CheckedAt = xdb.UTC(now)
	s.rows[req.ID] = row
	if evt != nil {
		s.events = append(s.events, evt)
	}
	return true, nil
}

// orgFixture is a CA whose orgs bring key providers
type orgFixture struct {
	*fixture
	cloud *fakeCloud
	rows  *providerRows
	orgs  *ca.OrgKeyProviders
	// started is the time of the first version of a row
	started time.Time
}

func newOrgFixture(t testing.TB, mod func(cfg *ca.OrgKeyProvidersConfig)) *orgFixture {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	f := &orgFixture{
		fixture: newFixture(t),
		cloud:   newFakeCloud(),
		rows:    &providerRows{rows: map[uint64]model.KeyProvider{}},
		started: time.Now().Add(-time.Hour),
	}
	cfg := ca.OrgKeyProvidersConfig{
		Enabled:      true,
		AWSPrincipal: awsPrincipal,
		Load:         f.cloud.load,
		CheckRole:    f.cloud.checkRole,
		Account:      f.cloud.accountID,
		RetireDelay:  time.Millisecond,
	}
	if mod != nil {
		mod(&cfg)
	}
	f.orgs, err = ca.NewOrgKeyProviders(f.rows, dp, cfg)
	require.NoError(t, err)
	f.keys.SetOrgProviders(f.orgs)
	// the registry of the fixture closes the key providers of its keys,
	// which a test can replace
	orgs := f.orgs
	t.Cleanup(func() { _ = orgs.Close() })
	return f
}

// accessKey returns the credentials of an access key
func accessKey(id string) *pb.KeyProviderCredentials {
	return &pb.KeyProviderCredentials{
		AccessKeyID:     id,
		SecretAccessKey: secretMarker,
	}
}

// active returns the row with the credentials as the service stores it when
// they are verified: a later version
func (f *orgFixture) active(row *model.KeyProvider, creds *pb.KeyProviderCredentials) *model.KeyProvider {
	f.t.Helper()
	res, err := f.orgs.WithCredentials(f.ctx, row, creds)
	require.NoError(f.t, err)
	res.Status = pb.KeyProviderStatus_Active
	res.VerifiedAt = xdb.UTC(time.Now())
	if row.UpdatedAt.IsZero() {
		res.UpdatedAt = xdb.UTC(f.started)
	} else {
		res.UpdatedAt = xdb.UTC(row.UpdatedAt.UTC().Add(time.Second))
	}
	f.rows.put(res)
	return res
}

// provider registers an Active AWS provider of the org
func (f *orgFixture) provider(id, orgID uint64, name, account string) *model.KeyProvider {
	f.t.Helper()
	row, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
		ID:     xdb.NewID(id),
		OrgID:  xdb.NewID(orgID),
		Name:   name,
		Cloud:  pb.KeyProviderCloud_AWS,
		Region: awsRegion,
	})
	require.NoError(f.t, err)
	return f.active(row, accessKey(account))
}

// ownRoot creates a root of the org in the provider with the name
func (f *orgFixture) ownRoot(orgID uint64, name, label string) *model.Issuer {
	f.t.Helper()
	kp, err := f.keys.Provider(f.ctx, name, xdb.NewID(orgID), pb.AuthorityType_Root)
	require.NoError(f.t, err)
	f.kp = kp
	return f.root(xdb.NewID(orgID), xdb.ID(0), label, nil)
}

func TestOrgKeyProviders_Config(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	_, err = ca.NewOrgKeyProviders(nil, dp, ca.OrgKeyProvidersConfig{})
	require.Error(t, err)
	_, err = ca.NewOrgKeyProviders(&providerRows{}, nil, ca.OrgKeyProvidersConfig{})
	require.Error(t, err)
	_, err = ca.NewOrgKeyProviders(&providerRows{}, dp, ca.OrgKeyProvidersConfig{AWSEndpoint: "http://kms,Region=x"})
	require.Error(t, err)

	for _, principal := range []string{"*", "trustyca", "arn:aws:iam::*:role/x", "arn:aws:s3:::bucket", "arn:aws:iam::123456789012:root"} {
		_, err = ca.NewOrgKeyProviders(&providerRows{}, dp, ca.OrgKeyProvidersConfig{AWSPrincipal: principal})
		require.ErrorContains(t, err, "invalid AWS principal", principal)
	}
	// the settings alone are refused with the same errors
	for _, cfg := range []ca.OrgKeyProvidersConfig{
		{AWSEndpoint: "http://kms,Region=x"},
		{AWSPrincipal: "trustyca"},
	} {
		_, err = ca.NewOrgKeyProviders(&providerRows{}, dp, cfg)
		require.Error(t, err)
		require.EqualError(t, cfg.Validate(), err.Error())
	}
	valid := ca.OrgKeyProvidersConfig{
		Enabled:      true,
		AWSPrincipal: awsPrincipal,
		AWSEndpoint:  "http://localhost:54551",
	}
	require.NoError(t, valid.Validate())

	// what the server metadata says of them: an org registers one where they
	// are on, of the clouds of the build, each with the forms of credentials
	// that it takes, the preferred one first: a role where the deployment has
	// a principal for its trust policy
	for _, tc := range []struct {
		name string
		cfg  ca.OrgKeyProvidersConfig
		exp  *pb.OrgKeyProvidersMetadata
	}{
		{
			name: "on with a principal",
			cfg: ca.OrgKeyProvidersConfig{
				Enabled:      true,
				AWSPrincipal: awsPrincipal,
			},
			exp: &pb.OrgKeyProvidersMetadata{
				Enabled: true,
				Providers: []*pb.OrgKeyProviderOption{
					{
						Cloud:        pb.KeyProviderCloud_AWS,
						Manufacturer: "AWSKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_Role,
							pb.KeyProviderCredentialForm_AccessKey,
						},
					},
					{
						Cloud:        pb.KeyProviderCloud_GCP,
						Manufacturer: "GCPKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_ServiceAccountKey,
						},
					},
				},
			},
		},
		{
			// an access key is the one form of AWS: the role is not offered
			name: "on without a principal",
			cfg:  ca.OrgKeyProvidersConfig{Enabled: true},
			exp: &pb.OrgKeyProvidersMetadata{
				Enabled: true,
				Providers: []*pb.OrgKeyProviderOption{
					{
						Cloud:        pb.KeyProviderCloud_AWS,
						Manufacturer: "AWSKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_AccessKey,
						},
					},
					{
						Cloud:        pb.KeyProviderCloud_GCP,
						Manufacturer: "GCPKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_ServiceAccountKey,
						},
					},
				},
			},
		},
		{
			// the providers that are there keep loading, and none is added
			name: "off with a principal",
			cfg:  ca.OrgKeyProvidersConfig{AWSPrincipal: awsPrincipal},
			exp:  &pb.OrgKeyProvidersMetadata{},
		},
		{
			name: "off",
			exp:  &pb.OrgKeyProvidersMetadata{},
		},
	} {
		o, err := ca.NewOrgKeyProviders(&providerRows{}, dp, tc.cfg)
		require.NoError(t, err, tc.name)
		assert.True(t, proto.Equal(tc.exp, o.Metadata()), "%s: %v", tc.name, o.Metadata())
		assert.NoError(t, o.Close(), tc.name)
	}
	var none *ca.OrgKeyProviders
	assert.True(t, proto.Equal(&pb.OrgKeyProvidersMetadata{}, none.Metadata()), "an instance without them")

	// an instance without them has the providers of the deployment only
	f := newFixture(t)
	assert.Nil(t, f.keys.OrgProviders())
	assert.ErrorIs(t, f.keys.OrgProviders().CheckEnabled(), ca.ErrOrgKeyProvidersDisabled)
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, xdb.NewID(1), pb.AuthorityType_Unknown))
	_, err = f.keys.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(3), OrgID: xdb.NewID(1), KeyProviderID: xdb.NewID(5)})
	assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersDisabled)

	// a model that looks like the one of an org is not of the deployment
	reserved, err := ca.NewKeyProvider("reserved", "", &modelProvider{Provider: inmemcrypto.NewProvider(), model: "kp-5"}, nil, nil)
	require.NoError(t, err)
	_, err = ca.NewKeys([]*ca.KeyProvider{reserved}, dp)
	assert.ErrorContains(t, err, "reserved")
}

// modelProvider is a crypto provider with a model of its own
type modelProvider struct {
	cryptoprov.Provider
	model string
}

func (p *modelProvider) Model() string { return p.model }

// serviceAccountKey returns a Google service account key file
func serviceAccountKey(t testing.TB, mod func(key map[string]string)) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	key := map[string]string{
		"type":         "service_account",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "ca@acme-prod.iam.gserviceaccount.com",
		"token_uri":    "https://oauth2.googleapis.com/token",
	}
	if mod != nil {
		mod(key)
	}
	js, err := json.Marshal(key)
	require.NoError(t, err)
	return string(js)
}

// TestOrgKeyProviders_NewRow covers what an org can register, with the loader
// of xpki: it makes no request
func TestOrgKeyProviders_NewRow(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) { cfg.Load = nil })
	aws := func(mod func(req *ca.NewOrgKeyProviderRequest)) *ca.NewOrgKeyProviderRequest {
		req := &ca.NewOrgKeyProviderRequest{
			ID:          xdb.NewID(5),
			OrgID:       xdb.NewID(1),
			Name:        ownKMS,
			Cloud:       pb.KeyProviderCloud_AWS,
			Region:      awsRegion,
			Credentials: accessKey(accountA),
		}
		if mod != nil {
			mod(req)
		}
		return req
	}
	gcp := func(mod func(req *ca.NewOrgKeyProviderRequest)) *ca.NewOrgKeyProviderRequest {
		return aws(func(req *ca.NewOrgKeyProviderRequest) {
			req.Cloud = pb.KeyProviderCloud_GCP
			req.Region = ""
			req.KeyRing = gcpKeyRing
			req.Credentials = &pb.KeyProviderCredentials{ServiceAccountKey: serviceAccountKey(t, nil)}
			if mod != nil {
				mod(req)
			}
		})
	}
	creds := func(c *pb.KeyProviderCredentials) func(req *ca.NewOrgKeyProviderRequest) {
		return func(req *ca.NewOrgKeyProviderRequest) { req.Credentials = c }
	}

	valid := map[string]*ca.NewOrgKeyProviderRequest{
		"access key":      aws(nil),
		"role":            aws(creds(&pb.KeyProviderCredentials{RoleARN: orgRoleARN})),
		"no credentials":  aws(creds(nil)),
		"gov region":      aws(func(req *ca.NewOrgKeyProviderRequest) { req.Region = "us-gov-west-1" }),
		"service account": gcp(nil),
		"key ring of a domain": gcp(func(req *ca.NewOrgKeyProviderRequest) {
			req.KeyRing = "projects/example.com:acme/locations/global/keyRings/ca_1"
		}),
	}
	for name, req := range valid {
		t.Run(name, func(t *testing.T) {
			row, err := f.orgs.NewRow(t.Context(), req)
			require.NoError(t, err)
			assert.Equal(t, pb.KeyProviderStatus_Pending, row.Status)
			cfg, err := row.GetConfig()
			require.NoError(t, err)
			assert.Equal(t, req.Region, cfg.Region)
			assert.Equal(t, req.KeyRing, cfg.KeyRing)
			assert.Equal(t, req.Credentials.GetRoleARN(), cfg.RoleARN)
			assert.Equal(t, req.Credentials == nil, cfg.Identity == "")

			// nothing secret leaves the wrapped column
			res, err := f.orgs.Pb(row)
			require.NoError(t, err)
			js, err := json.Marshal(row)
			require.NoError(t, err)
			for _, out := range []string{res.String(), string(js), fmt.Sprintf("%+v", row)} {
				assert.NotContains(t, out, secretMarker)
				assert.NotContains(t, out, "PRIVATE KEY")
			}
			if req.Cloud == pb.KeyProviderCloud_AWS {
				assert.Len(t, row.ExternalID, 64)
				assert.Contains(t, res.TrustPolicy, awsPrincipal)
				assert.Contains(t, res.TrustPolicy, row.ExternalID)
				assert.Equal(t, "AWSKMS", res.Manufacturer)
			} else {
				assert.Empty(t, row.ExternalID)
				assert.Empty(t, res.TrustPolicy)
				assert.Equal(t, "GCPKMS", res.Manufacturer)
			}
			assert.Equal(t, "kp-5", res.Model)
		})
	}
	one, err := f.orgs.NewRow(f.ctx, aws(nil))
	require.NoError(t, err)
	two, err := f.orgs.NewRow(f.ctx, aws(nil))
	require.NoError(t, err)
	assert.NotEqual(t, one.ExternalID, two.ExternalID)

	account := func(mod func(key map[string]string)) *pb.KeyProviderCredentials {
		return &pb.KeyProviderCredentials{ServiceAccountKey: serviceAccountKey(t, mod)}
	}
	invalid := map[string]*ca.NewOrgKeyProviderRequest{
		"endpoint in the region":   aws(func(req *ca.NewOrgKeyProviderRequest) { req.Region = "us-west-2,Endpoint=http://evil" }),
		"host in the region":       aws(func(req *ca.NewOrgKeyProviderRequest) { req.Region = "evil.example/us-west-2" }),
		"line in the region":       aws(func(req *ca.NewOrgKeyProviderRequest) { req.Region = "us-west-2\n" }),
		"no region":                aws(func(req *ca.NewOrgKeyProviderRequest) { req.Region = "" }),
		"key ring of aws":          aws(func(req *ca.NewOrgKeyProviderRequest) { req.KeyRing = gcpKeyRing }),
		"endpoint in the key ring": gcp(func(req *ca.NewOrgKeyProviderRequest) { req.KeyRing = gcpKeyRing + ",Endpoint=evil" }),
		"no key ring":              gcp(func(req *ca.NewOrgKeyProviderRequest) { req.KeyRing = "ca" }),
		"region of google":         gcp(func(req *ca.NewOrgKeyProviderRequest) { req.Region = awsRegion }),
		"cloud":                    aws(func(req *ca.NewOrgKeyProviderRequest) { req.Cloud = pb.KeyProviderCloud_Unknown }),
		"name":                     aws(func(req *ca.NewOrgKeyProviderRequest) { req.Name = "a b" }),
		"empty credentials":        aws(creds(&pb.KeyProviderCredentials{})),
		"half of an access key":    aws(creds(&pb.KeyProviderCredentials{AccessKeyID: accountA})),
		"secret only":              aws(creds(&pb.KeyProviderCredentials{SecretAccessKey: secretMarker})),
		"temporary access key":     aws(creds(accessKey("ASIAAAAAAAAAAAAAAAAA"))),
		"access key ID":            aws(creds(accessKey("AKIA AAAA"))),
		"role and access key": aws(creds(&pb.KeyProviderCredentials{
			RoleARN:         orgRoleARN,
			AccessKeyID:     accountA,
			SecretAccessKey: secretMarker,
		})),
		"role of another service": aws(creds(&pb.KeyProviderCredentials{RoleARN: "arn:aws:s3:::bucket"})),
		"google key for aws":      aws(creds(account(nil))),
		"aws key for google":      gcp(creds(accessKey(accountA))),
		"google key and aws key": gcp(creds(&pb.KeyProviderCredentials{
			ServiceAccountKey: "{}",
			AccessKeyID:       accountA,
		})),
		"not a key file": gcp(creds(&pb.KeyProviderCredentials{ServiceAccountKey: secretMarker})),
		"another token server": gcp(creds(account(func(key map[string]string) {
			key["token_uri"] = "https://evil.example/" + secretMarker
		}))),
		"another type of file": gcp(creds(account(func(key map[string]string) { key["type"] = "external_account" }))),
		"long":                 gcp(creds(&pb.KeyProviderCredentials{ServiceAccountKey: strings.Repeat("a", 17*1024)})),
	}
	for name, req := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := f.orgs.NewRow(t.Context(), req)
			require.ErrorIs(t, err, ca.ErrInvalidKeyProvider)
			assert.NotContains(t, err.Error(), secretMarker)
		})
	}

	// without a principal the server takes no role
	noRole := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) { cfg.AWSPrincipal = "" })
	_, err = noRole.orgs.NewRow(f.ctx, aws(creds(&pb.KeyProviderCredentials{RoleARN: orgRoleARN})))
	assert.ErrorIs(t, err, ca.ErrInvalidKeyProvider)
	row, err := noRole.orgs.NewRow(f.ctx, aws(nil))
	require.NoError(t, err)
	res, err := noRole.orgs.Pb(row)
	require.NoError(t, err)
	assert.Empty(t, res.TrustPolicy)

	// off
	off := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) { cfg.Enabled = false })
	_, err = off.orgs.NewRow(f.ctx, aws(nil))
	assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersDisabled)
	_, err = off.orgs.WithCredentials(f.ctx, row, accessKey(accountA))
	assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersDisabled)
	_, err = off.orgs.Verify(f.ctx, row, nil)
	assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersDisabled)
}

// TestOrgKeyProviders_TwoOrgs covers two orgs that bring the same cloud under
// the same name: each reaches its own account only, whatever a row or a URI
// says
func TestOrgKeyProviders_TwoOrgs(t *testing.T) {
	t.Parallel()
	const orgA, orgB = 1, 2
	f := newOrgFixture(t, nil)
	rowA := f.provider(11, orgA, ownKMS, accountA)
	rowB := f.provider(12, orgB, ownKMS, accountB)
	a, b := f.cloud.accounts[accountA], f.cloud.accounts[accountB]

	// the own provider comes first, and is the one of an empty name
	assert.Equal(t, []string{ownKMS, "inmem"}, names(t, f.keys, xdb.NewID(orgA), pb.AuthorityType_Root))
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, xdb.NewID(3), pb.AuthorityType_Root))
	issuerA := f.ownRoot(orgA, "", "A")
	issuerB := f.ownRoot(orgB, ownKMS, "B")
	assert.Equal(t, uint64(11), issuerA.KeyProviderID.UInt64())
	assert.Equal(t, ownKMS, issuerA.KeyProvider)
	assert.Empty(t, issuerA.KeyProtected)
	assert.Contains(t, issuerA.KeyID, "model=kp-11")
	assert.Contains(t, issuerB.KeyID, "model=kp-12")
	for _, m := range []*model.Issuer{issuerA, issuerB} {
		issuer, err := f.registry.Issuer(f.ctx, m)
		require.NoError(t, err)
		crt, err := certutil.ParseFromPEM([]byte(m.Pem))
		require.NoError(t, err)
		assert.True(t, ca.PublicKeysEqual(crt.PublicKey, issuer.Signer().Public()))
	}

	// what follows makes no request to the account of the other org
	before := a.requests.Load()

	// a row that names the provider of another org
	stolen := *issuerA
	stolen.ID = xdb.NewID(70)
	stolen.OrgID = xdb.NewID(orgB)
	_, err := f.keys.Signer(f.ctx, &stolen)
	require.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	require.ErrorIs(t, f.keys.Destroy(f.ctx, &stolen), ca.ErrKeyProviderNotFound)
	// a row whose URI names the provider of another org
	mixed := *issuerB
	mixed.ID = xdb.NewID(71)
	mixed.KeyID = issuerA.KeyID
	_, err = f.keys.Signer(f.ctx, &mixed)
	require.ErrorIs(t, err, cryptoprov.ErrProviderMismatch)
	require.ErrorIs(t, f.keys.Destroy(f.ctx, &mixed), ca.ErrKeyProviderNotFound)
	// a URI selects no provider of an org
	bare := *issuerA
	bare.ID = xdb.NewID(72)
	bare.KeyProviderID = xdb.ID(0)
	_, err = f.keys.Signer(f.ctx, &bare)
	require.Error(t, err)
	require.Error(t, f.keys.Destroy(f.ctx, &bare))

	// an import with the URI of another org, with the own provider and
	// without one
	kpB, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgB), pb.AuthorityType_Root)
	require.NoError(t, err)
	for _, kp := range []*ca.KeyProvider{kpB, nil} {
		_, err = f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
			OrgID:       xdb.NewID(orgB),
			Label:       "stolen",
			Type:        pb.AuthorityType_Root,
			Certificate: issuerA.Pem,
			KeyURI:      issuerA.KeyID,
			Provider:    kp,
		})
		require.ErrorIs(t, err, ca.ErrKeyNotInScope)
	}
	// the provider itself of another org
	kpA, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgA), pb.AuthorityType_Root)
	require.NoError(t, err)
	_, err = f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       xdb.NewID(orgB),
		Label:       "stolen",
		Type:        pb.AuthorityType_Root,
		Certificate: issuerA.Pem,
		KeyURI:      issuerA.KeyID,
		Provider:    kpA,
	})
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)
	assert.Equal(t, before, a.requests.Load(), "no request to the account of the other org")

	// the wrapped credentials of another row
	swapped := *rowB
	swapped.Credentials = rowA.Credentials
	swapped.UpdatedAt = xdb.UTC(rowB.UpdatedAt.UTC().Add(time.Minute))
	f.rows.put(&swapped)
	err = f.orgs.Refresh(f.ctx, &swapped)
	require.ErrorContains(t, err, "are of another one")

	// destroying removes the key in the account of the org
	countB := b.requests.Load()
	require.NoError(t, f.keys.Destroy(f.ctx, issuerA))
	assert.Equal(t, countB, b.requests.Load())
	_, err = f.keys.Signer(f.ctx, issuerA)
	require.Error(t, err)
}

func TestOrgKeyProviders_Import(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, nil)
	f.provider(11, orgID, ownKMS, accountA)
	kp, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgID), pb.AuthorityType_Root)
	require.NoError(t, err)

	importKey := func(label string) (*model.Issuer, error) {
		priv, err := kp.Provider.GenerateKey(f.ctx, &cryptoprov.GenerateKeyRequest{
			Label: label,
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		require.NoError(t, err)
		keyID, _, err := kp.Provider.IdentifyKey(f.ctx, priv)
		require.NoError(t, err)
		return f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
			OrgID:       xdb.NewID(orgID),
			Label:       "BYO",
			Type:        pb.AuthorityType_Root,
			Certificate: newSelfSignedCA(t, priv.(crypto.Signer), "Imported "+label),
			KeyURI:      inmemURI(kp.Provider, keyID),
			Provider:    kp,
		})
	}
	row, err := importKey(ca.KeyLabel(xdb.NewID(orgID), xdb.ID(0), "BYO"))
	require.NoError(t, err)
	assert.Equal(t, uint64(11), row.KeyProviderID.UInt64())
	assert.Equal(t, ownKMS, row.KeyProvider)
	// a key of the account that is not of the scope
	for _, label := range []string{
		"payments",
		ca.KeyLabel(xdb.NewID(orgID), xdb.NewID(201), "BYO"),
	} {
		_, err = importKey(label)
		assert.ErrorIs(t, err, ca.ErrKeyNotInScope)
	}
	// key material has no provider
	_, err = f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       xdb.NewID(orgID),
		Label:       "BYO",
		Type:        pb.AuthorityType_Root,
		Certificate: row.Pem,
		KeyPEM:      "key",
		Provider:    kp,
	})
	assert.ErrorContains(t, err, "takes the URI of a key")
}

// TestOrgKeyProviders_Selection covers the providers a new issuer can use
func TestOrgKeyProviders_Selection(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, nil)
	org := xdb.NewID(orgID)
	issuing := f.provider(11, orgID, "issuing", accountA)
	issuing.SetTypes([]pb.AuthorityType_Enum{pb.AuthorityType_Issuing})
	f.rows.put(issuing)
	pending := *f.provider(12, orgID, "pending", accountA)
	pending.Status = pb.KeyProviderStatus_Pending
	f.rows.put(&pending)

	assert.Equal(t, []string{"issuing", "inmem"}, names(t, f.keys, org, pb.AuthorityType_Unknown))
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, org, pb.AuthorityType_Root))
	list, err := f.keys.Providers(f.ctx, org, pb.AuthorityType_Issuing)
	require.NoError(t, err)
	assert.Equal(t, &pb.KeyProvider{
		ID:             "11",
		Name:           "issuing",
		Kind:           pb.KeyProviderKind_KMS,
		Manufacturer:   awskmscrypto.ProviderName,
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Issuing},
	}, list[0].Pb())
	// the provider that is loaded says the same as the one that the list
	// describes from its row
	loaded, err := f.keys.Provider(f.ctx, "issuing", org, pb.AuthorityType_Issuing)
	require.NoError(t, err)
	require.NotNil(t, loaded.Provider)
	assert.Equal(t, list[0].Pb(), loaded.Pb())

	kp, err := f.keys.Provider(f.ctx, "", org, pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Equal(t, "inmem", kp.Name)
	_, err = f.keys.Provider(f.ctx, "issuing", org, pb.AuthorityType_Root)
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	_, err = f.keys.Provider(f.ctx, "pending", org, pb.AuthorityType_Root)
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotActive)
	_, err = f.keys.Provider(f.ctx, "issuing", xdb.NewID(2), pb.AuthorityType_Issuing)
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound, "of another org")

	assert.True(t, f.keys.ReservedName("inmem", org))
	assert.False(t, f.keys.ReservedName(ownKMS, org))

	// a provider that fails is not replaced by another one
	broken := *issuing
	broken.Credentials = "broken"
	broken.UpdatedAt = xdb.UTC(issuing.UpdatedAt.UTC().Add(time.Second))
	f.rows.put(&broken)
	_, err = f.keys.Provider(f.ctx, "", org, pb.AuthorityType_Issuing)
	require.Error(t, err)
	f.rows.put(issuing)
	kp, err = f.keys.Provider(f.ctx, "", org, pb.AuthorityType_Issuing)
	require.NoError(t, err)
	f.cloud.accounts[accountA].requests.Store(0)
	denied := &ca.KeyProvider{
		Name:     kp.Name,
		RowID:    kp.RowID,
		Provider: &cloudClient{cfg: kp.Provider.(*cloudClient).cfg},
	}
	_, _, _, err = f.keys.Generate(f.ctx, denied, "label", nil, &csr.CertificateRequest{CommonName: "x"})
	require.Error(t, err)
	assert.Zero(t, f.cloud.accounts[accountA].requests.Load())

	f.rows.err = errors.New("the DB is down")
	_, err = f.keys.Provider(f.ctx, "", org, pb.AuthorityType_Issuing)
	require.ErrorContains(t, err, "the DB is down")
	_, err = f.keys.Providers(f.ctx, org, pb.AuthorityType_Issuing)
	require.ErrorContains(t, err, "the DB is down")
}

// TestOrgKeyProviders_SameName covers a provider of the deployment that got
// the name of one of the org after the org registered it: what is listed is
// what the name selects
func TestOrgKeyProviders_SameName(t *testing.T) {
	t.Parallel()
	const orgID = 1
	org := xdb.NewID(orgID)
	for name, tc := range map[string]struct {
		status pb.KeyProviderStatus_Enum
		types  []pb.AuthorityType_Enum
		// what is listed, and the error of the name, by authority type
		root, issuing       []string
		rootErr, issuingErr error
	}{
		"active": {
			status:  pb.KeyProviderStatus_Active,
			root:    []string{"11:shared", ":inmem"},
			issuing: []string{"11:shared", ":inmem"},
		},
		"active for one type": {
			status:     pb.KeyProviderStatus_Active,
			types:      []pb.AuthorityType_Enum{pb.AuthorityType_Root},
			root:       []string{"11:shared", ":inmem"},
			issuing:    []string{":inmem"},
			issuingErr: ca.ErrKeyProviderNotFound,
		},
		"pending": {
			status:     pb.KeyProviderStatus_Pending,
			root:       []string{":inmem"},
			issuing:    []string{":inmem"},
			rootErr:    ca.ErrKeyProviderNotActive,
			issuingErr: ca.ErrKeyProviderNotActive,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOrgFixture(t, nil)
			row := f.provider(11, orgID, "shared", accountA)
			row.Status = tc.status
			row.SetTypes(tc.types)
			f.rows.put(row)
			shared, err := ca.NewKeyProvider("shared", "", &namedProvider{
				Provider:     inmemcrypto.NewProvider(),
				manufacturer: "shared",
				kind:         cryptoprov.ProviderTypeAWS,
			}, nil, nil)
			require.NoError(t, err)
			dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
			require.NoError(t, err)
			keys, err := ca.NewKeys(append([]*ca.KeyProvider{shared}, f.keys.KeyProviders()...), dp)
			require.NoError(t, err)
			keys.SetOrgProviders(f.orgs)

			for typ, want := range map[pb.AuthorityType_Enum]struct {
				list []string
				err  error
			}{
				pb.AuthorityType_Root:    {list: tc.root, err: tc.rootErr},
				pb.AuthorityType_Issuing: {list: tc.issuing, err: tc.issuingErr},
			} {
				list, err := keys.Providers(f.ctx, org, typ)
				require.NoError(t, err)
				var listed []string
				for _, p := range list {
					listed = append(listed, p.Pb().ID+":"+p.Name)
					selected, err := keys.Provider(f.ctx, p.Name, org, typ)
					require.NoError(t, err)
					assert.Equal(t, p.RowID, selected.RowID)
				}
				assert.Equal(t, want.list, listed)
				_, err = keys.Provider(f.ctx, "shared", org, typ)
				assert.ErrorIs(t, err, want.err)
				first, err := keys.Provider(f.ctx, "", org, typ)
				require.NoError(t, err)
				assert.Equal(t, list[0].Name, first.Name)
				assert.Equal(t, list[0].RowID, first.RowID)
			}
			// another org has the one of the deployment
			other, err := keys.Provider(f.ctx, "shared", xdb.NewID(2), pb.AuthorityType_Root)
			require.NoError(t, err)
			assert.Same(t, shared, other)
		})
	}
}

// TestOrgKeyProviders_Disabled covers a deployment that turned the feature
// off: no new use, and the issuers that have their key there still sign
func TestOrgKeyProviders_Disabled(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, nil)
	f.provider(11, orgID, ownKMS, accountA)
	issuer := f.ownRoot(orgID, ownKMS, "A")

	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	off, err := ca.NewOrgKeyProviders(f.rows, dp, ca.OrgKeyProvidersConfig{Load: f.cloud.load})
	require.NoError(t, err)
	f.keys.SetOrgProviders(off)
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, xdb.NewID(orgID), pb.AuthorityType_Root))
	_, err = f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgID), pb.AuthorityType_Root)
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	_, err = f.keys.Signer(f.ctx, issuer)
	assert.NoError(t, err)
}

// TestOrgKeyProviders_Verify covers the check of credentials against the
// account
func TestOrgKeyProviders_Verify(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, nil)
	row := f.provider(11, orgID, ownKMS, accountA)
	issuer := f.ownRoot(orgID, ownKMS, "A")
	open := f.cloud.open()
	verify := func(creds *pb.KeyProviderCredentials, m *model.Issuer) error {
		next, err := f.orgs.WithCredentials(f.ctx, row, creds)
		require.NoError(t, err)
		verified, err := f.orgs.Verify(f.ctx, next, m)
		if err != nil {
			assert.Nil(t, verified)
		}
		return err
	}

	require.NoError(t, verify(accessKey(accountA), nil))
	require.NoError(t, verify(accessKey(accountANext), issuer))
	pending := &model.Issuer{
		ID:    xdb.NewID(70),
		Label: "pending",
		KeyID: issuer.KeyID,
	}
	signer, err := f.keys.Signer(f.ctx, issuer)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, signer)
	require.NoError(t, err)
	pending.CsrPem = string(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: der}))
	require.NoError(t, verify(accessKey(accountANext), pending))

	refused := func(err error, reason string) {
		t.Helper()
		require.ErrorIs(t, err, ca.ErrKeyProviderAccess)
		assert.ErrorContains(t, err, reason)
		assert.NotContains(t, err.Error(), secretMarker)
	}
	refused(verify(accessKey(unknownKeyID), nil), "the account of the access key cannot be read (InvalidClientTokenId)")
	refused(verify(accessKey(lockedKeyID), nil), "the keys of the account cannot be listed ("+kmsDeniedCode+")")
	// the credentials of another account, which does not have the key
	refused(verify(accessKey(accountB), issuer), "the key of issuer A cannot be read")
	// and one that has another key there
	other := f.root(xdb.NewID(orgID), xdb.ID(0), "other", nil)
	replaced := *issuer
	replaced.Pem = other.Pem
	refused(verify(accessKey(accountA), &replaced), "is another one in the account")

	// a role is checked with the external ID of the row
	role := &pb.KeyProviderCredentials{RoleARN: orgRoleARN}
	require.NoError(t, verify(role, issuer))
	require.Len(t, f.cloud.roleCheck, 1)
	assert.Equal(t, row.ExternalID, f.cloud.roleCheck[0].ExternalID)
	assert.Equal(t, orgRoleARN, f.cloud.roleCheck[0].RoleARN)
	requests := f.cloud.accounts[orgRoleARN].requests.Load()
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{awskmscrypto.ErrExternalIDNotRequired, "must require the external ID"},
		{awskmscrypto.ErrRoleDenied, "cannot be assumed"},
		{errors.WithStack(&cloudError{code: "Throttling"}), "could not be checked (Throttling)"},
		{errors.New("timeout"), "could not be checked (no answer)"},
	} {
		f.cloud.roleErr = errors.WithStack(tc.err)
		refused(verify(role, issuer), tc.reason)
	}
	assert.Equal(t, requests, f.cloud.accounts[orgRoleARN].requests.Load(), "a refused role is not used")

	assert.Equal(t, open, f.cloud.open(), "a check leaves no client open")
	// an endpoint is of the deployment only
	for _, cfg := range f.cloud.configs {
		assert.Equal(t, "Region="+awsRegion, cfg.Attributes())
	}

	none, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
		ID:     xdb.NewID(13),
		OrgID:  xdb.NewID(orgID),
		Name:   "none",
		Cloud:  pb.KeyProviderCloud_AWS,
		Region: awsRegion,
	})
	require.NoError(t, err)
	_, err = f.orgs.Verify(f.ctx, none, nil)
	assert.ErrorIs(t, err, ca.ErrInvalidKeyProvider)
}

// TestOrgKeyProviders_Account covers the AWS account of a provider, which the
// first verification records: no credentials of another one are taken, also
// when no issuer has its key in the provider
func TestOrgKeyProviders_Account(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	role := &pb.KeyProviderCredentials{RoleARN: orgRoleARN}
	verify := func(row *model.KeyProvider, creds *pb.KeyProviderCredentials) (*model.KeyProvider, error) {
		t.Helper()
		next, err := f.orgs.WithCredentials(f.ctx, row, creds)
		require.NoError(t, err)
		return f.orgs.Verify(f.ctx, next, nil)
	}
	account := func(row *model.KeyProvider) string {
		t.Helper()
		cfg, err := row.GetConfig()
		require.NoError(t, err)
		return cfg.Account
	}
	row, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
		ID:     xdb.NewID(11),
		OrgID:  xdb.NewID(1),
		Name:   ownKMS,
		Cloud:  pb.KeyProviderCloud_AWS,
		Region: awsRegion,
	})
	require.NoError(t, err)
	assert.Empty(t, account(row))

	for name, tc := range map[string]struct {
		first *pb.KeyProviderCredentials
		id    string
		same  []*pb.KeyProviderCredentials
		other []*pb.KeyProviderCredentials
	}{
		"access key": {
			first: accessKey(accountA),
			id:    accountAID,
			same:  []*pb.KeyProviderCredentials{accessKey(accountANext), role},
			other: []*pb.KeyProviderCredentials{accessKey(accountB)},
		},
		"role": {
			first: role,
			id:    accountAID,
			same:  []*pb.KeyProviderCredentials{role, accessKey(accountA)},
			other: []*pb.KeyProviderCredentials{accessKey(accountB)},
		},
		"access key of another account": {
			first: accessKey(accountB),
			id:    accountBID,
			same:  []*pb.KeyProviderCredentials{accessKey(accountB)},
			other: []*pb.KeyProviderCredentials{accessKey(accountA), role},
		},
	} {
		verified, err := verify(row, tc.first)
		require.NoError(t, err, name)
		assert.Equal(t, tc.id, account(verified), name)
		assert.Empty(t, account(row), "the row is not changed")
		for _, creds := range tc.same {
			next, err := verify(verified, creds)
			require.NoError(t, err, name)
			assert.Equal(t, tc.id, account(next), name)
		}
		for _, creds := range tc.other {
			checks := len(f.cloud.roleCheck)
			opened := len(f.cloud.opened)
			next, err := f.orgs.WithCredentials(f.ctx, verified, creds)
			require.NoError(t, err)
			_, err = f.orgs.Verify(f.ctx, next, nil)
			require.ErrorIs(t, err, ca.ErrKeyProviderAccess, name)
			assert.ErrorContains(t, err, "the AWS account is not the one of the key provider")
			assert.Len(t, f.cloud.roleCheck, checks, "the other account gets no request")
			assert.Len(t, f.cloud.opened, opened+1, "only the check of the form opens a client")
		}
	}
}

// TestOrgKeyProviders_Endpoint covers a KMS emulator, which has no STS
func TestOrgKeyProviders_Endpoint(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		cfg.AWSEndpoint = "http://localhost:54551"
		cfg.Account = nil
	})
	row := f.provider(11, 1, ownKMS, accountA)
	assert.Equal(t, "Region=us-west-2,Endpoint=http://localhost:54551", f.cloud.configs[0].Attributes())
	verified, err := f.orgs.Verify(f.ctx, row, nil)
	require.NoError(t, err)
	cfg, err := verified.GetConfig()
	require.NoError(t, err)
	assert.Equal(t, "000000000000", cfg.Account)
}

// TestOrgKeyProviders_Replace covers new credentials: the issuers in memory
// are built again with them, and the former client is closed
func TestOrgKeyProviders_Replace(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, nil)
	row := f.provider(11, orgID, ownKMS, accountA)
	issuer := f.ownRoot(orgID, ownKMS, "A")
	built, err := f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err)
	again, err := f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err)
	assert.Same(t, built, again)
	former := f.kp

	next := f.active(row, accessKey(accountANext))
	require.NoError(t, f.orgs.Refresh(f.ctx, next))
	assert.True(t, former.Retired())
	// an OCSP request is the first use of the issuer after the change: the DB
	// has no index of these hashes
	replaced, found, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, built.KeyHash(crypto.SHA256))
	require.NoError(t, err)
	assert.NotSame(t, built, replaced)
	assert.Equal(t, issuer.ID.UInt64(), found.ID.UInt64())
	again, err = f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err)
	assert.Same(t, replaced, again)
	bySKID, _, err := f.registry.IssuerBySKID(f.ctx, issuer.Skid)
	require.NoError(t, err)
	assert.Same(t, replaced, bySKID)
	require.Eventually(t, func() bool {
		return former.Provider.(*cloudClient).closed.Load()
	}, 5*time.Second, time.Millisecond)
	kp, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgID), pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.False(t, kp.Retired())

	// a reader that is late does not bring the former one back
	require.NoError(t, f.orgs.Refresh(f.ctx, row))
	same, err := f.keys.Provider(f.ctx, ownKMS, xdb.NewID(orgID), pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Same(t, kp, same)

	f.orgs.Forget(orgID, 11)
	assert.True(t, kp.Retired())
	byName, _, err := f.registry.IssuerByNameHash(f.ctx, crypto.SHA256, built.NameHash(crypto.SHA256))
	require.NoError(t, err)
	assert.NotSame(t, replaced, byName)
	named, _, err := f.registry.IssuerByNameHash(f.ctx, crypto.SHA256, built.NameHash(crypto.SHA256))
	require.NoError(t, err)
	assert.Same(t, byName, named)

	// what the DB says of the issuer now decides
	f.orgs.Forget(orgID, 11)
	_, err = f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
		ID:     issuer.ID.UInt64(),
		OrgID:  orgID,
		Status: pb.IssuerStatus_Destroyed,
	})
	require.NoError(t, err)
	_, _, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, built.KeyHash(crypto.SHA256))
	assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
}

// TestOrgKeyProviders_Race replaces the credentials while the issuers sign
func TestOrgKeyProviders_Race(t *testing.T) {
	t.Parallel()
	const orgID = 1
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) { cfg.RetireDelay = time.Minute })
	row := f.provider(11, orgID, ownKMS, accountA)
	issuer := f.ownRoot(orgID, ownKMS, "A")

	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			digest := make([]byte, 32)
			for {
				select {
				case <-done:
					return
				default:
				}
				m, err := f.db.GetIssuer(f.ctx, issuer.ID.UInt64())
				if !assert.NoError(t, err) {
					return
				}
				built, err := f.registry.Issuer(f.ctx, m)
				if !assert.NoError(t, err) {
					return
				}
				_, err = built.Signer().Sign(rand.Reader, digest, crypto.SHA256)
				assert.NoError(t, err)
				_, err = f.keys.Provider(f.ctx, "", xdb.NewID(orgID), pb.AuthorityType_Root)
				assert.NoError(t, err)
			}
		})
	}
	for i := range 50 {
		row = f.active(row, accessKey([]string{accountA, accountANext}[i%2]))
		require.NoError(t, f.orgs.Refresh(f.ctx, row))
	}
	close(done)
	wg.Wait()
}
