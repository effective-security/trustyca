package backend_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/appcontainer"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The two KMS emulators of the local stack are the accounts of two orgs:
// the credentials say which one a provider signs in to
const (
	accountAEndpoint = "http://localhost:54551"
	accountBEndpoint = "http://localhost:54552"
	accountAKey      = "AKIAAAAAAAAAAAAAAAAA"
	accountANextKey  = "AKIAAAAAAAAAAAAAAAA2"
	accountBKey      = "AKIABBBBBBBBBBBBBBBB"
	accountAID       = "123456789012"
	accountBID       = "345678901234"
	accountARole     = "arn:aws:iam::" + accountAID + ":role/trustyca"
	signerPrincipal  = "arn:aws:iam::210987654321:role/trustyca-signer"
	accountSecret    = "do-not-show-this-secret"
	ownProvider      = "own-kms"
	ownRootProfile   = "own_root"
)

// kmsAccounts loads the crypto provider of xpki against the emulator of the
// account of the credentials
type kmsAccounts struct {
	// roleErr is the answer of the check of a role: the emulators have no STS
	roleErr atomic.Pointer[error]
	// onLoad is called once, by the next load
	onLoad atomic.Pointer[func()]
	// onCheck is called once, by the next check of a role, which has its
	// answer already
	onCheck atomic.Pointer[func()]
}

func (a *kmsAccounts) load(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	if run := a.onLoad.Swap(nil); run != nil {
		(*run)()
	}
	endpoint := accountAEndpoint
	if creds.AWS.AccessKeyID == accountBKey {
		endpoint = accountBEndpoint
	}
	if creds.AWS.RoleARN != "" {
		creds = &cryptoprov.Credentials{
			AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     accountAKey,
				SecretAccessKey: accountSecret,
			},
		}
	}
	data, err := json.Marshal(map[string]string{
		"Manufacturer": cfg.Manufacturer(),
		"Model":        cfg.Model(),
		"Attributes":   cfg.Attributes() + ",Endpoint=" + endpoint,
	})
	if err != nil {
		return nil, err
	}
	cfg, err = cryptoprov.ParseTokenConfig("emulator.json", data)
	if err != nil {
		return nil, err
	}
	return cryptoprov.LoadProviderWithCredentials(cfg, creds)
}

// accountID stands for the STS, which the emulators do not have
func (a *kmsAccounts) accountID(_ context.Context, _ string, creds *cryptoprov.AWSCredentials) (string, error) {
	if creds.AccessKeyID == accountBKey {
		return accountBID, nil
	}
	return accountAID, nil
}

func (a *kmsAccounts) checkRole(context.Context, cryptoprov.TokenConfig, *cryptoprov.AWSCredentials) error {
	answer := a.roleErr.Load()
	if run := a.onCheck.Swap(nil); run != nil {
		(*run)()
	}
	if answer != nil {
		return *answer
	}
	return nil
}

// orgProvidersEnv is a backend over the configured database whose orgs bring
// key providers
type orgProvidersEnv struct {
	provider   db.Provider
	authorizer authctx.Authorizer
	dp         dataprotection.Provider
	accounts   *kmsAccounts
}

func newOrgProvidersEnv(t *testing.T) *orgProvidersEnv {
	t.Helper()
	testutils.SetDataProtectionSeed(t)
	closer := appcontainer.NewCloser(4)
	t.Cleanup(func() { assert.NoError(t, closer.Close()) })
	container, err := appcontainer.NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	e := &orgProvidersEnv{accounts: new(kmsAccounts)}
	require.NoError(t, container.Invoke(func(p db.Provider, a authctx.Authorizer, dp dataprotection.Provider) {
		e.provider, e.authorizer, e.dp = p, a, dp
	}))
	return e
}

// instance returns the backend of another process over the same database
func (e *orgProvidersEnv) instance(t *testing.T, enabled bool) *backend.Service {
	t.Helper()
	return e.instanceAs(t, enabled, signerPrincipal)
}

// instanceAs returns a backend that signs in to AWS as the principal; it takes
// no role without one
func (e *orgProvidersEnv) instanceAs(t *testing.T, enabled bool, principal string) *backend.Service {
	t.Helper()
	software, err := ca.NewKeyProvider(ca.SoftwareKeyProvider, "", inmemcrypto.NewProvider(), nil, nil)
	require.NoError(t, err)
	keys, err := ca.NewKeys([]*ca.KeyProvider{software}, e.dp)
	require.NoError(t, err)
	own, err := ca.NewOrgKeyProviders(e.provider, e.dp, ca.OrgKeyProvidersConfig{
		Enabled:      enabled,
		AWSPrincipal: principal,
		Load:         e.accounts.load,
		CheckRole:    e.accounts.checkRole,
		Account:      e.accounts.accountID,
	})
	require.NoError(t, err)
	keys.SetOrgProviders(own)
	return backend.New(e.provider, e.provider, e.authorizer, backend.NewTestRegistry(t, e.provider, keys, ca.Options{}))
}

// ownerOrg is an org of the test with its Owner
type ownerOrg struct {
	id   xdb.ID
	user *model.User
	ctx  context.Context
}

func (e *orgProvidersEnv) login(t *testing.T, name string) *model.User {
	t.Helper()
	id := e.provider.NextID()
	m := &model.Login{
		ID:         id,
		ExternalID: id.String(),
		Name:       name,
		Email:      id.String() + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, user, err := e.provider.LoginUser(t.Context(), m)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = e.provider.DeleteUserByEmail(context.Background(), m.Email) })
	return user
}

// member returns a new Admin of the org: calls that run at once do not share
// the IDs of one user
func (e *orgProvidersEnv) member(t *testing.T, o *ownerOrg) *model.User {
	t.Helper()
	user := e.login(t, "Admin")
	_, err := e.provider.AddMember(t.Context(), &model.Membership{
		OrgID:  o.id,
		UserID: user.ID,
		Role:   pb.Role_Admin,
	})
	require.NoError(t, err)
	return user
}

func (e *orgProvidersEnv) org(t *testing.T, svc *backend.Service, name string) *ownerOrg {
	t.Helper()
	user := e.login(t, name+" Owner")
	org, err := e.provider.RegisterOrg(t.Context(), &model.Org{Name: name}, user.ID.UInt64())
	require.NoError(t, err)
	o := &ownerOrg{
		id:   org.ID,
		user: user,
		ctx:  memberCtx(user, org.ID.String()),
	}
	testutils.CleanupOrg(t, e.provider, org.ID.UInt64())
	t.Cleanup(func() { e.cleanup(o) })
	_, err = svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{
		Profile: &pb.CertProfile{
			Label:       ownRootProfile,
			IssuerLabel: model.AnyIssuerLabel,
			Expiry:      "8760h",
			Backdate:    "30m",
			Usages:      []string{"cert sign", "crl sign"},
			CAConstraint: &pb.CAConstraint{
				IsCA:       true,
				MaxPathLen: -1,
			},
		},
	})
	require.NoError(t, err)
	return o
}

// cleanup removes the rows of the org that testutils.CleanupOrg does not: its
// issuers, trust anchors, profiles and key providers
func (e *orgProvidersEnv) cleanup(o *ownerOrg) {
	ctx, id := context.Background(), o.id.UInt64()
	issuers, err := e.provider.ListIssuers(ctx, &query.ListIssuersRequest{OrgID: id, Limit: 100})
	if err == nil {
		for _, m := range issuers.Rows {
			_, _ = e.provider.DeleteIssuer(ctx, id, m.ID.UInt64())
		}
	}
	roots, err := e.provider.ListRoots(ctx, &query.ListRootsRequest{OrgID: id, Limit: 100})
	if err == nil {
		for _, m := range roots.Rows {
			_, _ = e.provider.DeleteRoot(ctx, id, m.ID.UInt64())
		}
	}
	profiles, err := e.provider.ListProfiles(ctx, &query.ListProfilesRequest{OrgID: id, Limit: 100})
	if err == nil {
		for _, m := range profiles.Rows {
			_, _ = e.provider.DeleteProfile(ctx, id, m.ID.UInt64())
		}
	}
	providers, err := e.provider.GetOrgKeyProviders(ctx, id)
	if err == nil {
		for _, m := range providers {
			_, _ = e.provider.DeleteKeyProvider(ctx, id, m.ID.UInt64())
		}
	}
}

// requireCode checks the gRPC code of an error whose message is another
// package's
func requireCode(t *testing.T, err error, code codes.Code) {
	t.Helper()
	st, ok := status.FromError(err)
	require.True(t, ok, "%v", err)
	require.Equal(t, code, st.Code(), st.Message())
	assert.NotContains(t, st.Message(), accountSecret)
}

func awsKey(id string) *pb.KeyProviderCredentials {
	return &pb.KeyProviderCredentials{
		AccessKeyID:     id,
		SecretAccessKey: accountSecret,
	}
}

// awsProvider registers an AWS provider of the org and verifies it
func awsProvider(t *testing.T, svc *backend.Service, o *ownerOrg, name, account string) *pb.OrgKeyProvider {
	t.Helper()
	res, err := svc.RegisterKeyProvider(o.ctx, &privpb.RegisterKeyProviderRequest{
		Name:        name,
		Cloud:       pb.KeyProviderCloud_AWS,
		Region:      "us-west-2",
		Credentials: awsKey(account),
	})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderStatus_Pending, res.Status)
	res, err = svc.VerifyKeyProvider(o.ctx, &privpb.VerifyKeyProviderRequest{ID: res.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderStatus_Active, res.Status)
	return res
}

func rootRequest(label, keyProvider string) *privpb.RegisterIssuerRequest {
	return &privpb.RegisterIssuerRequest{
		Label:       label,
		Type:        pb.AuthorityType_Root,
		Subject:     &pb.X509Subject{CommonName: label},
		Profile:     ownRootProfile,
		KeyProvider: keyProvider,
	}
}

// TestService_OrgKeyProviders_EndToEnd follows the key providers two orgs
// bring under one name, each with an account of its own
func TestService_OrgKeyProviders_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	a, b := e.org(t, svc, "Own Keys A"), e.org(t, svc, "Own Keys B")

	// the role of an account: the provider is registered first, for its
	// external ID and trust policy
	own, err := svc.RegisterKeyProvider(a.ctx, &privpb.RegisterKeyProviderRequest{
		Name:        ownProvider,
		Description: "the KMS of A",
		Cloud:       pb.KeyProviderCloud_AWS,
		Region:      "us-west-2",
	})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderStatus_Pending, own.Status)
	assert.Len(t, own.ExternalID, 64)
	assert.Contains(t, own.TrustPolicy, own.ExternalID)
	assert.Contains(t, own.TrustPolicy, signerPrincipal)
	assert.Equal(t, "kp-"+own.ID, own.Model)
	assert.Empty(t, own.Identity)
	_, err = svc.VerifyKeyProvider(a.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	requireStatus(t, err, codes.FailedPrecondition, "the key provider has no credentials: update it with those of the account")
	_, err = svc.RegisterIssuer(a.ctx, rootRequest("early", ownProvider))
	requireStatus(t, err, codes.FailedPrecondition, "the key provider is not verified: "+ownProvider)

	// a role that anyone who knows its ARN could use is refused
	open := errors.WithStack(awskmscrypto.ErrExternalIDNotRequired)
	e.accounts.roleErr.Store(&open)
	role := &privpb.UpdateKeyProviderRequest{
		ID:          own.ID,
		Credentials: &pb.KeyProviderCredentials{RoleARN: accountARole},
	}
	_, err = svc.UpdateKeyProvider(a.ctx, role)
	require.ErrorContains(t, err, "the trust policy of the role must require the external ID")
	e.accounts.roleErr.Store(nil)
	updated, err := svc.UpdateKeyProvider(a.ctx, role)
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderStatus_Active, updated.Status)
	assert.Equal(t, accountARole, updated.Identity)
	assert.Equal(t, own.ExternalID, updated.ExternalID)
	assert.NotEmpty(t, updated.VerifiedAt)

	// the names of an org
	for name, code := range map[string]codes.Code{
		ownProvider:            codes.AlreadyExists,
		ca.SoftwareKeyProvider: codes.AlreadyExists,
		"":                     codes.InvalidArgument,
		"a b":                  codes.InvalidArgument,
	} {
		_, err = svc.RegisterKeyProvider(a.ctx, &privpb.RegisterKeyProviderRequest{
			Name:   name,
			Cloud:  pb.KeyProviderCloud_AWS,
			Region: "us-west-2",
		})
		requireCode(t, err, code)
	}

	// the own provider comes first, and takes the issuer that names none
	list, err := svc.GetKeyProviders(a.ctx, &privpb.GetKeyProvidersRequest{})
	require.NoError(t, err)
	require.Len(t, list.Providers, 2)
	assert.Equal(t, own.ID, list.Providers[0].ID)
	assert.Equal(t, ownProvider, list.Providers[0].Name)
	assert.Equal(t, ca.SoftwareKeyProvider, list.Providers[1].Name)
	rootA, err := svc.RegisterIssuer(a.ctx, rootRequest("A Root", ""))
	require.NoError(t, err)
	assert.Equal(t, own.ID, rootA.KeyProviderID)
	assert.Equal(t, ownProvider, rootA.KeyProvider)

	// the other org has the same cloud and name, and another account
	list, err = svc.GetKeyProviders(b.ctx, &privpb.GetKeyProvidersRequest{})
	require.NoError(t, err)
	require.Len(t, list.Providers, 1)
	ownB := awsProvider(t, svc, b, ownProvider, accountBKey)
	assert.Equal(t, accountBKey, ownB.Identity)
	rootB, err := svc.RegisterIssuer(b.ctx, rootRequest("B Root", ownProvider))
	require.NoError(t, err)
	assert.Equal(t, ownB.ID, rootB.KeyProviderID)

	// a provider of another org does not exist for this one
	_, err = svc.VerifyKeyProvider(b.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	requireStatus(t, err, codes.NotFound, "key provider not found")
	_, err = svc.UpdateKeyProvider(b.ctx, &privpb.UpdateKeyProviderRequest{ID: own.ID, Credentials: awsKey(accountBKey)})
	requireStatus(t, err, codes.NotFound, "key provider not found")
	_, err = svc.DeleteKeyProvider(b.ctx, &privpb.DeleteKeyProviderRequest{ID: own.ID})
	requireStatus(t, err, codes.NotFound, "key provider not found")

	// and neither does its key, whatever URI and provider an import names
	rowA, err := e.provider.GetIssuer(t.Context(), mustID(t, rootA.ID))
	require.NoError(t, err)
	assert.Contains(t, rowA.KeyID, "model=kp-"+own.ID)
	for _, name := range []string{"", ownProvider} {
		_, err = svc.ImportIssuer(b.ctx, &privpb.ImportIssuerRequest{
			Label:       "stolen",
			Type:        pb.AuthorityType_Root,
			Certificate: rootA.Certificate,
			KeyURI:      rowA.KeyID,
			KeyProvider: name,
		})
		requireCode(t, err, codes.InvalidArgument)
	}
	_, err = svc.ImportIssuer(a.ctx, &privpb.ImportIssuerRequest{
		Label:       "pem",
		Type:        pb.AuthorityType_Root,
		Certificate: rootA.Certificate,
		KeyPem:      "key",
		KeyProvider: ownProvider,
	})
	requireStatus(t, err, codes.InvalidArgument, "a key provider has the key of a key URI: key PEM is not allowed")

	// new credentials must be of the same account
	_, err = svc.UpdateKeyProvider(a.ctx, &privpb.UpdateKeyProviderRequest{ID: own.ID, Credentials: awsKey(accountBKey)})
	requireCode(t, err, codes.FailedPrecondition)
	require.ErrorContains(t, err, "the AWS account is not the one of the key provider")
	assert.Equal(t, accountARole, e.identity(t, svc, a, own.ID))
	updated, err = svc.UpdateKeyProvider(a.ctx, &privpb.UpdateKeyProviderRequest{ID: own.ID, Credentials: awsKey(accountANextKey)})
	require.NoError(t, err)
	assert.Equal(t, accountANextKey, updated.Identity)
	_, err = svc.PublishCrls(a.ctx, &privpb.PublishCrlsRequest{IKID: rootA.SKID, Force: true})
	require.NoError(t, err, "the issuer signs with the new credentials")

	// the feature turned off: nothing new, and what is there still works
	off := e.instance(t, false)
	_, err = off.RegisterKeyProvider(a.ctx, &privpb.RegisterKeyProviderRequest{Name: "x", Cloud: pb.KeyProviderCloud_AWS, Region: "us-west-2"})
	requireCode(t, err, codes.InvalidArgument)
	_, err = off.UpdateKeyProvider(a.ctx, &privpb.UpdateKeyProviderRequest{ID: own.ID, Credentials: awsKey(accountAKey)})
	requireCode(t, err, codes.InvalidArgument)
	_, err = off.PublishCrls(a.ctx, &privpb.PublishCrlsRequest{IKID: rootA.SKID, Force: true})
	require.NoError(t, err)

	// a provider goes after its last key
	_, err = svc.DeleteKeyProvider(a.ctx, &privpb.DeleteKeyProviderRequest{ID: own.ID})
	requireStatus(t, err, codes.FailedPrecondition, "the key provider has the key of an issuer that is not destroyed")
	for _, status := range []pb.IssuerStatus_Enum{pb.IssuerStatus_Archived, pb.IssuerStatus_Destroyed} {
		_, err = svc.UpdateIssuer(a.ctx, &privpb.UpdateIssuerRequest{ID: rootA.ID, Status: status})
		require.NoError(t, err)
	}
	_, err = off.DeleteKeyProvider(a.ctx, &privpb.DeleteKeyProviderRequest{ID: own.ID})
	require.NoError(t, err)
	left, err := svc.GetOrgKeyProviders(a.ctx, &privpb.GetOrgKeyProvidersRequest{})
	require.NoError(t, err)
	assert.Empty(t, left.Providers)
	_, err = svc.PublishCrls(b.ctx, &privpb.PublishCrlsRequest{IKID: rootB.SKID, Force: true})
	require.NoError(t, err, "the provider of the other org is not touched")

	// the events of the org have what was signed in to, and no secret
	want := []pb.EventType_Enum{
		pb.EventType_KeyProviderRegistered,
		pb.EventType_KeyProviderUpdated,
		pb.EventType_KeyProviderUpdated,
		pb.EventType_KeyProviderDeleted,
	}
	require.Eventually(t, func() bool {
		events, err := e.provider.ListEvents(context.Background(), &query.ListEventsRequest{
			OrgID: a.id.UInt64(),
			Limit: xdb.DefaultPageSize,
		})
		if err != nil {
			return false
		}
		count := 0
		for _, evt := range events.Rows {
			assert.NotContains(t, fmt.Sprintf("%+v", evt), accountSecret)
			if strings.HasPrefix(evt.Type.String(), "KeyProvider") {
				count++
			}
		}
		return count == len(want)
	}, eventsWait, eventsTick)
}

// identity returns what the provider signs in as, from the list of the org
func (e *orgProvidersEnv) identity(t *testing.T, svc *backend.Service, o *ownerOrg, id string) string {
	t.Helper()
	list, err := svc.GetOrgKeyProviders(o.ctx, &privpb.GetOrgKeyProvidersRequest{})
	require.NoError(t, err)
	for _, p := range list.Providers {
		assert.NotContains(t, p.String(), accountSecret)
		if p.ID == id {
			return p.Identity
		}
	}
	require.Fail(t, "no key provider", id)
	return ""
}

// TestService_OrgKeyProviders_Changed covers a provider that changes while an
// instance or a ceremony counts on it
func TestService_OrgKeyProviders_Changed(t *testing.T) {
	e := newOrgProvidersEnv(t)
	first, second := e.instance(t, true), e.instance(t, true)
	o := e.org(t, first, "Changed Keys")
	own := awsProvider(t, first, o, ownProvider, accountAKey)

	// the second instance has the provider in memory when the first one
	// replaces its credentials: it makes no issuer with the former ones, and
	// the next try has the new ones
	pending := &privpb.RegisterIssuerRequest{
		Label:       "one",
		Type:        pb.AuthorityType_Issuing,
		Subject:     &pb.X509Subject{CommonName: "one"},
		KeyProvider: ownProvider,
	}
	issuer, err := second.RegisterIssuer(o.ctx, pending)
	require.NoError(t, err)
	assert.Equal(t, own.ID, issuer.KeyProviderID)
	_, err = first.UpdateKeyProvider(o.ctx, &privpb.UpdateKeyProviderRequest{ID: own.ID, Credentials: awsKey(accountANextKey)})
	require.NoError(t, err)
	pending.Label = "two"
	_, err = second.RegisterIssuer(o.ctx, pending)
	require.NoError(t, err, "the row is read again for a new issuer")

	// a ceremony is approved for a provider: another one with the same name
	// needs new approvals
	approver := e.login(t, "Changed Keys Admin")
	_, err = e.provider.AddMember(t.Context(), &model.Membership{
		OrgID:  o.id,
		UserID: approver.ID,
		Role:   pb.Role_Admin,
	})
	require.NoError(t, err)
	approverCtx := memberCtx(approver, o.id.String())
	_, err = first.SetPolicy(o.ctx, &privpb.SetPolicyRequest{Approvals: 2})
	require.NoError(t, err)
	approved := func(label, provider string) string {
		t.Helper()
		c, err := first.CreateCeremony(o.ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootRequest(label, provider)})
		require.NoError(t, err)
		assert.Equal(t, provider, c.Preview.KeyProvider)
		_, err = first.ApproveCeremony(approverCtx, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
		require.NoError(t, err)
		return c.ID
	}
	spare := awsProvider(t, first, o, "spare", accountAKey)
	id := approved("kept", "spare")
	_, err = first.UpdateKeyProvider(o.ctx, &privpb.UpdateKeyProviderRequest{ID: spare.ID, Credentials: awsKey(accountANextKey)})
	require.NoError(t, err)
	id2 := approved("replaced", "spare")
	_, err = first.DeleteKeyProvider(o.ctx, &privpb.DeleteKeyProviderRequest{ID: spare.ID})
	require.NoError(t, err)
	_, err = first.ExecuteCeremony(o.ctx, &privpb.ExecuteCeremonyRequest{ID: id})
	requireCode(t, err, codes.InvalidArgument)
	again := awsProvider(t, first, o, "spare", accountBKey)
	assert.NotEqual(t, spare.ID, again.ID)
	_, err = first.ExecuteCeremony(o.ctx, &privpb.ExecuteCeremonyRequest{ID: id2})
	requireCode(t, err, codes.FailedPrecondition)

	// no issuer has its key in the provider yet, and its account is what was
	// approved: the credentials of another one are refused, and the key is
	// made where the approvers said
	id = approved("custody", "spare")
	_, err = second.UpdateKeyProvider(o.ctx, &privpb.UpdateKeyProviderRequest{ID: again.ID, Credentials: awsKey(accountANextKey)})
	requireCode(t, err, codes.FailedPrecondition)
	require.ErrorContains(t, err, "the AWS account is not the one of the key provider")
	assert.Equal(t, accountBKey, e.identity(t, first, o, again.ID))
	done, err := first.ExecuteCeremony(o.ctx, &privpb.ExecuteCeremonyRequest{ID: id})
	require.NoError(t, err)
	assert.Equal(t, again.ID, done.Issuer.KeyProviderID)
	e.requireKeyIn(t, done.Issuer.ID, accountBKey, accountAKey)

	// other credentials of the account that was approved need no new approvals
	rotated := awsProvider(t, first, o, "rotated", accountAKey)
	id = approved("rotated", "rotated")
	_, err = second.UpdateKeyProvider(o.ctx, &privpb.UpdateKeyProviderRequest{ID: rotated.ID, Credentials: awsKey(accountANextKey)})
	require.NoError(t, err)
	done, err = first.ExecuteCeremony(o.ctx, &privpb.ExecuteCeremonyRequest{ID: id})
	require.NoError(t, err)
	assert.Equal(t, rotated.ID, done.Issuer.KeyProviderID)
	e.requireKeyIn(t, done.Issuer.ID, accountAKey, accountBKey)
}

// orgChecks is the store of a checker that sees the key providers of one org:
// the DB of the tests has those of others
type orgChecks struct {
	db.Provider
	orgID xdb.ID
}

func (s *orgChecks) ListRoleKeyProviders(ctx context.Context, req *query.ListRoleKeyProvidersRequest) (*model.KeyProviderResult, error) {
	page, err := s.Provider.ListRoleKeyProviders(ctx, req)
	if err != nil {
		return nil, err
	}
	page.Rows = slices.DeleteFunc(page.Rows, func(row *model.KeyProvider) bool {
		return row.OrgID != s.orgID
	})
	return page, nil
}

// checker returns the checker of the roles of the org
func (e *orgProvidersEnv) checker(t *testing.T, o *ownerOrg) *ca.KeyProviderChecker {
	t.Helper()
	providers, err := ca.NewOrgKeyProviders(e.provider, e.dp, ca.OrgKeyProvidersConfig{
		Enabled:      true,
		AWSPrincipal: signerPrincipal,
		CheckRole:    e.accounts.checkRole,
	})
	require.NoError(t, err)
	// no registry has them, so none closes them
	t.Cleanup(func() { assert.NoError(t, providers.Close()) })
	return ca.NewKeyProviderChecker(&orgChecks{Provider: e.provider, orgID: o.id}, providers, "test")
}

// TestService_OrgKeyProviders_CheckedWhileVerified covers a scheduled check
// that stores its result while an Owner verifies the key provider: the
// verification asks for the role again, so an older answer never ends the
// restriction of a newer one
func TestService_OrgKeyProviders_CheckedWhileVerified(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	o := e.org(t, svc, "Checked While Verified")
	own, err := svc.RegisterKeyProvider(o.ctx, &privpb.RegisterKeyProviderRequest{
		Name:        ownProvider,
		Cloud:       pb.KeyProviderCloud_AWS,
		Region:      "us-west-2",
		Credentials: &pb.KeyProviderCredentials{RoleARN: accountARole},
	})
	require.NoError(t, err)
	verify := func() (*pb.OrgKeyProvider, error) {
		return svc.VerifyKeyProvider(o.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	}
	_, err = verify()
	require.NoError(t, err)
	checker := e.checker(t, o)
	// checked runs the check after the verification has its answer
	checked := func(answer error) {
		run := func() {
			e.accounts.roleErr.Store(&answer)
			_, err := checker.CheckAll(t.Context())
			require.NoError(t, err)
		}
		e.accounts.onCheck.Store(&run)
	}

	checked(errors.WithStack(awskmscrypto.ErrExternalIDNotRequired))
	_, err = verify()
	requireCode(t, err, codes.FailedPrecondition)
	require.ErrorContains(t, err, "the trust policy of the role must require the external ID")
	row, err := e.provider.GetKeyProvider(t.Context(), o.id.UInt64(), mustID(t, own.ID))
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Open, row.RoleCheck)

	// a check that agrees does not fail the verification
	e.accounts.roleErr.Store(nil)
	checked(nil)
	fixed, err := verify()
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, fixed.RoleCheck)
	_, err = svc.RegisterIssuer(o.ctx, rootRequest("After", ownProvider))
	require.NoError(t, err)
}

// TestService_OrgKeyProviders_OpenRole covers a role whose trust policy the
// org opens after it was verified: no new issuer, whichever way it is asked
// for, until the role is fixed, and the ones that are there keep signing
func TestService_OrgKeyProviders_OpenRole(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	o := e.org(t, svc, "Open Role")
	own, err := svc.RegisterKeyProvider(o.ctx, &privpb.RegisterKeyProviderRequest{
		Name:        ownProvider,
		Cloud:       pb.KeyProviderCloud_AWS,
		Region:      "us-west-2",
		Credentials: &pb.KeyProviderCredentials{RoleARN: accountARole},
	})
	require.NoError(t, err)
	own, err = svc.VerifyKeyProvider(o.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, own.RoleCheck)
	assert.Empty(t, own.CheckedAt)
	root, err := svc.RegisterIssuer(o.ctx, rootRequest("Before", ownProvider))
	require.NoError(t, err)

	checker := e.checker(t, o)
	check := func(answer error) *pb.OrgKeyProvider {
		t.Helper()
		e.accounts.roleErr.Store(&answer)
		res, err := checker.CheckAll(t.Context())
		require.NoError(t, err)
		require.Zero(t, res.Failed)
		list, err := svc.GetOrgKeyProviders(o.ctx, &privpb.GetOrgKeyProvidersRequest{})
		require.NoError(t, err)
		require.Len(t, list.Providers, 1)
		return list.Providers[0]
	}

	open := check(errors.WithStack(awskmscrypto.ErrExternalIDNotRequired))
	assert.Equal(t, pb.KeyProviderCheck_Open, open.RoleCheck)
	assert.NotEmpty(t, open.CheckedAt)
	assert.Equal(t, pb.KeyProviderStatus_Active, open.Status)
	const refused = ownProvider + ": the role of the key provider does not require its exact external ID: " +
		"require it in the trust policy of the role, then verify the key provider"

	for _, name := range []string{ownProvider, ""} {
		_, err = svc.RegisterIssuer(o.ctx, rootRequest("After", name))
		requireStatus(t, err, codes.FailedPrecondition, refused)
	}
	row, err := e.provider.GetIssuer(t.Context(), mustID(t, root.ID))
	require.NoError(t, err)
	_, err = svc.ImportIssuer(o.ctx, &privpb.ImportIssuerRequest{
		Label:       "imported",
		Type:        pb.AuthorityType_Root,
		Certificate: root.Certificate,
		KeyURI:      row.KeyID,
		KeyProvider: ownProvider,
	})
	requireStatus(t, err, codes.FailedPrecondition, refused)

	// the issuer that is there signs, in a process that reads the row now
	_, err = e.instance(t, true).PublishCrls(o.ctx, &privpb.PublishCrlsRequest{IKID: root.SKID, Force: true})
	require.NoError(t, err)

	// a verification fails while the role is open, and ends it at once after
	_, err = svc.VerifyKeyProvider(o.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	requireCode(t, err, codes.FailedPrecondition)
	e.accounts.roleErr.Store(nil)
	fixed, err := svc.VerifyKeyProvider(o.ctx, &privpb.VerifyKeyProviderRequest{ID: own.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, fixed.RoleCheck)
	_, err = svc.RegisterIssuer(o.ctx, rootRequest("After", ownProvider))
	require.NoError(t, err)

	// and so does the next check that finds the role in order, but not one
	// that is denied
	assert.Equal(t, pb.KeyProviderCheck_Open, check(errors.WithStack(awskmscrypto.ErrExternalIDNotRequired)).RoleCheck)
	assert.Equal(t, pb.KeyProviderCheck_Denied, check(errors.WithStack(awskmscrypto.ErrRoleDenied)).RoleCheck)
	const denied = ownProvider + ": the service cannot assume the role of the key provider: " +
		"check the role and its trust policy, then verify the key provider"
	_, err = svc.RegisterIssuer(o.ctx, rootRequest("Denied", ownProvider))
	requireStatus(t, err, codes.FailedPrecondition, denied)
	assert.Equal(t, pb.KeyProviderCheck_Passed, check(nil).RoleCheck)
	_, err = svc.RegisterIssuer(o.ctx, rootRequest("Again", ownProvider))
	require.NoError(t, err)

	// a deployment that takes no role any more does not check this one: no new
	// issuer there, and the ones that are there sign
	off := e.instanceAs(t, true, "")
	for _, name := range []string{ownProvider, ""} {
		_, err = off.RegisterIssuer(o.ctx, rootRequest("Unchecked", name))
		requireStatus(t, err, codes.FailedPrecondition, ownProvider+": the server takes no role of AWS: update the key provider with an access key")
	}
	_, err = off.PublishCrls(o.ctx, &privpb.PublishCrlsRequest{IKID: root.SKID, Force: true})
	require.NoError(t, err)

	// a role that is found open after an operation selected its provider and
	// before it makes the key
	found := func() { check(errors.WithStack(awskmscrypto.ErrExternalIDNotRequired)) }
	e.accounts.onLoad.Store(&found)
	_, err = e.instance(t, true).RegisterIssuer(o.ctx, rootRequest("Between", ownProvider))
	requireStatus(t, err, codes.FailedPrecondition, refused)
	assert.Equal(t, pb.KeyProviderCheck_Passed, check(nil).RoleCheck)
	found = func() { check(errors.WithStack(awskmscrypto.ErrRoleDenied)) }
	e.accounts.onLoad.Store(&found)
	_, err = e.instance(t, true).RegisterIssuer(o.ctx, rootRequest("Between", ownProvider))
	requireStatus(t, err, codes.FailedPrecondition, denied)
	assert.Equal(t, pb.KeyProviderCheck_Passed, check(nil).RoleCheck)

	// a ceremony that is approved while the role is in order
	approver := e.member(t, o)
	_, err = svc.SetPolicy(o.ctx, &privpb.SetPolicyRequest{Approvals: 2})
	require.NoError(t, err)
	ceremony, err := svc.CreateCeremony(o.ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootRequest("Approved", ownProvider)})
	require.NoError(t, err)
	approverCtx := memberCtx(approver, o.id.String())
	_, err = svc.ApproveCeremony(approverCtx, &privpb.ApproveCeremonyRequest{ID: ceremony.ID, Digest: ceremony.Digest})
	require.NoError(t, err)
	check(errors.WithStack(awskmscrypto.ErrExternalIDNotRequired))
	_, err = svc.ExecuteCeremony(o.ctx, &privpb.ExecuteCeremonyRequest{ID: ceremony.ID})
	requireStatus(t, err, codes.FailedPrecondition, refused)

	count := func(typ pb.EventType_Enum) int {
		events, err := e.provider.ListEvents(t.Context(), &query.ListEventsRequest{
			OrgID: o.id.UInt64(),
			Type:  typ,
			Limit: xdb.DefaultPageSize,
		})
		require.NoError(t, err)
		return len(events.Rows)
	}
	assert.Equal(t, 6, count(pb.EventType_KeyProviderCheckFailed))
	assert.Equal(t, 3, count(pb.EventType_KeyProviderCheckPassed))
}

// requireKeyIn checks which of two accounts has the key of the issuer
func (e *orgProvidersEnv) requireKeyIn(t *testing.T, issuerID, account, other string) {
	t.Helper()
	row, err := e.provider.GetIssuer(t.Context(), mustID(t, issuerID))
	require.NoError(t, err)
	uri, err := cryptoprov.ParsePrivateKeyURI(row.KeyID)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]string{
		"Manufacturer": uri.Manufacturer(),
		"Model":        uri.Model(),
		"Attributes":   "Region=us-west-2",
	})
	require.NoError(t, err)
	cfg, err := cryptoprov.ParseTokenConfig("account.json", data)
	require.NoError(t, err)
	find := func(key string) error {
		prov, err := e.accounts.load(cfg, &cryptoprov.Credentials{
			AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     key,
				SecretAccessKey: accountSecret,
			},
		})
		require.NoError(t, err)
		_, err = prov.GetKey(t.Context(), uri.ID())
		return err
	}
	require.NoError(t, find(account))
	require.ErrorIs(t, find(other), cryptoprov.ErrKeyNotFound)
}

// TestService_OrgKeyProviders_Import registers an issuer from a key that the
// org made in its account
func TestService_OrgKeyProviders_Import(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	o := e.org(t, svc, "Imported Keys")
	own := awsProvider(t, svc, o, ownProvider, accountAKey)

	data, err := json.Marshal(map[string]string{
		"Manufacturer": own.Manufacturer,
		"Model":        own.Model,
		"Attributes":   "Region=us-west-2",
	})
	require.NoError(t, err)
	cfg, err := cryptoprov.ParseTokenConfig("account.json", data)
	require.NoError(t, err)
	account, err := e.accounts.load(cfg, &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			AccessKeyID:     accountAKey,
			SecretAccessKey: accountSecret,
		},
	})
	require.NoError(t, err)
	// makeKey returns the request to import a new key with the label
	makeKey := func(label string) *privpb.ImportIssuerRequest {
		t.Helper()
		key, err := account.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
			Label: label,
			Type:  certutil.KeyTypeECDSA,
			Size:  256,
		})
		require.NoError(t, err)
		keyID, _, err := account.IdentifyKey(t.Context(), key)
		require.NoError(t, err)
		uri, _, err := account.ExportKey(t.Context(), keyID)
		require.NoError(t, err)
		signer := key.(crypto.Signer)
		crt := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: "Imported Root"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, crt, crt, signer.Public(), signer)
		require.NoError(t, err)
		return &privpb.ImportIssuerRequest{
			Label:       "imported",
			Type:        pb.AuthorityType_Root,
			Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			KeyURI:      uri,
			KeyProvider: ownProvider,
		}
	}

	// a key of the account that was not made for the org-wide scope
	_, err = svc.ImportIssuer(o.ctx, makeKey("payments"))
	requireCode(t, err, codes.InvalidArgument)
	req := makeKey(ca.KeyLabel(o.id, xdb.ID(0), "imported"))
	// the URI alone does not find the provider of the org
	unnamed := proto.CloneOf(req)
	unnamed.KeyProvider = ""
	_, err = svc.ImportIssuer(o.ctx, unnamed)
	requireCode(t, err, codes.InvalidArgument)

	issuer, err := svc.ImportIssuer(o.ctx, req)
	require.NoError(t, err)
	assert.Equal(t, own.ID, issuer.KeyProviderID)
	assert.Equal(t, ownProvider, issuer.KeyProvider)
	_, err = svc.PublishCrls(o.ctx, &privpb.PublishCrlsRequest{IKID: issuer.SKID, Force: true})
	require.NoError(t, err)
}

// TestService_OrgKeyProviders_Limit covers the number of providers of an org
func TestService_OrgKeyProviders_Limit(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, true)
	o := e.org(t, svc, "Many Keys")
	req := &privpb.RegisterKeyProviderRequest{
		Cloud:  pb.KeyProviderCloud_AWS,
		Region: "us-west-2",
	}
	for i := range model.MaxKeyProviders {
		req.Name = fmt.Sprintf("kms-%d", i)
		_, err := svc.RegisterKeyProvider(o.ctx, req)
		require.NoError(t, err)
	}
	req.Name = "one-more"
	_, err := svc.RegisterKeyProvider(o.ctx, req)
	requireStatus(t, err, codes.FailedPrecondition, fmt.Sprintf("an org has at most %d key providers", model.MaxKeyProviders))
}
