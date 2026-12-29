package backend

import (
	"context"
	"crypto"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// uriProvider is a crypto provider that keeps its keys, as a KMS or an HSM
// does: it exports the URI of a key and never the key
type uriProvider struct {
	cryptoprov.Provider
	// KeyManager destroys the keys, when the provider manages them
	cryptoprov.KeyManager
	manufacturer string
	kind         cryptoprov.ProviderType
	// made counts the keys made, with those destroyed since
	made atomic.Int32
	// onExport runs when a key is exported, the last request to the provider
	// before the certificate of the key is signed; nil runs nothing
	onExport func()
}

func (p *uriProvider) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	p.made.Add(1)
	return p.Provider.GenerateKey(ctx, req)
}

func (p *uriProvider) Manufacturer() string {
	return p.manufacturer
}

func (p *uriProvider) Type() cryptoprov.ProviderType {
	return p.kind
}

// DestroyKey destroys nothing for a context that has ended, as the client of
// a KMS does
func (p *uriProvider) DestroyKey(ctx context.Context, keyID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.KeyManager.DestroyKey(ctx, keyID)
}

func (p *uriProvider) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	if p.onExport != nil {
		p.onExport()
	}
	uri := fmt.Sprintf("pkcs11:manufacturer=%s;model=%s;serial=1;type=private;id=%s", p.manufacturer, p.Model(), keyID)
	return uri, nil, nil
}

// newURIKeyProvider returns a key provider over a uriProvider of its own
func newURIKeyProvider(t testing.TB, name string, kind cryptoprov.ProviderType, types, orgs []string) *core.KeyProvider {
	t.Helper()
	inmem := inmemcrypto.NewProvider()
	prov := &uriProvider{
		Provider:     inmem,
		KeyManager:   inmem,
		manufacturer: "TEST-" + name,
		kind:         kind,
	}
	kp, err := core.NewKeyProvider(name, "the "+name+" provider", prov, types, orgs)
	require.NoError(t, err)
	return kp
}

// withKeyProviders gives the CA of the tests the key providers of a
// deployment: an HSM of the test org alone, a KMS for the tiers that sign
// CA certificates, a KMS for the issuing tiers and the software provider
func (tca *testCA) withKeyProviders(t testing.TB) {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	software, err := core.NewKeyProvider(core.SoftwareKeyProvider, "software keys", tca.prov, nil, nil)
	require.NoError(t, err)
	tca.keys, err = core.NewKeys([]*core.KeyProvider{
		newURIKeyProvider(t, "other-hsm", cryptoprov.ProviderTypePKCS11, nil, []string{"2"}),
		newURIKeyProvider(t, "root", cryptoprov.ProviderTypeAWS, []string{"Root", "Intermediate"}, nil),
		newURIKeyProvider(t, "issuing", cryptoprov.ProviderTypeGCP, []string{"Issuing", "Shaken", "ShakenDelegated"}, []string{"1", "2"}),
		software,
	}, dp)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{})
}

func TestService_GetKeyProviders(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	tca.withKeyProviders(t)
	svc := tca.service()
	ctx := testCtx("42", "1")

	_, err := svc.GetKeyProviders(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = tca.noCA().GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	_, err = svc.GetKeyProviders(testCtx("42", ""), &privpb.GetKeyProvidersRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{OrgID: "2"})
	assert.EqualError(t, err, "forbidden: org mismatch")
	_, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{ProjectID: "x"})
	assert.EqualError(t, err, "bad_request: invalid project ID")
	_, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")

	// the providers of the org in the order of preference, without the HSM
	// of another org and with nothing of their configuration
	res, err := svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{})
	require.NoError(t, err)
	assert.Equal(t, []*pb.KeyProvider{
		{
			Name:           "root",
			Description:    "the root provider",
			Kind:           pb.KeyProviderKind_KMS,
			Manufacturer:   "TEST-root",
			AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate},
		},
		{
			Name:           "issuing",
			Description:    "the issuing provider",
			Kind:           pb.KeyProviderKind_KMS,
			Manufacturer:   "TEST-issuing",
			AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_Shaken, pb.AuthorityType_ShakenDelegated},
		},
		{
			Name:         core.SoftwareKeyProvider,
			Description:  "software keys",
			Kind:         pb.KeyProviderKind_Software,
			Manufacturer: "inmem",
		},
	}, res.Providers)

	names := func(res *pb.KeyProvidersResponse) []string {
		list := make([]string, 0, len(res.Providers))
		for _, p := range res.Providers {
			list = append(list, p.Name)
		}
		return list
	}
	// the providers of one authority type, for an admin of a project too
	res, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{
		ProjectID: "201",
		Type:      pb.AuthorityType_Shaken,
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"issuing", "inmem"}, names(res))
	res, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{Type: pb.AuthorityType_Root})
	require.NoError(t, err)
	assert.Equal(t, []string{"root", "inmem"}, names(res))

	// a service caller names the org: another org has its own HSM first
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(2)).Return(&model.Org{ID: xdb.NewID(2), Status: pb.ItemStatus_Active}, nil)
	res, err = svc.GetKeyProviders(serviceCtx("trustyca-admin"), &privpb.GetKeyProvidersRequest{OrgID: "2"})
	require.NoError(t, err)
	assert.Equal(t, []string{"other-hsm", "root", "issuing", "inmem"}, names(res))
	assert.Equal(t, pb.KeyProviderKind_PKCS11, res.Providers[0].Kind)
	_, err = svc.GetKeyProviders(serviceCtx("trustyca-ra"), &privpb.GetKeyProvidersRequest{})
	assert.EqualError(t, err, "bad_request: org ID is required")

	// with software keys disabled the software provider is not offered
	tca.keys.DisableSoftwareKeys()
	operator := operatorCtx("1")
	res, err = svc.GetKeyProviders(operator, &privpb.GetKeyProvidersRequest{Type: pb.AuthorityType_Root})
	require.NoError(t, err)
	assert.Equal(t, []string{"other-hsm", "root"}, names(res))
	_, err = svc.GetKeyProviders(operator, &privpb.GetKeyProvidersRequest{ProjectID: "201"})
	assert.EqualError(t, err, "bad_request: org ID is required with a project ID")
	res, err = svc.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"root", "issuing"}, names(res))

	// a deployment without providers has an empty list, not an error
	none, err := core.NewKeys(nil, nil)
	require.NoError(t, err)
	empty := New(tca.cadb, tca.orgsdb, newFakeAuthorizer(), NewTestRegistry(t, tca.cadb, none, core.Options{}))
	res, err = empty.GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{})
	require.NoError(t, err)
	assert.Empty(t, res.Providers)
	assert.NotNil(t, res.Providers)
}

// TestService_RegisterIssuer_KeyProvider covers the key provider of a new
// issuer: the one the request names, or the first that admits the org and
// takes the authority type
func TestService_RegisterIssuer_KeyProvider(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	tca.withKeyProviders(t)
	svc := tca.service()
	ctx := testCtx("42", "1")
	request := func(label string, typ pb.AuthorityType_Enum, provider string) *privpb.RegisterIssuerRequest {
		return &privpb.RegisterIssuerRequest{
			Label:       label,
			Type:        typ,
			Subject:     &pb.X509Subject{CommonName: label + " CA"},
			KeyProvider: provider,
		}
	}

	// a provider that does not exist, one of another org and one that does
	// not take the type are refused alike, before a key is generated
	for _, tc := range []struct {
		typ      pb.AuthorityType_Enum
		provider string
	}{
		{pb.AuthorityType_Issuing, "nope"},
		{pb.AuthorityType_Issuing, "other-hsm"},
		{pb.AuthorityType_Issuing, "root"},
		{pb.AuthorityType_Intermediate, "issuing"},
		{pb.AuthorityType_Issuing, "TEST-issuing"},
	} {
		_, err := svc.RegisterIssuer(ctx, request("REFUSED", tc.typ, tc.provider))
		assert.EqualError(t, err, "bad_request: invalid key provider: "+tc.provider, "%s for %s", tc.provider, tc.typ)
	}

	// without a name, the first provider of the type: the key stays in the
	// provider and the row has its name and the URI of the key
	storeIssuer(tca, func(m *model.Issuer) {
		assert.Equal(t, "issuing", m.KeyProvider)
		assert.True(t, core.IsKeyURI(m.KeyID), m.KeyID)
		assert.Contains(t, m.KeyID, "manufacturer=TEST-issuing;")
		assert.Empty(t, m.KeyProtected.String())
		assert.Equal(t, pb.IssuerStatus_Pending, m.Status)
	})
	issuing, err := svc.RegisterIssuer(ctx, request("ISSUING", pb.AuthorityType_Issuing, ""))
	require.NoError(t, err)
	assert.Equal(t, "issuing", issuing.KeyProvider)
	assert.NotEmpty(t, issuing.Csr)

	storeIssuer(tca, func(m *model.Issuer) {
		assert.Equal(t, "root", m.KeyProvider)
		assert.Contains(t, m.KeyID, "manufacturer=TEST-root;")
	})
	l1, err := svc.RegisterIssuer(ctx, request("L1", pb.AuthorityType_Intermediate, ""))
	require.NoError(t, err)
	assert.Equal(t, "root", l1.KeyProvider)

	// a named provider further down the list
	storeIssuer(tca, func(m *model.Issuer) {
		assert.Equal(t, core.SoftwareKeyProvider, m.KeyProvider)
		assert.Equal(t, "trustyca/1/0/SOFT", m.KeyID)
		assert.NotEmpty(t, m.KeyProtected.String())
	})
	soft, err := svc.RegisterIssuer(ctx, request("SOFT", pb.AuthorityType_Issuing, core.SoftwareKeyProvider))
	require.NoError(t, err)
	assert.Equal(t, core.SoftwareKeyProvider, soft.KeyProvider)

	// the key of a provider signs: the pending issuer is loaded by its URI
	issuingID, err := xdb.ParseID(issuing.ID)
	require.NoError(t, err)
	row, ok := tca.rows.issuers[issuingID.UInt64()]
	require.True(t, ok)
	signer, err := tca.keys.Signer(ctx, row)
	require.NoError(t, err)
	assert.NotNil(t, signer.Public())

	// software keys disabled: the software provider is refused by name and
	// skipped without one
	tca.keys.DisableSoftwareKeys()
	_, err = svc.RegisterIssuer(ctx, request("SOFT2", pb.AuthorityType_Issuing, core.SoftwareKeyProvider))
	assert.EqualError(t, err, "bad_request: invalid key provider: software keys are not allowed: use a key of a crypto provider")

	// no provider of the org takes the type
	only, err := core.NewKeys([]*core.KeyProvider{
		newURIKeyProvider(t, "root-only", cryptoprov.ProviderTypeAWS, []string{"Root"}, nil),
	}, nil)
	require.NoError(t, err)
	limited := New(tca.cadb, tca.orgsdb, newFakeAuthorizer(), NewTestRegistry(t, tca.cadb, only, core.Options{}))
	_, err = limited.RegisterIssuer(ctx, request("NONE", pb.AuthorityType_Issuing, ""))
	assert.EqualError(t, err, "bad_request: no key provider for an authority of type Issuing")
}
