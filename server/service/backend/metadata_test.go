package backend

import (
	"context"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

// The public addresses of the tests: the routes of the AIA listener of the
// deployment, an address its operator does not list, and the one an issuer
// was given before there was a list
const (
	metaAiaURL    = "http://aia.example.com/v1/cert/:ISSUER_ID"
	metaAiaURLVar = "http://aia.example.com/v1/cert/${ISSUER_ID}"
	metaOcspURL   = "http://aia.example.com/v1/ocspi/:ISSUER_ID"
	metaCrlURL    = "http://aia.example.com/v1/crl/:ISSUER_ID"
	metaOtherURL  = "http://elsewhere.example/v1/cert/:ISSUER_ID"
	metaLegacyURL = "http://old.example.com/ca/${ISSUER_ID}.crt"

	metaAiaRefused = "bad_request: invalid config: AiaURL: the URL is not one of the URL templates the server allows"
	metaCrlRefused = "bad_request: invalid config: CrlURL: the URL is not one of the URL templates the server allows"
)

// listedURLs is a deployment that lists the AIA and CRL addresses of its
// issuers and only offers one for OCSP
func listedURLs() core.IssuerURLsConfig {
	return core.IssuerURLsConfig{
		AIA: core.URLTemplates{
			Default: metaAiaURL,
			Allowed: []string{metaAiaURL},
		},
		OCSP: core.URLTemplates{
			Default: metaOcspURL,
		},
		CRL: core.URLTemplates{
			Allowed: []string{metaCrlURL},
		},
	}
}

// withIssuerURLs gives the CA of the tests the public addresses of a
// configuration, as a restart with another `ca.issuer_urls` does: the rows
// and the ceremonies stay
func (tca *testCA) withIssuerURLs(t testing.TB, cfg core.IssuerURLsConfig) {
	t.Helper()
	urls, err := core.NewIssuerURLs(cfg)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{IssuerURLs: urls})
}

func TestService_GetServerMetadata(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")

	// a deployment without the section answers every address, explicitly
	// not configured
	res, err := tca.service().GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	require.NoError(t, err)
	unconfigured := &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured}
	assert.True(t, proto.Equal(&pb.ServerMetadata{
		IssuerURLs: &pb.IssuerURLs{
			AiaURL:  unconfigured,
			OcspURL: unconfigured,
			CrlURL:  unconfigured,
		},
		// an instance without key providers of orgs says so
		OrgKeyProviders: &pb.OrgKeyProvidersMetadata{},
	}, res), "%v", res)
	// the JSON of the API keeps the three entries and their mode, and the
	// entry of the key providers of orgs, which tells an instance that takes
	// none from one that does not report it
	js, err := res.MarshalJSON()
	require.NoError(t, err)
	assert.JSONEq(t, `{"IssuerURLs":{"AiaURL":{"Mode":1},"OcspURL":{"Mode":1},"CrlURL":{"Mode":1}},"OrgKeyProviders":{}}`, string(js))

	// a registry without key management answers both entries too
	bare := New(tca.cadb, tca.orgsdb, newFakeAuthorizer(), NewTestRegistry(t, tca.cadb, nil, core.Options{}))
	res, err = bare.GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	require.NoError(t, err)
	assert.True(t, proto.Equal(unconfigured, res.IssuerURLs.GetAiaURL()), "%v", res.IssuerURLs)
	assert.True(t, proto.Equal(&pb.OrgKeyProvidersMetadata{}, res.OrgKeyProviders), "%v", res.OrgKeyProviders)

	tca.withIssuerURLs(t, listedURLs())
	svc := tca.service()
	_, err = svc.GetServerMetadata(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = tca.noCA().GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	_, err = svc.GetServerMetadata(testCtx(orgAdminUser, ""), &privpb.GetServerMetadataRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{OrgID: "2"})
	assert.EqualError(t, err, "forbidden: org mismatch")
	_, err = svc.GetServerMetadata(serviceCtx("trustyca-ra"), &privpb.GetServerMetadataRequest{})
	assert.EqualError(t, err, "bad_request: org ID is required")

	exp := &pb.ServerMetadata{
		IssuerURLs: &pb.IssuerURLs{
			AiaURL: &pb.IssuerURLTemplates{
				Mode:    pb.IssuerURLMode_Restricted,
				Default: metaAiaURL,
				Allowed: []string{metaAiaURL},
			},
			OcspURL: &pb.IssuerURLTemplates{
				Mode:    pb.IssuerURLMode_Suggested,
				Default: metaOcspURL,
			},
			CrlURL: &pb.IssuerURLTemplates{
				Mode:    pb.IssuerURLMode_Restricted,
				Allowed: []string{metaCrlURL},
			},
		},
		OrgKeyProviders: &pb.OrgKeyProvidersMetadata{},
	}
	res, err = svc.GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, res), "%v", res)
	// the answer is the caller's: the configuration is not changed through
	// it
	res.IssuerURLs.AiaURL.Allowed[0] = metaOtherURL
	res, err = svc.GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, res), "%v", res)

	// the metadata is the same for every org: the operator names none, and a
	// service caller names the one it acts for
	res, err = svc.GetServerMetadata(operatorCtx("2"), &privpb.GetServerMetadataRequest{})
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, res), "%v", res)
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(2)).Return(&model.Org{ID: xdb.NewID(2), Status: pb.ItemStatus_Active}, nil)
	res, err = svc.GetServerMetadata(serviceCtx("trustyca-admin"), &privpb.GetServerMetadataRequest{OrgID: "2"})
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, res), "%v", res)

	// every member of the org and an API key that reads the CA get it; a
	// key without the scope does not
	authorizer := newFakeAuthorizer()
	err = authctx.CheckAccess(testCtx(projectViewerUser, "1"), authorizer, &privpb.GetServerMetadataRequest{}, pb.CA_GetServerMetadata_FullMethodName)
	require.NoError(t, err)
	err = authctx.CheckAccess(apiKeyCtx("1", ""), authorizer, &privpb.GetServerMetadataRequest{}, pb.CA_GetServerMetadata_FullMethodName)
	require.NoError(t, err)
	err = authctx.CheckAccess(apiKeyScopedCtx("1", "", "certs:issue"), authorizer, &privpb.GetServerMetadataRequest{}, pb.CA_GetServerMetadata_FullMethodName)
	assert.ErrorContains(t, err, "forbidden: ")
}

// TestService_IssuerURLs_Register covers the list of a deployment on the
// settings of a new issuer and of an imported one
func TestService_IssuerURLs_Register(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	pending := func(label string, cfg *pb.IssuerConfig) *privpb.RegisterIssuerRequest {
		return &privpb.RegisterIssuerRequest{
			Label:   label,
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: label + " CA"},
			Config:  cfg,
		}
	}

	// a deployment without a list takes any address, as before
	storeIssuer(tca, nil)
	res, err := tca.service().RegisterIssuer(ctx, pending("FREE", &pb.IssuerConfig{AiaURL: metaOtherURL}))
	require.NoError(t, err)
	assert.Equal(t, metaOtherURL, res.Config.AiaURL)

	tca.withIssuerURLs(t, listedURLs())
	svc := tca.service()
	_, err = svc.RegisterIssuer(ctx, pending("L1", &pb.IssuerConfig{AiaURL: metaOtherURL, CrlURL: metaCrlURL}))
	assert.EqualError(t, err, metaAiaRefused)
	_, err = svc.RegisterIssuer(ctx, pending("L1", &pb.IssuerConfig{AiaURL: metaAiaURL, CrlURL: metaAiaURL}))
	assert.EqualError(t, err, metaCrlRefused, "the template of another address")
	// the operator is under the list of the deployment as an org is: the
	// settings are refused before a key is made
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	byOperator := pending("L1", &pb.IssuerConfig{AiaURL: metaOtherURL})
	byOperator.OrgID = "1"
	_, err = svc.RegisterIssuer(operatorCtx("1"), byOperator)
	assert.EqualError(t, err, metaAiaRefused)
	_, err = tca.rows.findIssuer(ctx, 1, 0, "L1")
	assert.True(t, xdb.IsNotFoundError(err), "no key was made for a refused issuer")

	// the listed templates in either spelling, an address without a list,
	// and no address at all
	storeIssuer(tca, func(m *model.Issuer) {
		assert.Contains(t, m.Config.String(), `"AiaURL":"`+metaAiaURLVar+`"`, "the settings are stored as given")
	})
	res, err = svc.RegisterIssuer(ctx, pending("L1", &pb.IssuerConfig{
		AiaURL:               metaAiaURLVar,
		CrlURL:               metaCrlURL,
		OcspURL:              "http://ocsp.elsewhere.example/",
		DelegatedOcspProfile: testOCSPProfile,
	}))
	require.NoError(t, err)
	assert.Equal(t, metaAiaURLVar, res.Config.AiaURL)
	assert.Equal(t, metaCrlURL, res.Config.CrlURL)
	storeIssuer(tca, nil)
	res, err = svc.RegisterIssuer(ctx, pending("L2", &pb.IssuerConfig{CrlExpiry: "24h"}))
	require.NoError(t, err)
	assert.Empty(t, res.Config.AiaURL)
	storeIssuer(tca, nil)
	_, err = svc.RegisterIssuer(ctx, pending("L3", nil))
	require.NoError(t, err)

	// an import is refused before its key is read
	root := testutils.NewTestCA(t, "Import Root", nil)
	l1 := testutils.NewTestCA(t, "Import L1", root)
	imported := func(cfg *pb.IssuerConfig) *privpb.ImportIssuerRequest {
		return &privpb.ImportIssuerRequest{
			Label:       "BYO",
			Type:        pb.AuthorityType_Issuing,
			Certificate: testutils.CertPEM(l1.Cert),
			Root:        testutils.CertPEM(root.Cert),
			KeyPem:      keyPEM(t, l1.Key),
			Config:      cfg,
		}
	}
	_, err = svc.ImportIssuer(ctx, imported(&pb.IssuerConfig{CrlURL: "http://crl.elsewhere.example/byo.crl"}))
	assert.EqualError(t, err, metaCrlRefused)
	refused := imported(&pb.IssuerConfig{AiaURL: metaOtherURL})
	refused.KeyPem = "not a key"
	_, err = svc.ImportIssuer(ctx, refused)
	assert.EqualError(t, err, metaAiaRefused)
	storeIssuer(tca, nil)
	res, err = svc.ImportIssuer(ctx, imported(&pb.IssuerConfig{AiaURL: metaAiaURL, CrlURL: metaCrlURL}))
	require.NoError(t, err)
	assert.Equal(t, metaCrlURL, res.Config.CrlURL)
}

// TestService_IssuerURLs_Update covers the list of a deployment on a change
// of the settings: an issuer registered before the list keeps its address
// and takes no other that is not listed
func TestService_IssuerURLs_Update(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	issuer := tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), "OLD", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AiaURL:    metaLegacyURL,
		CrlExpiry: "24h",
	})
	tca.withIssuerURLs(t, listedURLs())
	svc := tca.service()
	update := func(cfg *pb.IssuerConfig) (*pb.Issuer, error) {
		return svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: issuer.ID.String(), Config: cfg})
	}
	stored := func() {
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, q *query.UpdateIssuerRequest) (*model.Issuer, error) {
				return tca.rows.update(issuer.ID, func(m *model.Issuer) { m.Config = model.JSON(q.Config) }), nil
			})
	}

	// the address the issuer has stays, with the other settings changed
	// and a listed CRL address added
	stored()
	res, err := update(&pb.IssuerConfig{AiaURL: metaLegacyURL, CrlURL: metaCrlURL, CrlExpiry: "48h"})
	require.NoError(t, err)
	assert.Equal(t, metaLegacyURL, res.Config.AiaURL)
	assert.Equal(t, "48h", res.Config.CrlExpiry)

	// another address is one of the list
	_, err = update(&pb.IssuerConfig{AiaURL: metaOtherURL, CrlURL: metaCrlURL})
	assert.EqualError(t, err, metaAiaRefused)
	_, err = update(&pb.IssuerConfig{AiaURL: metaLegacyURL, CrlURL: metaLegacyURL})
	assert.EqualError(t, err, metaCrlRefused, "the address the issuer has for another field")
	stored()
	res, err = update(&pb.IssuerConfig{AiaURL: metaAiaURL, CrlURL: metaCrlURL})
	require.NoError(t, err)
	assert.Equal(t, metaAiaURL, res.Config.AiaURL)

	// the address it had is gone with the change
	_, err = update(&pb.IssuerConfig{AiaURL: metaLegacyURL, CrlURL: metaCrlURL})
	assert.EqualError(t, err, metaAiaRefused)
	// and an issuer may have none
	stored()
	res, err = update(&pb.IssuerConfig{CrlExpiry: "48h"})
	require.NoError(t, err)
	assert.Empty(t, res.Config.AiaURL)
	assert.Empty(t, res.Config.CrlURL)

	// settings that do not parse keep no address
	broken := tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), "BROKEN", pb.AuthorityType_Issuing, nil)
	tca.rows.update(broken.ID, func(m *model.Issuer) { m.Config = model.JSON(`{"AiaURL":1}`) })
	_, err = svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: broken.ID.String(), Config: &pb.IssuerConfig{AiaURL: metaOtherURL}})
	assert.EqualError(t, err, metaAiaRefused)

	// a change of the status is no change of the settings
	tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, q *query.UpdateIssuerRequest) (*model.Issuer, error) {
			assert.Empty(t, q.Config)
			return tca.rows.update(issuer.ID, func(m *model.Issuer) { m.Status = q.Status }), nil
		})
	res, err = svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: issuer.ID.String(), Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, res.Status)
}

// TestService_IssuerURLs_Unlisted covers the report of the addresses an
// issuer was given before the deployment listed its own
func TestService_IssuerURLs_Unlisted(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	old := tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), "OLD", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AiaURL: metaLegacyURL,
		CrlURL: metaCrlURL,
	})
	listed := tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), "NEW", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AiaURL: metaAiaURLVar,
	})
	list := func(svc *Service) *pb.IssuersResponse {
		t.Helper()
		tca.cadb.EXPECT().ListIssuers(gomock.Any(), gomock.Any()).Return(&model.IssuerResult{Rows: []*model.Issuer{listed, old}}, nil)
		res, err := svc.ListIssuers(ctx, &privpb.ListIssuersRequest{})
		require.NoError(t, err)
		require.Len(t, res.Issuers, 2)
		return res
	}

	// a deployment without a list has nothing to report
	res := list(tca.service())
	assert.Empty(t, res.Issuers[1].UnlistedURLs)
	assert.False(t, res.URLsUnchecked)

	tca.withIssuerURLs(t, listedURLs())
	svc := tca.service()
	res = list(svc)
	assert.Empty(t, res.Issuers[0].UnlistedURLs)
	assert.Equal(t, []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}, res.Issuers[1].UnlistedURLs)
	assert.False(t, res.URLsUnchecked)
	got, err := svc.GetIssuer(ctx, &privpb.GetIssuerRequest{ID: old.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}, got.UnlistedURLs)

	// an update that keeps the address says so, and one that names a listed
	// address ends the report
	for _, tc := range []struct {
		aiaURL string
		exp    []pb.IssuerURLField_Enum
	}{
		{aiaURL: metaLegacyURL, exp: []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}},
		{aiaURL: metaAiaURL},
	} {
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, q *query.UpdateIssuerRequest) (*model.Issuer, error) {
				return tca.rows.update(old.ID, func(m *model.Issuer) { m.Config = model.JSON(q.Config) }), nil
			})
		got, err = svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: old.ID.String(), Config: &pb.IssuerConfig{AiaURL: tc.aiaURL}})
		require.NoError(t, err)
		assert.Equal(t, tc.exp, got.UnlistedURLs)
	}

	// an instance without a CA does not know the list, and says so
	res = list(tca.noCA())
	assert.Empty(t, res.Issuers[1].UnlistedURLs)
	assert.True(t, res.URLsUnchecked)
}

// TestService_IssuerURLs_Ceremony covers the list of a deployment on a
// ceremony: when it is created, and again when it is executed, with the
// list of that moment
func TestService_IssuerURLs_Ceremony(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	root := func(label, aiaURL string) *privpb.CreateCeremonyRequest {
		req := rootKey(label)
		req.Config = &pb.IssuerConfig{AiaURL: aiaURL}
		return &privpb.CreateCeremonyRequest{IssuerKey: req}
	}

	// approved while the deployment had no list
	c, err := svc.CreateCeremony(ctx, root("R2", metaOtherURL))
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)

	// the operator lists the addresses: a new ceremony for another one is
	// not created, and the approved one is not executed
	tca.withIssuerURLs(t, listedURLs())
	svc = tca.service()
	_, err = svc.CreateCeremony(ctx, root("R3", metaOtherURL))
	assert.EqualError(t, err, metaAiaRefused)
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, metaAiaRefused)
	_, err = tca.rows.findIssuer(ctx, 1, 0, "R2")
	assert.True(t, xdb.IsNotFoundError(err), "nothing was made")
	// the refusal is of the request, not a failure of the ceremony: it
	// stays for a deployment that takes the address
	kept := tca.ceremonies.row(c.ID)
	assert.Equal(t, pb.CeremonyStatus_Approved, kept.Status)
	assert.Empty(t, kept.Error)
	assert.True(t, kept.LockedUntil.IsZero())
	assert.Zero(t, tca.events.count(pb.EventType_CeremonyExecuted))

	// a ceremony for a listed address runs
	c2, err := svc.CreateCeremony(ctx, root("R3", metaAiaURL))
	require.NoError(t, err)
	storeRootIssuer(tca, func(m *model.Issuer, _ *model.RootCertificate) {
		assert.Equal(t, "R3", m.Label)
	})
	done, err := svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c2.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Equal(t, metaAiaURL, done.Issuer.Config.AiaURL)

	// and the first one, once the list has its address
	cfg := listedURLs()
	cfg.AIA.Allowed = append(cfg.AIA.Allowed, metaOtherURL)
	tca.withIssuerURLs(t, cfg)
	svc = tca.service()
	storeRootIssuer(tca, func(m *model.Issuer, _ *model.RootCertificate) {
		assert.Equal(t, "R2", m.Label)
	})
	done, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Equal(t, metaOtherURL, done.Issuer.Config.AiaURL)
}

// TestService_GetServerMetadata_OrgKeyProviders covers what the metadata says
// of the key providers of orgs, so that a console offers their registration,
// the clouds and the forms of their credentials, the role one too, only where
// the deployment takes them
func TestService_GetServerMetadata_OrgKeyProviders(t *testing.T) {
	t.Parallel()
	const principal = "arn:aws:iam::210987654321:role/trustyca-signer"
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		cfg  core.OrgKeyProvidersConfig
		exp  *pb.OrgKeyProvidersMetadata
	}{
		{
			name: "with a role",
			cfg: core.OrgKeyProvidersConfig{
				Enabled:      true,
				AWSPrincipal: principal,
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
			name: "access keys only",
			cfg:  core.OrgKeyProvidersConfig{Enabled: true},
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
			name: "off",
			cfg:  core.OrgKeyProvidersConfig{AWSPrincipal: principal},
			exp:  &pb.OrgKeyProvidersMetadata{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			defer ctrl.Finish()
			tca := newTestCA(t, ctrl)
			own, err := core.NewOrgKeyProviders(tca.cadb, dp, tc.cfg)
			require.NoError(t, err)
			tca.keys.SetOrgProviders(own)
			// every member of the org reads it, not only the Owner who
			// registers a provider
			res, err := tca.service().GetServerMetadata(testCtx(projectViewerUser, "1"), &privpb.GetServerMetadataRequest{})
			require.NoError(t, err)
			assert.True(t, proto.Equal(tc.exp, res.OrgKeyProviders), "%v", res.OrgKeyProviders)
		})
	}
}
