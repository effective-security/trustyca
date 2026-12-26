package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mockclient"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestService_ListIssuers(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	caDb := mocktrustycadb.NewMockCaReadonlyDb(ctrl)
	svc := Service{
		ca: caDb,
	}
	rows := &model.IssuerResult{
		Rows: []*model.Issuer{
			{
				ID:     xdb.NewID(2),
				OrgID:  xdb.NewID(100),
				Label:  "issuing",
				Type:   pb.AuthorityType_Issuing,
				Status: pb.IssuerStatus_Active,
				Config: []byte(`{}`),
			},
			{
				ID:     xdb.NewID(1),
				OrgID:  xdb.NewID(101),
				Label:  "l1",
				Type:   pb.AuthorityType_Intermediate,
				Status: pb.IssuerStatus_Active,
				Config: []byte(`{"AllowedProfiles":["issuing_ca"]}`),
			},
		},
		HasNextPage: true,
		Cursor:      "next",
	}

	// every org
	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
		assert.Equal(t, &query.ListIssuersRequest{AllOrgs: true, Status: pb.IssuerStatus_Active, Limit: 10}, req)
		return rows, nil
	})
	res, err := svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{Status: pb.IssuerStatus_Active, Limit: 10})
	require.NoError(t, err)
	require.Len(t, res.Issuers, 2)
	assert.Equal(t, "100", res.Issuers[0].OrgID)
	assert.Equal(t, "101", res.Issuers[1].OrgID, "the issuers of every org")
	assert.Equal(t, []string{"issuing_ca"}, res.Issuers[1].Config.AllowedProfiles)
	require.NotNil(t, res.NextPage)
	assert.Equal(t, "next", res.NextPage.Cursor)

	// every org, by label
	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
		assert.Equal(t, &query.ListIssuersRequest{AllOrgs: true, Label: "l1", Limit: 1}, req)
		return &model.IssuerResult{Rows: rows.Rows[1:]}, nil
	})
	res, err = svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{Label: "l1", Limit: 1})
	require.NoError(t, err)
	require.Len(t, res.Issuers, 1)
	assert.Nil(t, res.NextPage)

	// an org and its project, by cursor
	cursor := query.EncodeCursor(xdb.NewID(2))
	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
		assert.Equal(t, uint64(100), req.OrgID)
		assert.Equal(t, uint64(201), req.ProjectID)
		assert.False(t, req.AllOrgs, "a list of an org is not a list of every org")
		assert.Equal(t, pb.AuthorityType_Issuing, req.Type)
		assert.Equal(t, uint64(2), req.Cursor.LastID())
		return &model.IssuerResult{Rows: rows.Rows[:1]}, nil
	})
	res, err = svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{OrgID: "100", ProjectID: "201", Type: pb.AuthorityType_Issuing, Cursor: cursor})
	require.NoError(t, err)
	require.Len(t, res.Issuers, 1)

	// the issuers of a page of certificates, by ID and by the key
	// identifier the certificates carry
	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).DoAndReturn(func(_ context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
		assert.Equal(t, &query.ListIssuersRequest{AllOrgs: true, IDs: []uint64{5, 6}, IKIDs: []string{"k1"}, Limit: 10}, req)
		return &model.IssuerResult{Rows: rows.Rows[:1]}, nil
	})
	res, err = svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{IDs: []string{"5", "6"}, IKIDs: []string{"k1"}, Limit: 10})
	require.NoError(t, err)
	require.Len(t, res.Issuers, 1)

	// the requests the service refuses
	for _, tc := range []struct {
		req *privpb.ListAllIssuersRequest
		err string
	}{
		{req: nil, err: "bad_request: missing request"},
		{req: &privpb.ListAllIssuersRequest{OrgID: "nope"}, err: "bad_request: invalid org ID"},
		{req: &privpb.ListAllIssuersRequest{IDs: []string{"5", "nope"}}, err: "bad_request: invalid issuer IDs: nope"},
		{req: &privpb.ListAllIssuersRequest{ProjectID: "201"}, err: "bad_request: org ID is required with a project ID"},
		{req: &privpb.ListAllIssuersRequest{OrgID: "100", ProjectID: "nope"}, err: "bad_request: invalid project ID"},
		{req: &privpb.ListAllIssuersRequest{Cursor: "nope"}, err: "bad_request: invalid cursor"},
	} {
		_, err := svc.ListIssuers(ctx, tc.req)
		assert.EqualError(t, err, tc.err)
	}

	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).Return(nil, errors.New("something happened"))
	_, err = svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{})
	assert.EqualError(t, err, "unexpected: failed to list issuers")

	caDb.EXPECT().ListIssuers(ctx, gomock.Any()).Return(&model.IssuerResult{Rows: []*model.Issuer{{ID: xdb.NewID(3), Config: []byte(`nope`)}}}, nil)
	_, err = svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{})
	assert.EqualError(t, err, "unexpected: unable to read issuers")
}

// metadataBackend answers the metadata of the signing plane, or its failure
type metadataBackend struct {
	privpb.UnimplementedBackendServer
	res   *pb.ServerMetadata
	err   error
	calls int
}

func (b *metadataBackend) GetServerMetadata(context.Context, *privpb.GetServerMetadataRequest) (*pb.ServerMetadata, error) {
	b.calls++
	return b.res, b.err
}

// TestService_ListIssuers_UnlistedURLs covers the addresses of the issuers
// of a support list: the list of the deployment is that of the signing plane
func TestService_ListIssuers_UnlistedURLs(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	caDb := mocktrustycadb.NewMockCaReadonlyDb(ctrl)
	be := &metadataBackend{
		res: &pb.ServerMetadata{
			IssuerURLs: &pb.IssuerURLs{
				AiaURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Restricted,
					Allowed: []string{"http://aia.example.com/:ISSUER_ID"},
				},
			},
		},
	}
	svc := Service{
		ca:      caDb,
		backend: shared.NewStaticBackendLocator(be),
	}
	issuer := func(id uint64, cfg string) *model.Issuer {
		return &model.Issuer{
			ID:     xdb.NewID(id),
			OrgID:  xdb.NewID(100),
			Status: pb.IssuerStatus_Active,
			Config: model.JSON(cfg),
		}
	}
	list := func(rows ...*model.Issuer) *pb.IssuersResponse {
		t.Helper()
		caDb.EXPECT().ListIssuers(gomock.Any(), gomock.Any()).Return(&model.IssuerResult{Rows: rows}, nil)
		res, err := svc.ListIssuers(t.Context(), &privpb.ListAllIssuersRequest{})
		require.NoError(t, err)
		require.Len(t, res.Issuers, len(rows))
		return res
	}
	old := issuer(1, `{"AiaURL":"http://old.example.com/ca.crt"}`)
	listed := issuer(2, `{"AiaURL":"http://aia.example.com/${ISSUER_ID}"}`)

	res := list(old, listed)
	assert.Equal(t, []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}, res.Issuers[0].UnlistedURLs)
	assert.Empty(t, res.Issuers[1].UnlistedURLs)
	assert.False(t, res.URLsUnchecked)
	// an address without the issuer in it is not taken by a renewal
	assert.Equal(t, []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}, res.Issuers[0].UninheritedURLs)
	assert.Empty(t, res.Issuers[1].UninheritedURLs)
	assert.Equal(t, 1, be.calls, "one request for a page")

	// an empty page has nothing to check
	res = list()
	assert.False(t, res.URLsUnchecked)
	assert.Equal(t, 1, be.calls)

	// the support list works while the signing plane does not, and does not
	// say that the addresses are listed
	be.res, be.err = nil, errors.New("backend down")
	res = list(old)
	assert.Empty(t, res.Issuers[0].UnlistedURLs)
	assert.True(t, res.URLsUnchecked)
	// what a renewal inherits is a rule of the settings, not of the signing
	// plane
	assert.Equal(t, []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL}, res.Issuers[0].UninheritedURLs)

	// so is the key of a certificate that the service does not generate
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Imported Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	imported := issuer(3, `{}`)
	imported.Pem = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	res = list(old, imported)
	assert.Nil(t, res.Issuers[0].KeySpec)
	assert.False(t, res.Issuers[0].KeySpecUnsupported)
	require.NotNil(t, res.Issuers[1].KeySpec)
	assert.EqualValues(t, 521, res.Issuers[1].KeySpec.Size)
	assert.True(t, res.Issuers[1].KeySpecUnsupported)
}

// stalledBackend does not answer before the end of the context
type stalledBackend struct {
	privpb.UnimplementedBackendServer
}

func (b *stalledBackend) GetServerMetadata(ctx context.Context, _ *privpb.GetServerMetadataRequest) (*pb.ServerMetadata, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestService_ListIssuers_StalledBackend covers a signing plane that does not
// answer, or that cannot be dialed: the page is there well before the caller
// gives up
func TestService_ListIssuers_StalledBackend(t *testing.T) {
	t.Parallel()
	for _, dial := range []bool{false, true} {
		for _, timeout := range []time.Duration{0, time.Second, time.Minute} {
			t.Run(fmt.Sprintf("dial=%t,timeout=%s", dial, timeout), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctrl := gomock.NewController(t)
					caDb := mocktrustycadb.NewMockCaReadonlyDb(ctrl)
					caDb.EXPECT().ListIssuers(gomock.Any(), gomock.Any()).Return(&model.IssuerResult{
						Rows: []*model.Issuer{
							{
								ID:     xdb.NewID(1),
								OrgID:  xdb.NewID(100),
								Status: pb.IssuerStatus_Active,
								Config: model.JSON(`{"AiaURL":"http://old.example.com/ca.crt"}`),
							},
						},
					}, nil)
					svc := Service{
						ca:      caDb,
						backend: shared.NewStaticBackendLocator(&stalledBackend{}),
					}
					if dial {
						factory := mockclient.NewMockFactory(ctrl)
						factory.EXPECT().BackendClient(gomock.Any(), gomock.Any()).DoAndReturn(
							func(string, string, ...client.Option) (privpb.BackendServer, io.Closer, error) {
								time.Sleep(time.Hour)
								return nil, nil, errors.New("backend down")
							})
						svc.backend = shared.NewBackendLocator(nil, factory, "admin", "backend")
					}
					ctx := t.Context()
					if timeout > 0 {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, timeout)
						defer cancel()
					}
					started := time.Now()
					res, err := svc.ListIssuers(ctx, &privpb.ListAllIssuersRequest{})
					require.NoError(t, err)
					assert.Len(t, res.Issuers, 1)
					assert.True(t, res.URLsUnchecked)
					assert.NoError(t, ctx.Err(), "the caller still waits")
					took := time.Since(started)
					assert.LessOrEqual(t, took, 2*time.Second)
					if timeout > 0 {
						assert.LessOrEqual(t, took, timeout/2)
					}
					// the dial ends in the background
					time.Sleep(2 * time.Hour)
					synctest.Wait()
				})
			})
		}
	}
}
