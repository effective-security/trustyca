package backend

import (
	"context"
	"net/http"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// dbFailures are failures of the DB whose text has the words of a status of
// the caller: a bad request, or something that is not found
var dbFailures = []string{
	"driver: bad connection",
	"dial tcp: lookup db.internal: server not found",
	"pq: could not read block 404 of relation base/16384/2611",
	"pq: invalid memory alloc request size",
	"pq: unexpected state: no rows in result set",
}

// requireServerFailure checks the answer for a failure of the DB: Internal,
// HTTP 500, with the text of the service and the failure as its cause
func requireServerFailure(t *testing.T, err error, msg string, cause error) {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus, "%v", cause)
	assert.Equal(t, httperror.CodeUnexpected, he.Code)
	assert.Equal(t, msg, he.Message)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorIs(t, he.Cause(), cause)
}

// failingAuthorizer is an authorizer whose DB fails
type failingAuthorizer struct {
	*fakeAuthorizer
	err error
}

func (f *failingAuthorizer) Project(context.Context, xdb.ID, xdb.ID) (*model.Project, error) {
	return nil, f.err
}

func (f *failingAuthorizer) Grants(context.Context, xdb.ID, xdb.ID) (*authctx.Grants, error) {
	return nil, f.err
}

// TestService_DbFailure checks that a failure of the DB is a failure of the
// server, whatever its text says: a read of a row whose absence the service
// answers itself, a list, a transaction that does not commit, the project the
// authorizer reads, and the profile the registry reads
func TestService_DbFailure(t *testing.T) {
	t.Parallel()
	keys := newTestCA(t, gomock.NewController(t)).keys

	tcases := []struct {
		name string
		msg  string
		call func(cadb *mocktrustycadb.MockCaDb, orgsdb *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error
	}{
		{
			name: "read",
			msg:  "unable to find CRL",
			call: func(cadb *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				cadb.EXPECT().GetCrl(gomock.Any(), "ikid-1").Return(nil, failure)
				_, err := svc.GetCRL(serviceCtx("trustyca-cis"), &privpb.GetCrlRequest{IKID: "ikid-1"})
				return err
			},
		},
		{
			name: "org",
			msg:  "unable to find org",
			call: func(_ *mocktrustycadb.MockCaDb, orgsdb *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(nil, failure)
				_, err := svc.ListCertificates(serviceCtx("trustyca-admin"), &privpb.ListCertificatesRequest{OrgID: "1"})
				return err
			},
		},
		{
			name: "list",
			msg:  "failed to list certificates",
			call: func(cadb *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				cadb.EXPECT().ListCertificates(gomock.Any(), gomock.Cond(func(req *query.ListCertificatesRequest) bool {
					return req.OrgID == 1 && !req.AllOrgs
				})).Return(nil, failure)
				_, err := svc.ListCertificates(testCtx(orgAdminUser, "1"), &privpb.ListCertificatesRequest{})
				return err
			},
		},
		{
			name: "write",
			msg:  "failed to commit change",
			call: func(cadb *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				cadb.EXPECT().WithAuthorityTx(gomock.Any(), uint64(1), true, gomock.Any()).Return(failure)
				_, err := svc.RegisterProfile(testCtx(orgAdminUser, "1"), &privpb.RegisterProfileRequest{
					Profile: peerProfileDef(testProfile, testIssuerLabel, "168h"),
				})
				return err
			},
		},
		{
			name: "project",
			msg:  "unable to find project",
			call: func(_ *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				svc.scope.authorizer = &failingAuthorizer{err: failure}
				_, err := svc.ListCertificates(testCtx(orgAdminUser, "1"), &privpb.ListCertificatesRequest{ProjectID: "201"})
				return err
			},
		},
		{
			name: "grants",
			msg:  "unable to resolve access",
			call: func(_ *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				svc.scope.authorizer = &failingAuthorizer{err: failure}
				_, err := svc.ListCertificates(testCtx(orgAdminUser, "1"), &privpb.ListCertificatesRequest{})
				return err
			},
		},
		{
			name: "registry",
			msg:  "unable to find profile",
			call: func(cadb *mocktrustycadb.MockCaDb, _ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				cadb.EXPECT().FindProfile(gomock.Any(), uint64(1), uint64(0), testRootProfile).Return(nil, failure)
				_, err := svc.caProfile(testCtx(orgAdminUser, "1"), testOrgID(), xdb.ID(0), testRootProfile)
				return err
			},
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, text := range dbFailures {
				ctrl := gomock.NewController(t)
				cadb := mocktrustycadb.NewMockCaDb(ctrl)
				orgsdb := mocktrustycadb.NewMockOrgsDb(ctrl)
				svc := New(cadb, orgsdb, newFakeAuthorizer(), NewTestRegistry(t, cadb, keys, core.Options{}))
				failure := errors.New(text)
				requireServerFailure(t, tc.call(cadb, orgsdb, svc, failure), tc.msg, failure)
			}
		})
	}
}

// TestService_KeyProvidersFailure checks that the key providers of an org that
// the DB does not return are a failure of the server, whatever the text of the
// error says, and a timeout when the request ended: the list reads the rows
// and loads no provider
func TestService_KeyProvidersFailure(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)

	const msg = "unable to read the key providers"
	call := func(ctx context.Context, failure error) error {
		tca := newTestCA(t, gomock.NewController(t))
		own, err := core.NewOrgKeyProviders(tca.cadb, dp, core.OrgKeyProvidersConfig{Enabled: true})
		require.NoError(t, err)
		tca.keys.SetOrgProviders(own)
		tca.cadb.EXPECT().GetOrgKeyProviders(gomock.Any(), uint64(1)).Return(nil, failure)
		_, err = tca.service().GetKeyProviders(ctx, &privpb.GetKeyProvidersRequest{})
		return err
	}
	for _, text := range dbFailures {
		failure := errors.New(text)
		requireServerFailure(t, call(testCtx(orgAdminUser, "1"), failure), msg, failure)
	}

	ctx, cancel := context.WithCancel(testCtx(orgAdminUser, "1"))
	cancel()
	err = call(ctx, errors.WithStack(context.Canceled))
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusRequestTimeout, he.HTTPStatus)
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
	assert.Equal(t, msg, he.Message)
}

// TestService_StoredData checks that a row the DB returns and that does not
// parse is a failure of the server, not a bad request of the caller
func TestService_StoredData(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	cadb := mocktrustycadb.NewMockCaDb(ctrl)
	svc := New(cadb, mocktrustycadb.NewMockOrgsDb(ctrl), newFakeAuthorizer(), nil)

	cadb.EXPECT().ListIssuers(gomock.Any(), gomock.Cond(func(req *query.ListIssuersRequest) bool {
		return req.OrgID == 1
	})).Return(&model.IssuerResult{
		Rows: []*model.Issuer{{
			ID:     xdb.NewID(5001),
			OrgID:  testOrgID(),
			Label:  testIssuerLabel,
			Config: model.JSON(`{"AiaURL": 1}`),
		}},
	}, nil)
	_, err := svc.ListIssuers(testCtx(orgAdminUser, "1"), &privpb.ListIssuersRequest{})
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus, "%v", he.Cause())
	assert.Equal(t, "invalid issuer config", he.Message)
}
