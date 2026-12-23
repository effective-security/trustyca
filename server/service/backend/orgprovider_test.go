package backend

import (
	"database/sql"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestService_CheckKeyProvider covers the provider of a new issuer that was
// replaced after the operation was prepared: no key is made in it
func TestService_CheckKeyProvider(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	prepared := time.Now().UTC().Truncate(time.Millisecond)
	kp := &core.KeyProvider{
		Name:    "own-kms",
		RowID:   77,
		Version: prepared,
	}
	row := func(status pb.KeyProviderStatus_Enum, updated time.Time) *model.KeyProvider {
		return &model.KeyProvider{
			ID:        xdb.NewID(77),
			OrgID:     testOrgID(),
			Status:    status,
			UpdatedAt: xdb.UTC(updated),
		}
	}
	for name, tc := range map[string]struct {
		row  *model.KeyProvider
		err  error
		code codes.Code
	}{
		"current":  {row: row(pb.KeyProviderStatus_Active, prepared)},
		"replaced": {row: row(pb.KeyProviderStatus_Active, prepared.Add(time.Millisecond)), code: codes.FailedPrecondition},
		"pending":  {row: row(pb.KeyProviderStatus_Pending, prepared), code: codes.FailedPrecondition},
		"deleted":  {err: xdb.CheckNotFoundError(sql.ErrNoRows, "key_provider", uint64(77)), code: codes.FailedPrecondition},
		"failed":   {err: errors.New("the DB is down"), code: codes.Internal},
	} {
		tx := mocktrustycadb.NewMockCaDb(ctrl)
		tx.EXPECT().GetKeyProvider(gomock.Any(), testOrgID().UInt64(), uint64(77)).Return(tc.row, tc.err)
		err := svc.checkKeyProvider(tca.ctx, tx, testOrgID(), kp)
		assert.Equal(t, tc.code, status.Code(err), name)
	}

	// a provider of the deployment has no row to compare
	tx := mocktrustycadb.NewMockCaDb(ctrl)
	assert.NoError(t, svc.checkKeyProvider(tca.ctx, tx, testOrgID(), nil))
	assert.NoError(t, svc.checkKeyProvider(tca.ctx, tx, testOrgID(), tca.keys.KeyProviders()[0]))
}

// TestService_OrgKeyProviders_Requests covers the requests that are refused
// before the store is asked, and an instance without the feature
func TestService_OrgKeyProviders_Requests(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	tca := newTestCA(t, ctrl)
	owner := testCtx(orgOwnerUser, testOrgID().String())
	svc := tca.service()

	calls := func(svc *Service, req bool) map[string]error {
		var (
			register *privpb.RegisterKeyProviderRequest
			verify   *privpb.VerifyKeyProviderRequest
			update   *privpb.UpdateKeyProviderRequest
			remove   *privpb.DeleteKeyProviderRequest
			get      *privpb.GetOrgKeyProvidersRequest
		)
		if req {
			register, verify, update = &privpb.RegisterKeyProviderRequest{Name: "x"}, &privpb.VerifyKeyProviderRequest{}, &privpb.UpdateKeyProviderRequest{}
			remove, get = &privpb.DeleteKeyProviderRequest{}, &privpb.GetOrgKeyProvidersRequest{}
		}
		res := map[string]error{}
		_, res["register"] = svc.RegisterKeyProvider(owner, register)
		_, res["verify"] = svc.VerifyKeyProvider(owner, verify)
		_, res["update"] = svc.UpdateKeyProvider(owner, update)
		_, res["delete"] = svc.DeleteKeyProvider(owner, remove)
		if !req || svc.registry == nil {
			_, res["get"] = svc.GetOrgKeyProviders(owner, get)
		}
		return res
	}
	for name, err := range calls(svc, false) {
		require.ErrorContains(t, err, "missing request", name)
	}
	for name, err := range calls(tca.noCA(), true) {
		require.Equal(t, codes.Unavailable, status.Code(err), name)
	}
	for name, err := range calls(svc, true) {
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%s: %v", name, err)
	}
}
