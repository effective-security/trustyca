package keyprovidercheck_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/server/tasks/keyprovidercheck"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	schedule = "every 1 hour"
	roleARN  = "arn:aws:iam::123456789012:role/trustyca"
)

// newRegistry returns a registry whose orgs bring roles that are all open
func newRegistry(t *testing.T, caDb db.CaDb) *core.Registry {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte("keyprovidercheck-test"))
	require.NoError(t, err)
	orgs, err := core.NewOrgKeyProviders(caDb, dp, core.OrgKeyProvidersConfig{
		Enabled:      true,
		AWSPrincipal: "arn:aws:iam::210987654321:role/trustyca-signer",
		CheckRole: func(context.Context, cryptoprov.TokenConfig, *cryptoprov.AWSCredentials) error {
			return errors.WithStack(awskmscrypto.ErrExternalIDNotRequired)
		},
	})
	require.NoError(t, err)
	keys, err := core.NewKeys(nil, dp)
	require.NoError(t, err)
	keys.SetOrgProviders(orgs)
	registry := core.NewRegistry(caDb, keys, core.Options{})
	t.Cleanup(func() { assert.NoError(t, registry.Close()) })
	return registry
}

// roleRow returns the row of an Active key provider with a role
func roleRow(t *testing.T) *model.KeyProvider {
	t.Helper()
	now := xdb.UTC(time.Now())
	row := &model.KeyProvider{
		ID:         xdb.NewID(5),
		OrgID:      xdb.NewID(1),
		Name:       "own-kms",
		Cloud:      pb.KeyProviderCloud_AWS,
		Status:     pb.KeyProviderStatus_Active,
		ExternalID: strings.Repeat("0f", 16),
		VerifiedAt: now,
		UpdatedAt:  now,
	}
	require.NoError(t, row.SetConfig(&model.KeyProviderConfig{
		Region:   "us-west-2",
		RoleARN:  roleARN,
		Identity: roleARN,
	}))
	return row
}

func TestTask_Run(t *testing.T) {
	ctrl := gomock.NewController(t)
	cadb := mocktrustycadb.NewMockCaDb(ctrl)
	row := roleRow(t)
	cadb.EXPECT().ListRoleKeyProviders(gomock.Any(), gomock.Any()).
		Return(&model.KeyProviderResult{Rows: model.KeyProviderSlice{row}}, nil)
	cadb.EXPECT().SetKeyProviderCheck(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, req *query.SetKeyProviderCheckRequest, evt *model.Event) (bool, error) {
			assert.Equal(t, &query.SetKeyProviderCheckRequest{
				ID:      5,
				OrgID:   1,
				Version: row.UpdatedAt.UTC(),
				Result:  pb.KeyProviderCheck_Open,
			}, req)
			assert.Equal(t, pb.EventType_KeyProviderCheckFailed, evt.Type)
			assert.Equal(t, keyprovidercheck.TaskName, evt.Source.String())
			assert.Empty(t, evt.Email.String(), "no actor")
			return true, nil
		})
	orgs := newRegistry(t, cadb).Keys().OrgProviders()
	task := keyprovidercheck.New(keyprovidercheck.TaskName, schedule,
		core.NewKeyProviderChecker(cadb, orgs, keyprovidercheck.TaskName))

	res, err := task.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, &core.KeyProviderCheckResult{Open: 1}, res)

	cadb.EXPECT().ListRoleKeyProviders(gomock.Any(), gomock.Any()).Return(nil, errors.New("db down"))
	_, err = task.Run(t.Context())
	assert.ErrorContains(t, err, "unable to list the key providers to check: db down")
}

func TestFactory(t *testing.T) {
	ctrl := gomock.NewController(t)
	cadb := mocktrustycadb.NewMockCaDb(ctrl)
	cadb.EXPECT().ListRoleKeyProviders(gomock.Any(), gomock.Any()).Return(&model.KeyProviderResult{}, nil)
	registry := newRegistry(t, cadb)
	scheduler := tasks.NewScheduler()

	fact, ok := keyprovidercheck.Factory(scheduler, keyprovidercheck.TaskName, schedule).(func(db.CaDb, *core.Registry) error)
	require.True(t, ok)
	require.NoError(t, fact(cadb, registry))
	require.Equal(t, 1, scheduler.Count())
	// the task runs at once when scheduled
	require.Eventually(t, func() bool {
		list := scheduler.List()
		return len(list) == 1 && list[0].RunCount() == 1 && !list[0].IsRunning()
	}, 10*time.Second, 10*time.Millisecond)

	bad, ok := keyprovidercheck.Factory(scheduler, keyprovidercheck.TaskName, "never").(func(db.CaDb, *core.Registry) error)
	require.True(t, ok)
	assert.ErrorContains(t, bad(cadb, registry), `unable to schedule task "key_provider_check": never`)
	assert.Equal(t, 1, scheduler.Count())
}
