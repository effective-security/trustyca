package ca_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const checkSource = "check-test"

// role registers an Active AWS provider of the org that assumes a role
func (f *orgFixture) role(id, orgID uint64, name string) *model.KeyProvider {
	f.t.Helper()
	row, err := f.orgs.NewRow(f.ctx, &ca.NewOrgKeyProviderRequest{
		ID:     xdb.NewID(id),
		OrgID:  xdb.NewID(orgID),
		Name:   name,
		Cloud:  pb.KeyProviderCloud_AWS,
		Region: awsRegion,
	})
	require.NoError(f.t, err)
	return f.active(row, &pb.KeyProviderCredentials{RoleARN: orgRoleARN})
}

// answer sets what the cloud says of a role
func (c *fakeCloud) answer(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roleErr = err
}

// result returns the stored check of a key provider
func (s *providerRows) result(id uint64) pb.KeyProviderCheck_Enum {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rows[id].RoleCheck
}

// told returns the types of the events of the checks, and forgets them
func (s *providerRows) told() []pb.EventType_Enum {
	s.mu.Lock()
	defer s.mu.Unlock()
	var types []pb.EventType_Enum
	for _, evt := range s.events {
		types = append(types, evt.Type)
	}
	s.events = nil
	return types
}

var (
	errOpenRole   = errors.WithStack(awskmscrypto.ErrExternalIDNotRequired)
	errDeniedRole = errors.WithStack(awskmscrypto.ErrRoleDenied)
)

// TestKeyProviderChecker follows a role through the answers of the cloud: the
// org hears of each change once
func TestKeyProviderChecker(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	row := f.role(5, 1, ownKMS)
	f.provider(6, 1, "access-key", accountA)
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)

	const (
		failed = pb.EventType_KeyProviderCheckFailed
		passed = pb.EventType_KeyProviderCheckPassed
	)
	for _, step := range []struct {
		name   string
		answer error
		want   ca.KeyProviderCheckResult
		result pb.KeyProviderCheck_Enum
		events []pb.EventType_Enum
	}{
		{"the first pass is no news", nil, ca.KeyProviderCheckResult{Passed: 1}, pb.KeyProviderCheck_Passed, nil},
		{"no answer", context.DeadlineExceeded, ca.KeyProviderCheckResult{Failed: 1}, pb.KeyProviderCheck_Passed, nil},
		{"opened", errOpenRole, ca.KeyProviderCheckResult{Open: 1}, pb.KeyProviderCheck_Open, []pb.EventType_Enum{failed}},
		{"still open", errOpenRole, ca.KeyProviderCheckResult{Open: 1}, pb.KeyProviderCheck_Open, nil},
		{"open and no answer", &cloudError{code: "Throttling"}, ca.KeyProviderCheckResult{Failed: 1}, pb.KeyProviderCheck_Open, nil},
		{"denied", errDeniedRole, ca.KeyProviderCheckResult{Denied: 1}, pb.KeyProviderCheck_Denied, []pb.EventType_Enum{failed}},
		{"fixed", nil, ca.KeyProviderCheckResult{Passed: 1}, pb.KeyProviderCheck_Passed, []pb.EventType_Enum{passed}},
		{"still fixed", nil, ca.KeyProviderCheckResult{Passed: 1}, pb.KeyProviderCheck_Passed, nil},
	} {
		f.cloud.answer(step.answer)
		res, err := checker.CheckAll(f.ctx)
		require.NoError(t, err, step.name)
		assert.Equal(t, &step.want, res, step.name)
		assert.Equal(t, step.result, f.rows.result(5), step.name)
		assert.Equal(t, step.events, f.rows.told(), step.name)
	}
	// the check has the external ID of the row, and an access key has none
	for _, creds := range f.cloud.roleCheck {
		assert.Equal(t, orgRoleARN, creds.RoleARN)
		assert.Equal(t, row.ExternalID, creds.ExternalID)
	}
	assert.Equal(t, pb.KeyProviderCheck_Unknown, f.rows.result(6))
}

// TestKeyProviderChecker_Event covers what the org reads
func TestKeyProviderChecker_Event(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	f.role(5, 1, ownKMS)
	f.cloud.answer(errOpenRole)
	_, err := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource).CheckAll(f.ctx)
	require.NoError(t, err)
	require.Len(t, f.rows.events, 1)
	evt := f.rows.events[0]
	assert.Equal(t, xdb.NewID(1), evt.OrgID)
	assert.Equal(t, xdb.NewID(5), evt.ReferenceID)
	assert.EqualValues(t, checkSource, evt.Source)
	assert.Contains(t, evt.Description.String(), ownKMS)
	assert.Contains(t, evt.Description.String(), "the role does not require its exact external ID, and no new issuer gets a key there")
	assert.NoError(t, xdb.Validate(evt))
}

// TestKeyProviderChecker_Pages covers several orgs and a run that fails
func TestKeyProviderChecker_Pages(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	for id := uint64(1); id <= 3; id++ {
		f.role(id, id, ownKMS)
	}
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)
	res, err := checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Passed: 3}, res)

	// a result that is not stored is a failure of its row only
	f.rows.setErr = errors.New("db failed")
	res, err = checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Failed: 3}, res)
	f.rows.setErr = nil

	// no check starts after the end of the context
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	res, err = checker.CheckAll(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, &ca.KeyProviderCheckResult{Incomplete: true}, res)

	f.rows.err = errors.New("db failed")
	_, err = checker.CheckAll(f.ctx)
	require.ErrorContains(t, err, "unable to list the key providers to check")

	// a process without key providers of orgs has nothing to check
	res, err = ca.NewKeyProviderChecker(f.rows, nil, checkSource).CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{}, res)
}

// TestKeyProviderChecker_Changed covers a row that is verified while its role
// is checked, and the deployments that take no role
func TestKeyProviderChecker_Changed(t *testing.T) {
	t.Parallel()
	var f *orgFixture
	var once sync.Once
	f = newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		cfg.CheckRole = func(context.Context, cryptoprov.TokenConfig, *cryptoprov.AWSCredentials) error {
			once.Do(func() {
				row, err := f.rows.GetKeyProvider(f.ctx, 1, 5)
				require.NoError(t, err)
				f.active(row, &pb.KeyProviderCredentials{RoleARN: orgRoleARN})
			})
			return errOpenRole
		}
	})
	f.role(5, 1, ownKMS)
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)
	res, err := checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{}, res)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, f.rows.result(5))
	assert.Empty(t, f.rows.told())

	off := newOrgFixture(t, nil)
	off.role(5, 1, ownKMS)
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	for name, cfg := range map[string]ca.OrgKeyProvidersConfig{
		"off":          {AWSPrincipal: awsPrincipal},
		"no principal": {Enabled: true},
	} {
		cfg.CheckRole = off.cloud.checkRole
		orgs, err := ca.NewOrgKeyProviders(off.rows, dp, cfg)
		require.NoError(t, err)
		res, err = ca.NewKeyProviderChecker(off.rows, orgs, checkSource).CheckAll(off.ctx)
		require.NoError(t, err)
		assert.Equal(t, &ca.KeyProviderCheckResult{}, res, name)
		assert.NoError(t, orgs.Close())
	}
	assert.Empty(t, off.cloud.roleCheck)
}

// TestKeyProviderChecker_Race covers instances that check at once: the org is
// told once
func TestKeyProviderChecker_Race(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	f.role(5, 1, ownKMS)
	f.cloud.answer(errOpenRole)
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := checker.CheckAll(f.ctx)
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	assert.Equal(t, []pb.EventType_Enum{pb.EventType_KeyProviderCheckFailed}, f.rows.told())
}

// TestKeys_OpenRole covers what an open role stops: new issuers, and nothing
// of the ones that have their key there
func TestKeys_OpenRole(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	f.role(5, 1, ownKMS)
	root := f.ownRoot(1, ownKMS, "root")
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)
	check := func(answer error) {
		f.cloud.answer(answer)
		_, err := checker.CheckAll(f.ctx)
		require.NoError(t, err)
	}
	orgID := xdb.NewID(1)

	check(errOpenRole)
	// not by its name, and not another one in its place when none is named
	for _, name := range []string{ownKMS, ""} {
		_, err := f.keys.Provider(f.ctx, name, orgID, pb.AuthorityType_Root)
		require.ErrorIs(t, err, ca.ErrKeyProviderOpen, name)
		assert.ErrorContains(t, err, ownKMS)
	}
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, orgID, pb.AuthorityType_Root))
	// a provider of the deployment that is named is not concerned
	_, err := f.keys.Provider(f.ctx, "inmem", orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
	_, err = f.keys.Signer(f.ctx, root)
	require.NoError(t, err, "the issuer still signs")

	// a role that is denied with the external ID of its provider can still be
	// open to another one: it ends nothing
	check(errDeniedRole)
	for _, name := range []string{ownKMS, ""} {
		_, err = f.keys.Provider(f.ctx, name, orgID, pb.AuthorityType_Root)
		require.ErrorIs(t, err, ca.ErrKeyProviderDenied, name)
	}
	assert.Equal(t, []string{"inmem"}, names(t, f.keys, orgID, pb.AuthorityType_Root))
	_, err = f.keys.Signer(f.ctx, root)
	require.NoError(t, err, "the issuer still signs")
	check(nil)
	_, err = f.keys.Provider(f.ctx, ownKMS, orgID, pb.AuthorityType_Root)
	require.NoError(t, err)
}

// TestKeys_RoleOff covers a deployment that takes roles no more, while an org
// has one that was verified: the role is not checked any more, so no new
// issuer gets its key there, and the issuers it has keep signing
func TestKeys_RoleOff(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	f.role(5, 1, ownKMS)
	f.provider(6, 1, "access-key", accountA)
	root := f.ownRoot(1, ownKMS, "root")
	f.cloud.answer(errOpenRole)

	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	off, err := ca.NewOrgKeyProviders(f.rows, dp, ca.OrgKeyProvidersConfig{
		Enabled:   true,
		Load:      f.cloud.load,
		CheckRole: f.cloud.checkRole,
	})
	require.NoError(t, err)
	f.keys.SetOrgProviders(off)
	res, err := ca.NewKeyProviderChecker(f.rows, off, checkSource).CheckAll(f.ctx)
	require.NoError(t, err)
	require.Equal(t, &ca.KeyProviderCheckResult{}, res)

	orgID := xdb.NewID(1)
	// not by its name, and not another one in its place when none is named
	for _, name := range []string{ownKMS, ""} {
		_, err = f.keys.Provider(f.ctx, name, orgID, pb.AuthorityType_Root)
		require.ErrorIs(t, err, ca.ErrKeyProviderRoleOff, name)
		assert.ErrorContains(t, err, ownKMS)
	}
	assert.Equal(t, []string{"access-key", "inmem"}, names(t, f.keys, orgID, pb.AuthorityType_Root))
	for _, name := range []string{"access-key", "inmem"} {
		_, err = f.keys.Provider(f.ctx, name, orgID, pb.AuthorityType_Root)
		require.NoError(t, err, name)
	}
	_, err = f.keys.Signer(f.ctx, root)
	require.NoError(t, err, "the issuer still signs")
}

// TestKeyProviderChecker_Denied covers what the org reads of a role that is
// denied: the check asks for new credentials of the role, and says nothing of
// those a loaded provider has until they expire
func TestKeyProviderChecker_Denied(t *testing.T) {
	t.Parallel()
	f := newOrgFixture(t, nil)
	f.role(5, 1, ownKMS)
	root := f.ownRoot(1, ownKMS, "root")
	f.cloud.answer(errDeniedRole)
	_, err := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource).CheckAll(f.ctx)
	require.NoError(t, err)
	_, err = f.keys.Signer(f.ctx, root)
	require.NoError(t, err)

	require.Len(t, f.rows.events, 1)
	evt := f.rows.events[0]
	assert.Equal(t, pb.EventType_KeyProviderCheckFailed, evt.Type)
	assert.Equal(t, `key provider "`+ownKMS+`": the service could not assume the role, and no new issuer gets a key there. `+
		`The issuers that have their keys there may fail to sign when its credentials are renewed: `+
		`check the role and its trust policy, then verify the key provider`, evt.Description.String())
}

// TestKeyProviderChecker_Conflict covers another instance that stores its
// result while this one asks the cloud
func TestKeyProviderChecker_Conflict(t *testing.T) {
	t.Parallel()
	var f *orgFixture
	var asked atomic.Int32
	// conflicts is how many times the other instance is faster
	var conflicts int32
	f = newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		cfg.CheckRole = func(context.Context, cryptoprov.TokenConfig, *cryptoprov.AWSCredentials) error {
			if asked.Add(1) <= conflicts {
				row, err := f.rows.GetKeyProvider(f.ctx, 1, 5)
				require.NoError(t, err)
				stored, err := f.rows.SetKeyProviderCheck(f.ctx, &query.SetKeyProviderCheckRequest{
					ID:            5,
					OrgID:         1,
					Version:       row.UpdatedAt.UTC(),
					LastCheckedAt: row.CheckedAt,
					Result:        pb.KeyProviderCheck_Passed,
				}, nil)
				require.NoError(t, err)
				require.True(t, stored)
			}
			return errOpenRole
		}
	})
	f.role(5, 1, ownKMS)
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)

	// the other one asked before the role was opened: the role is asked for
	// again, and what it is now is stored
	conflicts = 1
	res, err := checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Open: 1}, res)
	assert.EqualValues(t, 2, asked.Load())
	assert.Equal(t, pb.KeyProviderCheck_Open, f.rows.result(5))
	assert.Equal(t, []pb.EventType_Enum{pb.EventType_KeyProviderCheckFailed}, f.rows.told())

	// not without an end
	asked.Store(0)
	conflicts = 100
	res, err = checker.CheckAll(f.ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyProviderCheckResult{Failed: 1}, res)
	assert.EqualValues(t, 3, asked.Load())
}

// TestKeyProviderChecker_Stalled covers a cloud that does not answer: a run
// ends in its time, and the next one goes on with the roles that are left
func TestKeyProviderChecker_Stalled(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	asked := map[string]int{}
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		cfg.CheckRole = func(ctx context.Context, _ cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) error {
			mu.Lock()
			asked[creds.ExternalID]++
			mu.Unlock()
			<-ctx.Done()
			return ctx.Err()
		}
	})
	for id := uint64(1); id <= maxTestProviders; id++ {
		f.role(id, id, ownKMS)
	}
	checker := ca.NewKeyProviderChecker(f.rows, f.orgs, checkSource)

	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		res, err := checker.CheckAll(f.ctx)
		require.NoError(t, err)
		assert.True(t, res.Incomplete)
		assert.LessOrEqual(t, time.Since(started), 11*time.Minute)
		first := len(asked)
		assert.Equal(t, first, res.Failed)
		assert.Greater(t, first, maxTestProviders/2, "several at once")
		assert.Less(t, first, maxTestProviders)

		_, err = checker.CheckAll(f.ctx)
		require.NoError(t, err)
		assert.Len(t, asked, maxTestProviders)
		// and it starts over with the ones that were first
		again := 0
		for _, n := range asked {
			again += n - 1
		}
		assert.Equal(t, 2*first-maxTestProviders, again)
	})
}
