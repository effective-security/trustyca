package pgsql_test

import (
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_APIKey(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_APIKey")

	_, err := provider.RegisterAPIKey(ctx, &model.APIKey{
		OrgID:  org.ID,
		Key:    "test-key",
		Secret: "test-secret",
	})
	assert.EqualError(t, err, "invalid label length")

	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Keys"})
	require.NoError(t, err)

	km := &model.APIKey{
		OrgID:  org.ID,
		Label:  "org key",
		Key:    certutil.RandomString(32),
		Secret: certutil.RandomString(32),
		Scopes: []string{"org:read", "certs:read"},
	}
	orgKey, err := provider.RegisterAPIKey(ctx, km)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = provider.DeleteAPIKey(ctx, org.ID.UInt64(), orgKey.ID.UInt64())
	})
	assert.Equal(t, org.ID.UInt64(), orgKey.OrgID.UInt64())
	assert.Equal(t, km.Label, orgKey.Label)
	assert.Equal(t, km.Key, orgKey.Key)
	assert.Equal(t, km.Secret, orgKey.Secret)
	assert.Equal(t, pq.StringArray{"org:read", "certs:read"}, orgKey.Scopes)
	assert.Equal(t, pb.ItemStatus_Active, orgKey.Status, "status defaults to Active")
	assert.EqualValues(t, 0, orgKey.UsedCount)

	// the key is unique
	_, err = provider.RegisterAPIKey(ctx, &model.APIKey{
		OrgID: org.ID, Label: "dup", Key: km.Key, Secret: "s", Scopes: []string{"org:read"},
	})
	require.Error(t, err)

	projectKey, err := provider.RegisterAPIKey(ctx, &model.APIKey{
		OrgID:     org.ID,
		ProjectID: project.ID,
		Label:     "project key",
		Key:       certutil.RandomString(32),
		Secret:    certutil.RandomString(32),
		Scopes:    []string{"certs:issue"},
		ExpiresAt: xdb.Time(time.Now().Add(-time.Hour)),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = provider.DeleteAPIKey(ctx, org.ID.UInt64(), projectKey.ID.UInt64())
	})
	assert.True(t, projectKey.IsExpired(time.Now()))

	// get is org scoped
	got, err := provider.GetAPIKey(ctx, org.ID.UInt64(), orgKey.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, orgKey.Key, got.Key)
	_, err = provider.GetAPIKey(ctx, org.ID.UInt64()+1, orgKey.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")

	// list: all, by project, by scopes held
	list, err := provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 2)
	assert.False(t, list.HasNextPage)

	list, err = provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), ProjectID: project.ID.UInt64(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, projectKey.ID.UInt64(), list.Rows[0].ID.UInt64())

	list, err = provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), Scopes: []string{"certs:read", "org:read"}, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)
	assert.Equal(t, orgKey.ID.UInt64(), list.Rows[0].ID.UInt64())

	list, err = provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), Key: orgKey.Key, Status: pb.ItemStatus_Active, Limit: 10})
	require.NoError(t, err)
	require.Len(t, list.Rows, 1)

	// list: the pages continue past (created_at, id), newest first; a key
	// created between the pages neither shifts nor repeats a row
	first, err := provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), Limit: 1})
	require.NoError(t, err)
	require.Len(t, first.Rows, 1)
	require.True(t, first.HasNextPage)
	require.NotEmpty(t, first.Cursor)
	assert.Equal(t, projectKey.ID.UInt64(), first.Rows[0].ID.UInt64(), "the newest key")

	inserted, err := provider.RegisterAPIKey(ctx, &model.APIKey{
		OrgID:  org.ID,
		Label:  "created between the pages",
		Key:    certutil.RandomString(32),
		Secret: certutil.RandomString(32),
		Scopes: []string{"org:read"},
	})
	require.NoError(t, err)

	cursor, err := query.ParseTimeCursor(first.Cursor)
	require.NoError(t, err)
	second, err := provider.ListAPIKeys(ctx, &query.ListAPIKeysRequest{OrgID: org.ID.UInt64(), Limit: 1, Cursor: cursor})
	require.NoError(t, err)
	require.Len(t, second.Rows, 1)
	assert.Equal(t, orgKey.ID.UInt64(), second.Rows[0].ID.UInt64(), "the next key, past the cursor")
	assert.False(t, second.HasNextPage)
	assert.Empty(t, second.Cursor)

	deleted, err := provider.DeleteAPIKey(ctx, org.ID.UInt64(), inserted.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, deleted)

	// use increments the counter
	used, err := provider.UseAPIKey(ctx, org.ID.UInt64(), orgKey.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, used.UsedCount)
	assert.False(t, used.UsedAt.IsZero())
	_, err = provider.UseAPIKey(ctx, org.ID.UInt64(), 12345)
	assert.ErrorContains(t, err, "record not found")

	// delete is org scoped
	n, err := provider.DeleteAPIKey(ctx, org.ID.UInt64()+1, orgKey.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 0, n)
	n, err = provider.DeleteAPIKey(ctx, org.ID.UInt64(), orgKey.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	_, err = provider.GetAPIKey(ctx, org.ID.UInt64(), orgKey.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
}

// Test_UseAPIKey checks which keys a use is counted for: a key of the org that
// is active and has not expired, once for each use, also when two come at
// once. A key that is not active, has expired or is of another org is not
// found, and its row stays as it was. GetAPIKey counts nothing.
func Test_UseAPIKey(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_UseAPIKey")
	orgID := org.ID.UInt64()

	register := func(label string, status pb.ItemStatus_Enum, expiresAt time.Time) *model.APIKey {
		t.Helper()
		key, err := provider.RegisterAPIKey(ctx, &model.APIKey{
			OrgID:     org.ID,
			Label:     label,
			Key:       certutil.RandomString(32),
			Secret:    certutil.RandomString(32),
			Scopes:    []string{"org:read"},
			Status:    status,
			ExpiresAt: xdb.Time(expiresAt),
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = provider.DeleteAPIKey(ctx, orgID, key.ID.UInt64())
		})
		require.EqualValues(t, 0, key.UsedCount)
		require.True(t, key.UsedAt.IsZero())
		return key
	}
	// requireUnused checks that nothing was counted for the key
	requireUnused := func(key *model.APIKey) {
		t.Helper()
		got, err := provider.GetAPIKey(ctx, orgID, key.ID.UInt64())
		require.NoError(t, err)
		assert.EqualValues(t, 0, got.UsedCount, key.Label)
		assert.True(t, got.UsedAt.IsZero(), key.Label)
	}

	for _, key := range []*model.APIKey{
		register("without an expiry", pb.ItemStatus_Active, time.Time{}),
		register("not expired", pb.ItemStatus_Active, time.Now().Add(time.Hour)),
	} {
		// a read counts nothing
		requireUnused(key)
		requireUnused(key)

		used, err := provider.UseAPIKey(ctx, orgID, key.ID.UInt64())
		require.NoError(t, err, key.Label)
		assert.Equal(t, key.ID.UInt64(), used.ID.UInt64())
		assert.Equal(t, key.Secret, used.Secret)
		assert.EqualValues(t, 1, used.UsedCount, key.Label)
		assert.WithinDuration(t, time.Now(), used.UsedAt.UTC(), time.Minute, key.Label)

		// the key of another org
		_, err = provider.UseAPIKey(ctx, orgID+1, key.ID.UInt64())
		assert.True(t, query.IsNotFound(err), "%v", err)

		got, err := provider.GetAPIKey(ctx, orgID, key.ID.UInt64())
		require.NoError(t, err)
		assert.EqualValues(t, 1, got.UsedCount, key.Label)
		assert.Equal(t, used.UsedAt.UTC(), got.UsedAt.UTC(), key.Label)
	}

	for _, key := range []*model.APIKey{
		register("expired", pb.ItemStatus_Active, time.Now().Add(-time.Minute)),
		register("inactive", pb.ItemStatus_Inactive, time.Time{}),
		register("inactive and expired", pb.ItemStatus_Inactive, time.Now().Add(-time.Minute)),
		register("invalid", pb.ItemStatus_Invalid, time.Now().Add(time.Hour)),
	} {
		_, err := provider.UseAPIKey(ctx, orgID, key.ID.UInt64())
		assert.True(t, query.IsNotFound(err), "%s: %v", key.Label, err)
		requireUnused(key)
	}

	// uses at once are each counted
	const atOnce = 8
	key := register("used at once", pb.ItemStatus_Active, time.Now().Add(time.Hour))
	keyID := key.ID.UInt64()
	start := make(chan struct{})
	errs := make([]error, atOnce)
	var wg sync.WaitGroup
	for i := range atOnce {
		wg.Go(func() {
			<-start
			_, errs[i] = provider.UseAPIKey(ctx, orgID, keyID)
		})
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	got, err := provider.GetAPIKey(ctx, orgID, keyID)
	require.NoError(t, err)
	assert.EqualValues(t, atOnce, got.UsedCount)
}
