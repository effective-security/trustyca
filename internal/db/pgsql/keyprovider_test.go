package pgsql_test

import (
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Values of the key providers the tests register
const (
	testProviderName   = "own-kms"
	testProviderRegion = "us-west-2"
	testAccessKeyID    = "AKIAIOSFODNN7EXAMPLE"
	testRoleARN        = "arn:aws:iam::123456789012:role/trustyca"
	testWrapped        = "wrapped"
)

// testExternalID is an external ID of the length the service makes
var testExternalID = strings.Repeat("0f", 16)

// newTestKeyProvider returns a Pending key provider of the org with wrapped
// credentials
func newTestKeyProvider(t *testing.T, orgID xdb.ID, name string) *model.KeyProvider {
	t.Helper()
	m := &model.KeyProvider{
		OrgID:       orgID,
		Name:        name,
		Description: "The account of the org",
		Cloud:       pb.KeyProviderCloud_AWS,
		Status:      pb.KeyProviderStatus_Pending,
		ExternalID:  testExternalID,
		Credentials: testWrapped,
	}
	m.SetTypes([]pb.AuthorityType_Enum{
		pb.AuthorityType_Issuing,
		pb.AuthorityType_Root,
		pb.AuthorityType_Issuing,
	})
	require.NoError(t, m.SetConfig(&model.KeyProviderConfig{
		Region:   testProviderRegion,
		Identity: testAccessKeyID,
	}))
	return m
}

// registerKeyProvider registers the key provider and deletes it after the test
func registerKeyProvider(t *testing.T, m *model.KeyProvider) *model.KeyProvider {
	t.Helper()
	res, err := provider.RegisterKeyProvider(ctx, m)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = provider.DeleteKeyProvider(ctx, res.OrgID.UInt64(), res.ID.UInt64())
	})
	return res
}

// verified is the request that stores the credentials of the row as verified
// against the issuer
func verified(m *model.KeyProvider, issuerID uint64) *query.UpdateKeyProviderRequest {
	return &query.UpdateKeyProviderRequest{
		ID:            m.ID.UInt64(),
		OrgID:         m.OrgID.UInt64(),
		Version:       m.UpdatedAt.UTC(),
		LastCheckedAt: m.CheckedAt,
		IssuerID:      issuerID,
		Config:        m.Config,
		Credentials:   m.Credentials,
	}
}

func Test_KeyProvider(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_KeyProvider A")
	_, orgB := setupOwnerAndOrg(t, "Test_KeyProvider B")
	a, b := orgA.ID.UInt64(), orgB.ID.UInt64()

	first := registerKeyProvider(t, newTestKeyProvider(t, orgA.ID, testProviderName))
	assert.False(t, first.ID.IsZero())
	assert.Equal(t, pb.KeyProviderStatus_Pending, first.Status)
	assert.Equal(t, []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing}, first.GetTypes())
	assert.EqualValues(t, testWrapped, first.Credentials)
	assert.True(t, first.VerifiedAt.IsZero())

	// the name is unique in the org, and another org can have the same one
	_, err := provider.RegisterKeyProvider(ctx, newTestKeyProvider(t, orgA.ID, testProviderName))
	require.Error(t, err)
	assert.True(t, db.IsUniqueViolation(err, db.UniqueKeyProviderName), "%v", err)
	other := registerKeyProvider(t, newTestKeyProvider(t, orgB.ID, testProviderName))
	second := registerKeyProvider(t, newTestKeyProvider(t, orgA.ID, "second"))

	got, err := provider.GetKeyProvider(ctx, a, first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, first, got)
	list, err := provider.GetOrgKeyProviders(ctx, a)
	require.NoError(t, err)
	assert.Equal(t, model.KeyProviderSlice{first, second}, list, "oldest first, of the org only")

	// a provider of another org does not exist for the org
	_, err = provider.GetKeyProvider(ctx, a, other.ID.UInt64())
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)
	foreign := verified(other, 0)
	foreign.OrgID = a
	_, err = provider.UpdateKeyProvider(ctx, foreign)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)
	_, err = provider.DeleteKeyProvider(ctx, a, other.ID.UInt64())
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)
	_, err = provider.GetKeyProvider(ctx, b, other.ID.UInt64())
	require.NoError(t, err)

	// the org is required
	_, err = provider.GetKeyProvider(ctx, 0, first.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	_, err = provider.GetOrgKeyProviders(ctx, 0)
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	_, err = provider.GetKeyProviderIssuer(ctx, 0, first.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	_, err = provider.UpdateKeyProvider(ctx, &query.UpdateKeyProviderRequest{ID: first.ID.UInt64()})
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	_, err = provider.DeleteKeyProvider(ctx, 0, first.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrOrgRequired)

	// the row changes only over the version that was checked, and every
	// change makes a later one, also in the same millisecond
	active, err := provider.UpdateKeyProvider(ctx, verified(first, 0))
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderStatus_Active, active.Status)
	assert.False(t, active.VerifiedAt.IsZero())
	assert.True(t, active.UpdatedAt.UTC().After(first.UpdatedAt.UTC()))
	_, err = provider.UpdateKeyProvider(ctx, verified(first, 0))
	assert.ErrorIs(t, err, db.ErrKeyProviderChanged)
	again, err := provider.UpdateKeyProvider(ctx, verified(active, 0))
	require.NoError(t, err)
	assert.True(t, again.UpdatedAt.UTC().After(active.UpdatedAt.UTC()))

	// credentials of another form
	role := verified(again, 0)
	role.Credentials = ""
	cfg := &model.KeyProviderConfig{
		Region:   testProviderRegion,
		RoleARN:  testRoleARN,
		Identity: testRoleARN,
	}
	role.Config, err = model.MarshalJSONValue(cfg)
	require.NoError(t, err)
	withRole, err := provider.UpdateKeyProvider(ctx, role)
	require.NoError(t, err)
	assert.Empty(t, withRole.Credentials)
	stored, err := withRole.GetConfig()
	require.NoError(t, err)
	assert.Equal(t, cfg, stored)

	// an Active row without credentials is not stored
	none := verified(withRole, 0)
	none.Config = nil
	_, err = provider.UpdateKeyProvider(ctx, none)
	require.Error(t, err)
	got, err = provider.GetKeyProvider(ctx, a, first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, withRole, got)

	deleted, err := provider.DeleteKeyProvider(ctx, a, second.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, second, deleted)
	_, err = provider.GetKeyProvider(ctx, a, second.ID.UInt64())
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)
}

func Test_KeyProvider_Limit(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_KeyProvider_Limit")
	for range model.MaxKeyProviders {
		registerKeyProvider(t, newTestKeyProvider(t, org.ID, "kms-"+provider.NextID().String()))
	}
	_, err := provider.RegisterKeyProvider(ctx, newTestKeyProvider(t, org.ID, testProviderName))
	assert.ErrorIs(t, err, db.ErrTooManyKeyProviders)
}

// Test_KeyProvider_Issuers covers the rules between a key provider and the
// issuers that have their keys in it
func Test_KeyProvider_Issuers(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_KeyProvider_Issuers A")
	_, orgB := setupOwnerAndOrg(t, "Test_KeyProvider_Issuers B")
	a := orgA.ID.UInt64()
	row := registerKeyProvider(t, newTestKeyProvider(t, orgA.ID, testProviderName))
	id := row.ID.UInt64()

	_, err := provider.GetKeyProviderIssuer(ctx, a, id)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)

	root := testutils.NewTestCA(t, "Key Provider Root", nil)
	newIssuer := func(orgID xdb.ID, label string) *model.Issuer {
		m := newTestIssuer(orgID, xdb.ID(0), label, testutils.NewTestCA(t, "Key Provider "+label, root), pb.AuthorityType_Issuing, xdb.ID(0))
		m.KeyProviderID = row.ID
		m.KeyProvider = testProviderName
		return m
	}

	// an issuer cannot name the provider of another org
	_, err = provider.RegisterIssuer(ctx, newIssuer(orgB.ID, "foreign"), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fk_issuer_key_provider")
	// nor have a protected key next to one
	both := newIssuer(orgA.ID, "both")
	both.KeyProtected = testWrapped
	_, err = provider.RegisterIssuer(ctx, both, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "keeps the key itself")

	first := registerIssuer(t, newIssuer(orgA.ID, "first"))
	assert.Equal(t, row.ID, first.KeyProviderID)
	second := registerIssuer(t, newIssuer(orgA.ID, "second"))
	proof, err := provider.GetKeyProviderIssuer(ctx, a, id)
	require.NoError(t, err)
	assert.Equal(t, second.ID, proof.ID, "the newest Active one")
	_, err = provider.GetKeyProviderIssuer(ctx, orgB.ID.UInt64(), id)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)

	setStatus := func(m *model.Issuer, status pb.IssuerStatus_Enum) {
		_, err := provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{
			ID:     m.ID.UInt64(),
			OrgID:  a,
			Status: status,
		})
		require.NoError(t, err)
	}
	setStatus(second, pb.IssuerStatus_Archived)
	proof, err = provider.GetKeyProviderIssuer(ctx, a, id)
	require.NoError(t, err)
	assert.Equal(t, first.ID, proof.ID, "an Active one before a newer Archived one")
	setStatus(first, pb.IssuerStatus_Destroyed)
	proof, err = provider.GetKeyProviderIssuer(ctx, a, id)
	require.NoError(t, err)
	assert.Equal(t, second.ID, proof.ID, "an Archived one still signs CRLs")

	// credentials that were checked against another issuer, or none
	_, err = provider.UpdateKeyProvider(ctx, verified(row, first.ID.UInt64()))
	assert.ErrorIs(t, err, db.ErrKeyProviderChanged)
	_, err = provider.UpdateKeyProvider(ctx, verified(row, 0))
	assert.ErrorIs(t, err, db.ErrKeyProviderChanged)
	_, err = provider.UpdateKeyProvider(ctx, verified(row, second.ID.UInt64()))
	require.NoError(t, err)

	_, err = provider.DeleteKeyProvider(ctx, a, id)
	assert.ErrorIs(t, err, db.ErrKeyProviderInUse)
	kept, err := provider.GetIssuer(ctx, first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, row.ID, kept.KeyProviderID, "a refused deletion changes nothing")

	setStatus(second, pb.IssuerStatus_Destroyed)
	_, err = provider.DeleteKeyProvider(ctx, a, id)
	require.NoError(t, err)
	for _, m := range []*model.Issuer{first, second} {
		cleared, err := provider.GetIssuer(ctx, m.ID.UInt64())
		require.NoError(t, err)
		assert.True(t, cleared.KeyProviderID.IsZero())
		assert.Equal(t, testProviderName, cleared.KeyProvider)
	}
}

// Test_KeyProvider_Operation covers the lock between an operation that stores
// an issuer under a key provider and a change of that provider: the change
// waits, and then finds the issuer it did not check
func Test_KeyProvider_Operation(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_KeyProvider_Operation")
	orgID := org.ID.UInt64()
	row := registerKeyProvider(t, newTestKeyProvider(t, org.ID, testProviderName))
	root := testutils.NewTestCA(t, "Key Provider Operation Root", nil)
	m := newTestIssuer(org.ID, xdb.ID(0), "raced", testutils.NewTestCA(t, "Key Provider Operation", root), pb.AuthorityType_Issuing, xdb.ID(0))
	m.ID = provider.NextID()
	m.KeyProviderID = row.ID
	t.Cleanup(func() {
		_, _ = provider.DeleteIssuer(ctx, orgID, m.ID.UInt64())
	})

	updated := make(chan error, 1)
	deleted := make(chan error, 1)
	req := verified(row, 0)
	err := provider.WithAuthorityTx(ctx, orgID, false, func(tx db.AuthorityTx) error {
		current, err := tx.GetKeyProvider(ctx, orgID, req.ID)
		if err != nil {
			return err
		}
		assert.Equal(t, row, current)
		go func() {
			_, err := provider.UpdateKeyProvider(ctx, req)
			updated <- err
		}()
		go func() {
			_, err := provider.DeleteKeyProvider(ctx, req.OrgID, req.ID)
			deleted <- err
		}()
		require.Eventually(t, func() bool {
			var waiting int
			err := provider.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%trustyca.org%FOR UPDATE%'").Scan(&waiting)
			return err == nil && waiting >= 2
		}, 10*time.Second, 5*time.Millisecond, "the changes wait")
		_, err = tx.RegisterIssuer(ctx, m, nil)
		return err
	})
	require.NoError(t, err)
	assert.ErrorIs(t, <-updated, db.ErrKeyProviderChanged)
	assert.ErrorIs(t, <-deleted, db.ErrKeyProviderInUse)
}

// Test_KeyProviderCheck covers the repeated check of a role: what is listed,
// what is stored and when the org is told
func Test_KeyProviderCheck(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_KeyProviderCheck A")
	_, orgB := setupOwnerAndOrg(t, "Test_KeyProviderCheck B")

	withRole := func(orgID xdb.ID, name string) *model.KeyProvider {
		m := newTestKeyProvider(t, orgID, name)
		m.Credentials = ""
		require.NoError(t, m.SetConfig(&model.KeyProviderConfig{
			Region:   testProviderRegion,
			RoleARN:  testRoleARN,
			Identity: testRoleARN,
		}))
		return registerKeyProvider(t, m)
	}
	activate := func(m *model.KeyProvider) *model.KeyProvider {
		res, err := provider.UpdateKeyProvider(ctx, verified(m, 0))
		require.NoError(t, err)
		return res
	}
	// an access key and a Pending role are not checked
	accessKey := activate(registerKeyProvider(t, newTestKeyProvider(t, orgA.ID, "access-key")))
	pending := withRole(orgA.ID, "pending")
	first := activate(withRole(orgA.ID, "first"))
	second := activate(withRole(orgB.ID, "second"))
	assert.Equal(t, pb.KeyProviderCheck_Unknown, first.RoleCheck)
	assert.True(t, first.CheckedAt.IsZero())

	listed := func() []xdb.ID {
		var ids []xdb.ID
		req := &query.ListRoleKeyProvidersRequest{Limit: 1}
		for {
			page, err := provider.ListRoleKeyProviders(ctx, req)
			require.NoError(t, err)
			for _, row := range page.Rows {
				ids = append(ids, row.ID)
			}
			if !page.HasNextPage {
				return ids
			}
			req.Cursor, err = query.ParseCursor(page.Cursor)
			require.NoError(t, err)
		}
	}
	ids := listed()
	assert.Contains(t, ids, first.ID)
	assert.Contains(t, ids, second.ID)
	assert.NotContains(t, ids, accessKey.ID)
	assert.NotContains(t, ids, pending.ID)

	events := func() int {
		list, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: orgA.ID.UInt64(),
			Type:  pb.EventType_KeyProviderCheckFailed,
			Limit: xdb.DefaultPageSize,
		})
		require.NoError(t, err)
		return len(list.Rows)
	}
	check := func(m *model.KeyProvider, result pb.KeyProviderCheck_Enum) *query.SetKeyProviderCheckRequest {
		return &query.SetKeyProviderCheckRequest{
			ID:            m.ID.UInt64(),
			OrgID:         m.OrgID.UInt64(),
			Version:       m.UpdatedAt.UTC(),
			LastCheckedAt: m.CheckedAt,
			Result:        result,
		}
	}
	failed := func() *model.Event {
		return &model.Event{
			OrgID:       orgA.ID,
			Type:        pb.EventType_KeyProviderCheckFailed,
			Title:       "The role is open",
			ReferenceID: first.ID,
			Source:      "test",
		}
	}

	stored, err := provider.SetKeyProviderCheck(ctx, check(first, pb.KeyProviderCheck_Open), failed())
	require.NoError(t, err)
	assert.True(t, stored)
	assert.Equal(t, 1, events())
	opened, err := provider.GetKeyProvider(ctx, orgA.ID.UInt64(), first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Open, opened.RoleCheck)
	assert.False(t, opened.CheckedAt.IsZero())
	assert.Equal(t, first.UpdatedAt.UTC(), opened.UpdatedAt.UTC(), "a check makes no new version")

	// a check of another instance that read the row before it
	stored, err = provider.SetKeyProviderCheck(ctx, check(first, pb.KeyProviderCheck_Open), failed())
	require.NoError(t, err)
	assert.False(t, stored)
	assert.Equal(t, 1, events(), "the org is told once")

	// credentials that were verified before it was stored do not end it
	_, err = provider.UpdateKeyProvider(ctx, verified(first, 0))
	require.ErrorIs(t, err, db.ErrKeyProviderChanged)
	opened, err = provider.GetKeyProvider(ctx, orgA.ID.UInt64(), first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Open, opened.RoleCheck)

	// the same result again has a later time and no event
	stored, err = provider.SetKeyProviderCheck(ctx, check(opened, pb.KeyProviderCheck_Open), nil)
	require.NoError(t, err)
	assert.True(t, stored)
	again, err := provider.GetKeyProvider(ctx, orgA.ID.UInt64(), first.ID.UInt64())
	require.NoError(t, err)
	assert.True(t, again.CheckedAt.UTC().After(opened.CheckedAt.UTC()))
	assert.Equal(t, 1, events())

	// a verification ends the result, and the one of a check that started
	// before it is not stored
	reverified := activate(again)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, reverified.RoleCheck)
	assert.True(t, reverified.CheckedAt.IsZero())
	stored, err = provider.SetKeyProviderCheck(ctx, check(again, pb.KeyProviderCheck_Denied), failed())
	require.NoError(t, err)
	assert.False(t, stored)
	assert.Equal(t, 1, events())

	// an event that is not stored takes the result with it
	invalid := failed()
	invalid.Title = ""
	_, err = provider.SetKeyProviderCheck(ctx, check(reverified, pb.KeyProviderCheck_Open), invalid)
	require.Error(t, err)
	kept, err := provider.GetKeyProvider(ctx, orgA.ID.UInt64(), first.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCheck_Unknown, kept.RoleCheck)

	// the row of another org, and what is no result
	foreign := check(second, pb.KeyProviderCheck_Open)
	foreign.OrgID = orgA.ID.UInt64()
	stored, err = provider.SetKeyProviderCheck(ctx, foreign, nil)
	require.NoError(t, err)
	assert.False(t, stored)
	_, err = provider.SetKeyProviderCheck(ctx, check(second, pb.KeyProviderCheck_Unknown), nil)
	require.ErrorContains(t, err, "invalid result")
	foreign.OrgID = 0
	_, err = provider.SetKeyProviderCheck(ctx, foreign, nil)
	require.Error(t, err)
}
