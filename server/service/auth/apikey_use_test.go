package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// keyUseDb is the DB of the service that counts its calls for an API key: the
// reads and the counted uses. Its count of a use fails with useErr when that
// is set, a key that revoke names is deleted once it is read, and the row of a
// counted use has the expiry of usedExpiry when that is set, as the row of a
// DB whose clock is behind the one of the service.
type keyUseDb struct {
	db.OrgsDb

	mu         sync.Mutex
	reads      int
	uses       int
	useErr     error
	revoke     uint64
	usedExpiry time.Time
}

func (d *keyUseDb) GetAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error) {
	d.mu.Lock()
	d.reads++
	revoke := d.revoke == id
	d.mu.Unlock()

	key, err := d.OrgsDb.GetAPIKey(ctx, orgID, id)
	if err == nil && revoke {
		_, err = d.OrgsDb.DeleteAPIKey(ctx, orgID, id)
	}
	return key, err
}

func (d *keyUseDb) UseAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error) {
	d.mu.Lock()
	d.uses++
	err := d.useErr
	expiry := d.usedExpiry
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	used, err := d.OrgsDb.UseAPIKey(ctx, orgID, id)
	if err == nil && !expiry.IsZero() {
		used.ExpiresAt = xdb.Time(expiry)
	}
	return used, err
}

// calls returns the number of reads of a key and of counted uses so far
func (d *keyUseDb) calls() (int, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads, d.uses
}

// registerKeyWithStatus stores an API key of the org with the status
func registerKeyWithStatus(t *testing.T, orgID xdb.ID, keyStatus pb.ItemStatus_Enum) *testAPIKey {
	t.Helper()
	ctx := t.Context()
	keyID := testDb.NextID()
	protectedID, err := dataprotection.ProtectObject(ctx, testDp, keyID.String())
	require.NoError(t, err)
	secret := certutil.RandomString(32)
	protectedSecret, err := dataprotection.ProtectObject(ctx, testDp, secret)
	require.NoError(t, err)
	key, err := testDb.RegisterAPIKey(ctx, &model.APIKey{
		ID:        keyID,
		OrgID:     orgID,
		Key:       "sk_" + orgID.String() + "_" + protectedID,
		Secret:    protectedSecret,
		Label:     "ci",
		Scopes:    authctx.DefaultAPIKeyScopes,
		Status:    keyStatus,
		ExpiresAt: xdb.Time(time.Now().Add(time.Hour)),
	})
	require.NoError(t, err)
	return &testAPIKey{ID: keyID, Key: key.Key, Secret: secret}
}

// keyUse returns the counted uses of the key in the DB and the time of the
// last one
func keyUse(t *testing.T, orgID, keyID uint64) (uint32, time.Time) {
	t.Helper()
	row, err := testDb.GetAPIKey(t.Context(), orgID, keyID)
	require.NoError(t, err)
	return row.UsedCount, row.UsedAt.UTC()
}

// requireKeyRefused checks the one answer to an API key that is refused
func requireKeyRefused(t *testing.T, res *pb.UserTokenResponse, err error, name string) {
	t.Helper()
	assert.Nil(t, res, name)
	require.Error(t, err, name)
	assert.Equal(t, keyRefused, errorOf(t, err), name)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), name)
}

// Test_AuthenticateAPIKey_Use checks over the DB that the use of an API key is
// counted for a login that is accepted and for no other: a key that is refused,
// whatever refuses it, costs one read and leaves used_count and used_at as they
// were, an accepted one is read once and counted once, and two logins at once
// are counted twice.
func Test_AuthenticateAPIKey_Use(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	orgID := org.ID.UInt64()

	good := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	goodID := good.ID.UInt64()
	expired := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(-time.Minute))
	inactive := registerKeyWithStatus(t, org.ID, pb.ItemStatus_Inactive)
	revoked := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	deleted, err := testDb.DeleteAPIKey(t.Context(), orgID, revoked.ID.UInt64())
	require.NoError(t, err)
	require.EqualValues(t, 1, deleted)
	// a key of a project that is not active is signed as it should be
	project := newProject(t, org.ID)
	projectKey := registerAPIKey(t, org.ID, project.ID, time.Now().Add(time.Hour))
	_, err = testDb.UpdateProject(t.Context(), &query.UpdateProjectRequest{
		ID:     project.ID.UInt64(),
		Status: pb.ItemStatus_Inactive,
	})
	require.NoError(t, err)

	// stored are the keys whose row is there: nothing is counted for them
	stored := map[string]uint64{
		"good":     goodID,
		"expired":  expired.ID.UInt64(),
		"inactive": inactive.ID.UInt64(),
		"project":  projectKey.ID.UInt64(),
	}
	requireUnused := func(t *testing.T) {
		t.Helper()
		for name, id := range stored {
			count, at := keyUse(t, orgID, id)
			assert.Zero(t, count, name)
			assert.True(t, at.IsZero(), name)
		}
	}
	requireUnused(t)

	refused := []struct {
		name string
		key  *testAPIKey
	}{
		{"wrong_signature", &testAPIKey{Key: good.Key, Secret: "another secret"}},
		{"expired", expired},
		{"expired_wrong_signature", &testAPIKey{Key: expired.Key, Secret: "another secret"}},
		{"inactive", inactive},
		{"revoked", revoked},
	}
	for _, tc := range refused {
		counting := &keyUseDb{OrgsDb: testDb}
		res, err := authenticateKey(t.Context(), shared.WithDb(counting), tc.key)
		requireKeyRefused(t, res, err, tc.name)
		reads, uses := counting.calls()
		assert.Equal(t, 1, reads, tc.name)
		assert.Zero(t, uses, tc.name)
	}
	requireUnused(t)

	// a login that is refused after its key is verified counts nothing either
	counting := &keyUseDb{OrgsDb: testDb}
	res, err := authenticateKey(t.Context(), shared.WithDb(counting), projectKey)
	assert.Nil(t, res)
	require.Error(t, err)
	assert.Equal(t, "forbidden: project is not available", errorOf(t, err))
	_, uses := counting.calls()
	assert.Zero(t, uses)

	// nor does one whose token is not signed
	unsigned := *shared
	unsigned.JwtSigner = &failingSigner{Signer: shared.JwtSigner, err: errors.New("the key of the server")}
	counting = &keyUseDb{OrgsDb: testDb}
	res, err = authenticateKey(t.Context(), unsigned.WithDb(counting), good)
	assert.Nil(t, res)
	assert.Equal(t, codes.Internal, status.Code(err))
	_, uses = counting.calls()
	assert.Zero(t, uses)
	requireUnused(t)

	// an accepted login: one read, one count
	counting = &keyUseDb{OrgsDb: testDb}
	before := time.Now()
	res, err = authenticateKey(t.Context(), shared.WithDb(counting), good)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Token.AccessToken)
	reads, uses := counting.calls()
	assert.Equal(t, 1, reads)
	assert.Equal(t, 1, uses)
	count, usedAt := keyUse(t, orgID, goodID)
	assert.EqualValues(t, 1, count)
	assert.WithinDuration(t, before, usedAt, time.Minute)

	// a refusal after it leaves the count and the time
	res, err = authenticateKey(t.Context(), shared, &testAPIKey{Key: good.Key, Secret: "another secret"})
	requireKeyRefused(t, res, err, "wrong_signature")
	count, at := keyUse(t, orgID, goodID)
	assert.EqualValues(t, 1, count)
	assert.Equal(t, usedAt, at)

	// two logins at once are counted twice
	const atOnce = 2
	start := make(chan struct{})
	errs := make([]error, atOnce)
	var wg sync.WaitGroup
	for i := range atOnce {
		wg.Go(func() {
			<-start
			_, errs[i] = authenticateKey(t.Context(), shared, good)
		})
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	count, _ = keyUse(t, orgID, goodID)
	assert.EqualValues(t, 1+atOnce, count)
}

// Test_AuthenticateAPIKey_UseFailed checks the login with a good API key whose
// use the DB does not count: a login that is not recorded returns no token. It
// is a failure of the server, whatever the failure says, HTTP 408 when the
// request ended, and the one refusal when the key is gone since it was read.
func Test_AuthenticateAPIKey_UseFailed(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	orgID := org.ID.UInt64()
	key := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	keyID := key.ID.UInt64()

	failures := statusFailures()
	for _, text := range dbFailures {
		failures = append(failures, errors.New(text))
	}
	for _, failure := range failures {
		counting := &keyUseDb{OrgsDb: testDb, useErr: failure}
		res, err := authenticateKey(t.Context(), shared.WithDb(counting), key)
		assert.Nil(t, res)
		requireServerFailure(t, err, keyUnavailable, failure)
		reads, uses := counting.calls()
		assert.Equal(t, 1, reads)
		assert.Equal(t, 1, uses)
	}
	for _, ended := range []error{context.Canceled, context.DeadlineExceeded} {
		counting := &keyUseDb{OrgsDb: testDb, useErr: errors.WithStack(ended)}
		res, err := authenticateKey(t.Context(), shared.WithDb(counting), key)
		assert.Nil(t, res)
		requireRequestEnded(t, err, keyUnavailable)
	}

	// the DB says that the key is gone: the answer of a key that is refused
	_, missing := testDb.UseAPIKey(t.Context(), orgID, testDb.NextID().UInt64())
	require.True(t, db.IsNotFound(missing), "%v", missing)
	res, err := authenticateKey(t.Context(), shared.WithDb(&keyUseDb{OrgsDb: testDb, useErr: missing}), key)
	requireKeyRefused(t, res, err, "not found")

	count, at := keyUse(t, orgID, keyID)
	assert.Zero(t, count)
	assert.True(t, at.IsZero())

	// the DB answers again: the client that tries again signs in
	res, err = authenticateKey(t.Context(), shared, key)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Token.AccessToken)
	count, _ = keyUse(t, orgID, keyID)
	assert.EqualValues(t, 1, count)

	// the DB counts the use of a key that the clock of the service finds
	// expired by then: both clocks must find it good
	behind := &keyUseDb{OrgsDb: testDb, usedExpiry: time.Now().Add(-time.Second)}
	res, err = authenticateKey(t.Context(), shared.WithDb(behind), key)
	requireKeyRefused(t, res, err, "expired by the clock of the service")
	assert.Equal(t, "forbidden: key expired", causeOf(t, err))
	reads, uses := behind.calls()
	assert.Equal(t, 1, reads)
	assert.Equal(t, 1, uses)

	// a key that is deleted between its read and its count, over the DB
	revoking := &keyUseDb{OrgsDb: testDb, revoke: keyID}
	res, err = authenticateKey(t.Context(), shared.WithDb(revoking), key)
	requireKeyRefused(t, res, err, "deleted since it was read")
	assert.Equal(t, "forbidden: invalid key", causeOf(t, err))
	reads, uses = revoking.calls()
	assert.Equal(t, 1, reads)
	assert.Equal(t, 1, uses)
	_, err = testDb.GetAPIKey(t.Context(), orgID, keyID)
	assert.True(t, db.IsNotFound(err), "%v", err)
}

// Test_AuthenticateAPIKey_UseFailureLogged checks the log of a login whose use
// is not counted: one error with the failure and the IDs of the key and of its
// org, and nothing of the key itself. It replaces the log formatter: not
// parallel.
func Test_AuthenticateAPIKey_UseFailureLogged(t *testing.T) {
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	key := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	cause := "pq: connection refused " + testDb.NextID().String()
	service := shared.WithDb(&keyUseDb{OrgsDb: testDb, useErr: errors.New(cause)})

	capture := captureLog(t)
	authorization, timestamp := signedKey(key)
	w := httptest.NewRecorder()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, pb.Auth_AuthenticateAPIKey_FullMethodName, nil)
	require.NoError(t, err)
	r.Header.Set(header.Authorization, authorization)
	r.Header.Set(dateHeader, timestamp)
	service.AuthenticateAPIKeyHandler()(w, r, nil)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), keyUnavailable)
	assert.NotContains(t, w.Body.String(), cause)
	assert.NotContains(t, w.Body.String(), "access_token")
	assert.Len(t, capture.lines(levelError), 1)
	assert.Len(t, capture.lines(cause), 1)
	assert.NotEmpty(t, capture.lines("unable to count the use of API key "+key.ID.String()+" of org "+org.ID.String()))
	assert.Empty(t, capture.lines(key.Secret))
	assert.Empty(t, capture.lines("sk_"))
}

// The statements of Test_AuthenticateAPIKey_ExpiredWhileLocked
const (
	// keyBlockedByQuery tells whether a backend waits for a lock that the
	// backend of the argument holds
	keyBlockedByQuery = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND $1 = ANY (pg_blocking_pids(pid)))"
	// lockKeyQuery locks the row of a key and changes nothing
	lockKeyQuery = "SELECT id FROM trustyca.apikey WHERE id = $1 FOR UPDATE"
	// dbClockQuery returns the clock of the DB
	dbClockQuery = "SELECT clock_timestamp()"
	// dbClockPastQuery tells whether the clock of the DB is past a time
	dbClockPastQuery = "SELECT clock_timestamp() > $1"
	// levelDebug marks a line of the log at DEBUG
	levelDebug = "level=D"
)

// Test_AuthenticateAPIKey_ExpiredWhileLocked checks over the DB the login with
// a good API key that expires while the count of its use waits for the row of
// the key, which a second connection holds until then: the one refusal, no
// token and no count, whether the holder changed the row, as the count of
// another login does, or only locked it.
func Test_AuthenticateAPIKey_ExpiredWhileLocked(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	orgID := org.ID.UInt64()

	const (
		// lifetime is how long the key is good for: the time in which the
		// holder takes the row and the login gets to its count
		lifetime = 2 * time.Second
		tick     = 5 * time.Millisecond
	)
	tcs := []struct {
		name string
		// hold takes the row of the key in the transaction
		hold func(t *testing.T, tx db.Provider, keyID uint64)
		// counted are the uses that the holder counts
		counted uint32
	}{
		{
			name: "another_use",
			hold: func(t *testing.T, tx db.Provider, keyID uint64) {
				_, err := tx.UseAPIKey(t.Context(), orgID, keyID)
				require.NoError(t, err)
			},
			counted: 1,
		},
		{
			name: "lock_only",
			hold: func(t *testing.T, tx db.Provider, keyID uint64) {
				var id uint64
				require.NoError(t, tx.QueryRowContext(t.Context(), lockKeyQuery, keyID).Scan(&id))
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()

			var dbNow time.Time
			require.NoError(t, testDb.QueryRowContext(ctx, dbClockQuery).Scan(&dbNow))
			expiresAt := dbNow.Add(lifetime)
			key := registerAPIKey(t, org.ID, xdb.ID(0), expiresAt)
			keyID := key.ID.UInt64()

			// when the test fails, the lock is released first, and then the
			// login ends
			var wg sync.WaitGroup
			defer wg.Wait()
			holder, err := testDb.BeginTx(ctx, nil)
			require.NoError(t, err)
			defer func() { _ = holder.Close() }()
			tx, ok := holder.(db.Provider)
			require.True(t, ok)
			var pid int
			require.NoError(t, holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
			tc.hold(t, tx, keyID)

			loginCtx, cancel := context.WithTimeout(ctx, callTimeout)
			defer cancel()
			counting := &keyUseDb{OrgsDb: testDb}
			service := shared.WithDb(counting)
			type answer struct {
				res *pb.UserTokenResponse
				err error
			}
			done := make(chan answer, 1)
			wg.Go(func() {
				res, err := authenticateKey(loginCtx, service, key)
				done <- answer{res, err}
			})
			require.Eventually(t, func() bool {
				var waiting bool
				err := testDb.QueryRowContext(ctx, keyBlockedByQuery, pid).Scan(&waiting)
				return err == nil && waiting
			}, callTimeout, tick, "the count waits for the row")

			// the login got to its count while the key was good, or the test
			// says nothing
			var expired bool
			require.NoError(t, testDb.QueryRowContext(ctx, dbClockPastQuery, expiresAt).Scan(&expired))
			require.False(t, expired, "the key expired before the count of its use waited")

			require.Eventually(t, func() bool {
				err := testDb.QueryRowContext(ctx, dbClockPastQuery, expiresAt).Scan(&expired)
				return err == nil && expired
			}, callTimeout, tick, "the key expires")
			require.NoError(t, holder.Commit())

			select {
			case got := <-done:
				requireKeyRefused(t, got.res, got.err, tc.name)
				assert.Equal(t, "forbidden: invalid key", causeOf(t, got.err))
			case <-time.After(callTimeout):
				require.FailNow(t, "the login still waits after the commit")
			}
			reads, uses := counting.calls()
			assert.Equal(t, 1, reads)
			assert.Equal(t, 1, uses)
			count, at := keyUse(t, orgID, keyID)
			assert.Equal(t, tc.counted, count)
			assert.Equal(t, tc.counted == 0, at.IsZero())
		})
	}
}

// Test_AuthenticateAPIKey_UseRefusedLogged checks the log of a login with a
// good API key that the count of its use refuses, at the most verbose level: a
// refused key logs nothing above DEBUG, whatever refuses it. It replaces the
// log formatter: not parallel.
func Test_AuthenticateAPIKey_UseRefusedLogged(t *testing.T) {
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)

	tcs := []struct {
		name string
		// refusing returns the DB whose count refuses the key
		refusing func(keyID uint64) *keyUseDb
		cause    string
	}{
		{
			name: "deleted_since_it_was_read",
			refusing: func(keyID uint64) *keyUseDb {
				return &keyUseDb{OrgsDb: testDb, revoke: keyID}
			},
			cause: "forbidden: invalid key",
		},
		{
			name: "expired_by_the_clock_of_the_service",
			refusing: func(uint64) *keyUseDb {
				return &keyUseDb{OrgsDb: testDb, usedExpiry: time.Now().Add(-time.Second)}
			},
			cause: "forbidden: key expired",
		},
	}

	logEverything(t)
	capture := captureLog(t)
	for _, tc := range tcs {
		key := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
		keyID := key.ID.String()

		res, err := authenticateKey(t.Context(), shared.WithDb(tc.refusing(key.ID.UInt64())), key)
		requireKeyRefused(t, res, err, tc.name)
		assert.Equal(t, tc.cause, causeOf(t, err), tc.name)

		// every line that names the key is at DEBUG, the one of the count too
		lines := capture.lines(keyID)
		require.NotEmpty(t, lines, tc.name)
		counted := 0
		for _, line := range lines {
			assert.Contains(t, line, levelDebug, tc.name)
			if strings.Contains(line, "UseAPIKey") {
				counted++
			}
		}
		assert.Equal(t, 1, counted, "%s: %v", tc.name, lines)
		assert.Empty(t, capture.lines(key.Secret), tc.name)
		assert.Empty(t, capture.lines("sk_"), tc.name)
	}
	for _, level := range []string{levelError, levelWarning, levelInfo} {
		assert.Empty(t, capture.lines(level), level)
	}
}
