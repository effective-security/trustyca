package auth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	// keyUnavailable and otcUnread are the messages of a login that the
	// service could not check
	keyUnavailable = "failed to read API key"
	otcUnread      = "unable to read otc"
	// keyRefused is the one answer to every API key that is refused
	keyRefused = "forbidden: failed to authenticate API key"
	otcRefused = "forbidden: invalid otc"

	// callTimeout bounds a call of the listener of the tests
	callTimeout = 30 * time.Second
	// loopbackHost is the host on which the tests ask their listener: a
	// request with a signed key stays on this host
	loopbackHost = "127.0.0.1"

	levelWarning = "level=W"
	otcVerifier  = "a-verifier-that-only-the-client-knows"
)

// failingKeyDb is the DB of the service whose read of an API key fails
type failingKeyDb struct {
	db.OrgsDb
	err error
}

func (d *failingKeyDb) GetAPIKey(context.Context, uint64, uint64) (*model.APIKey, error) {
	return nil, d.err
}

// statusFailures are failures of a callee that carry a status of their own,
// which says nothing of the login
func statusFailures() []error {
	return []error{
		httperror.Forbidden("no access"),
		httperror.NotFound("not found"),
		httperror.Timeout("slow"),
		httperror.New(http.StatusServiceUnavailable, "unavailable", "try later"),
		status.Error(codes.PermissionDenied, "no access"),
		status.Error(codes.NotFound, "not found"),
		status.Error(codes.DeadlineExceeded, "slow"),
	}
}

// requireRequestEnded checks the answer for a request that ended: HTTP 408
func requireRequestEnded(t *testing.T, err error, msg string) {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusRequestTimeout, he.HTTPStatus)
	assert.Equal(t, msg, he.Message)
	assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
}

// captureLog collects the log of the process until the test ends: a test that
// calls it is not parallel
func captureLog(t *testing.T) *logCapture {
	t.Helper()
	capture := &logCapture{}
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(capture))
	t.Cleanup(func() { xlog.SetFormatter(prev) })
	return capture
}

// logEverything logs at the most verbose level until the test ends: a test that
// calls it is not parallel
func logEverything(t *testing.T) {
	t.Helper()
	levels := xlog.GetRepoLevels()
	xlog.SetGlobalLogLevel(xlog.DEBUG)
	t.Cleanup(func() { xlog.SetRepoLevels(levels) })
}

// signedKey returns the authorization and the timestamp of a login with the key
func signedKey(key *testAPIKey) (string, string) {
	now := time.Now().UTC().Format(time.RFC3339)
	return apiKeyAuthorization(key.Key, key.Secret, now), now
}

func authenticateKey(ctx context.Context, service *auth.Service, key *testAPIKey) (*pb.UserTokenResponse, error) {
	authorization, timestamp := signedKey(key)
	return service.AuthenticateAPIKey(
		metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", authorization, "timestamp", timestamp)),
		&emptypb.Empty{})
}

// Test_AuthenticateAPIKey_Unchecked checks a login with a good API key that the
// DB cannot check: a failure of the server, whatever the text of the failure
// says, HTTP 408 when the request ended, and never a token. Only a key that is
// not found is refused.
func Test_AuthenticateAPIKey_Unchecked(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	key := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))

	failures := statusFailures()
	for _, text := range dbFailures {
		failures = append(failures, errors.New(text))
	}
	for _, failure := range failures {
		res, err := authenticateKey(t.Context(), shared.WithDb(&failingKeyDb{OrgsDb: testDb, err: failure}), key)
		assert.Nil(t, res)
		requireServerFailure(t, err, keyUnavailable, failure)
	}

	for _, ended := range []error{context.Canceled, context.DeadlineExceeded} {
		res, err := authenticateKey(t.Context(), shared.WithDb(&failingKeyDb{OrgsDb: testDb, err: errors.WithStack(ended)}), key)
		assert.Nil(t, res)
		requireRequestEnded(t, err, keyUnavailable)
	}
	// the DB itself, for a request that has ended
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	res, err := authenticateKey(ctx, shared, key)
	assert.Nil(t, res)
	requireRequestEnded(t, err, keyUnavailable)

	// an ID that the DB cannot hold is refused before the DB is asked
	failing := shared.WithDb(&failingKeyDb{OrgsDb: testDb, err: errors.New("the DB is asked")})
	for _, large := range largeKeys(t, org.ID, key) {
		res, err = authenticateKey(t.Context(), failing, large)
		assert.Nil(t, res)
		assert.Equal(t, keyRefused, errorOf(t, err))
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	}

	// the largest ID that the DB holds is asked for
	parts := strings.SplitN(key.Key, "_", 3)
	largest := &testAPIKey{Key: fmt.Sprintf("sk_%d_%s", int64(math.MaxInt64), parts[2]), Secret: key.Secret}
	res, err = authenticateKey(t.Context(), failing, largest)
	assert.Nil(t, res)
	assert.Equal(t, codes.Internal, status.Code(err))

	// the DB has no such key
	_, missing := testDb.GetAPIKey(t.Context(), org.ID.UInt64(), testDb.NextID().UInt64())
	require.True(t, db.IsNotFound(missing), "%v", missing)
	res, err = authenticateKey(t.Context(), shared.WithDb(&failingKeyDb{OrgsDb: testDb, err: missing}), key)
	assert.Nil(t, res)
	assert.Equal(t, keyRefused, errorOf(t, err))
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// a stored secret that cannot be read is no fault of the client
	broken := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	row, err := testDb.GetAPIKey(t.Context(), org.ID.UInt64(), broken.ID.UInt64())
	require.NoError(t, err)
	row.Secret = "not-protected"
	res, err = authenticateKey(t.Context(), shared.WithDb(&storedKeyDb{OrgsDb: testDb, key: row}), broken)
	assert.Nil(t, res)
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus)
	assert.Equal(t, keyUnavailable, he.Message)

	// a key that is not active is refused as any other
	inactive := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	row, err = testDb.GetAPIKey(t.Context(), org.ID.UInt64(), inactive.ID.UInt64())
	require.NoError(t, err)
	for _, state := range []pb.ItemStatus_Enum{pb.ItemStatus_Unknown, pb.ItemStatus_Inactive, pb.ItemStatus_Invalid} {
		row.Status = state
		res, err = authenticateKey(t.Context(), shared.WithDb(&storedKeyDb{OrgsDb: testDb, key: row}), inactive)
		assert.Nil(t, res)
		assert.Equal(t, keyRefused, errorOf(t, err), state.String())
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	}
	row.Status = pb.ItemStatus_Active
	res, err = authenticateKey(t.Context(), shared.WithDb(&storedKeyDb{OrgsDb: testDb, key: row}), inactive)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Token.AccessToken)

	// the DB answers again: the client that tries again signs in
	res, err = authenticateKey(t.Context(), shared, key)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Token.AccessToken)
}

// largeKeys returns keys with an ID that the bigint of the DB does not hold, in
// the place of the ID of the org and of the ID of the key
func largeKeys(t *testing.T, orgID xdb.ID, key *testAPIKey) []*testAPIKey {
	t.Helper()
	protectedID := strings.SplitN(key.Key, "_", 3)[2]
	var res []*testAPIKey
	for _, large := range []uint64{math.MaxInt64 + 1, math.MaxUint64} {
		id := strconv.FormatUint(large, 10)
		protected, err := dataprotection.ProtectObject(t.Context(), testDp, id)
		require.NoError(t, err)
		res = append(res,
			&testAPIKey{Key: fmt.Sprintf("sk_%s_%s", id, protectedID), Secret: key.Secret},
			&testAPIKey{Key: fmt.Sprintf("sk_%s_%s", orgID, protected), Secret: key.Secret})
	}
	return res
}

// storedKeyDb is the DB of the service that has one API key
type storedKeyDb struct {
	db.OrgsDb
	key *model.APIKey
}

func (d *storedKeyDb) GetAPIKey(context.Context, uint64, uint64) (*model.APIKey, error) {
	return d.key, nil
}

// Test_AuthenticateAPIKey_Listener signs in with an API key through the
// listener, with its identity mapper: the REST handler, the JSON proxy and
// gRPC. A key that the DB cannot check is refused with a status that the client
// can retry, and one line of the log has the failure and the ID of the key,
// never its secret or its signature. Every key that is refused gets one
// answer, and the log has nothing about it above INFO. It replaces the DB of
// the shared service and the log formatter: not parallel.
func Test_AuthenticateAPIKey_Listener(t *testing.T) {
	service := testServer.Service(auth.ServiceName).(*auth.Service)
	_, org := newOwnerOrg(t)
	good := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	expired := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(-time.Minute))
	revoked := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	count, err := testDb.DeleteAPIKey(t.Context(), org.ID.UInt64(), revoked.ID.UInt64())
	require.NoError(t, err)
	require.Equal(t, int64(1), count)
	unknownID, err := dataprotection.ProtectObject(t.Context(), testDp, testDb.NextID().String())
	require.NoError(t, err)

	// the listener is asked on the loopback address, and no client takes a
	// proxy from the environment
	listen, err := url.Parse(httpAddr)
	require.NoError(t, err)
	localAddr := net.JoinHostPort(loopbackHost, listen.Port())
	localURL := "http://" + localAddr
	conn, err := grpc.NewClient(localAddr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithNoProxy())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	client := pb.NewAuthClient(conn)
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	httpClient := &http.Client{
		Timeout:   callTimeout,
		Transport: transport,
	}

	// call returns the status and the answer without the ID of the request
	type answer struct {
		status int
		text   string
	}
	rest := func(method string) func(*testing.T, *testAPIKey) answer {
		return func(t *testing.T, key *testAPIKey) answer {
			t.Helper()
			authorization, timestamp := signedKey(key)
			r, err := http.NewRequestWithContext(t.Context(), method, localURL+pb.Auth_AuthenticateAPIKey_FullMethodName, strings.NewReader("{}"))
			require.NoError(t, err)
			r.Header.Set(header.Authorization, authorization)
			r.Header.Set(dateHeader, timestamp)
			r.Header.Set(header.ContentType, header.ApplicationJSON)
			res, err := httpClient.Do(r)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			if res.StatusCode == http.StatusOK {
				return answer{status: res.StatusCode}
			}
			var he httperror.Error
			require.NoError(t, json.Unmarshal(body, &he), string(body))
			return answer{status: res.StatusCode, text: he.Code + ": " + he.Message}
		}
	}
	calls := []struct {
		name string
		call func(*testing.T, *testAPIKey) answer
	}{
		{"handler", rest(http.MethodGet)},
		{"proxy", rest(http.MethodPost)},
		{"grpc", func(t *testing.T, key *testAPIKey) answer {
			t.Helper()
			authorization, timestamp := signedKey(key)
			ctx, cancel := context.WithTimeout(t.Context(), callTimeout)
			defer cancel()
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization, "timestamp", timestamp)
			_, err := client.AuthenticateAPIKey(ctx, &emptypb.Empty{})
			if err == nil {
				return answer{status: http.StatusOK}
			}
			he := httperror.NewFromPb(err)
			return answer{status: he.HTTPStatus, text: he.Code + ": " + he.Message}
		}},
	}
	type refusedKey struct {
		name string
		key  *testAPIKey
	}
	largest := strconv.FormatUint(math.MaxInt64, 10)
	refused := []refusedKey{
		{"largest_org_id", &testAPIKey{Key: "sk_" + largest + "_" + strings.SplitN(good.Key, "_", 3)[2], Secret: good.Secret}},
		{"not_a_key", &testAPIKey{Key: "not-a-key-" + certutil.RandomString(16), Secret: good.Secret}},
		{"unknown", &testAPIKey{Key: fmt.Sprintf("sk_%s_%s", org.ID, unknownID), Secret: good.Secret}},
		{"wrong_secret", &testAPIKey{Key: good.Key, Secret: "another secret"}},
		{"expired", expired},
		{"revoked", revoked},
	}
	for i, large := range largeKeys(t, org.ID, good) {
		refused = append(refused, refusedKey{fmt.Sprintf("large_id_%d", i), large})
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, answer{status: http.StatusOK}, tc.call(t, good))

			logEverything(t)
			capture := captureLog(t)
			for _, bad := range refused {
				assert.Equal(t, answer{
					status: http.StatusForbidden,
					text:   keyRefused,
				}, tc.call(t, bad.key), bad.name)
			}
			// the reason of a refusal, at DEBUG, and no text of a key
			assert.NotEmpty(t, capture.lines("invalid_key_format"))
			for _, bad := range refused {
				// the protected ID, or the whole of a text that is not a key
				parts := strings.SplitN(bad.key.Key, "_", 3)
				assert.Empty(t, capture.lines(parts[len(parts)-1]), bad.name)
				assert.Empty(t, capture.lines(bad.key.Secret), bad.name)
			}
			assert.Empty(t, capture.lines(levelWarning))
			assert.Empty(t, capture.lines(levelError))

			cause := "pq: connection refused " + testDb.NextID().String()
			service.SetDb(&failingKeyDb{OrgsDb: testDb, err: errors.New(cause)})
			defer service.SetDb(testDb)
			assert.Equal(t, answer{
				status: http.StatusInternalServerError,
				text:   httperror.CodeUnexpected + ": " + keyUnavailable,
			}, tc.call(t, good))
			// the server logs a call after it answered it
			require.Eventually(t, func() bool {
				return len(capture.lines(cause)) > 0
			}, eventWait, eventTick)
			assert.Len(t, capture.lines(levelError), 1)
			assert.NotEmpty(t, capture.lines("unable to read API key "+good.ID.String()+" of org "+org.ID.String()))
			assert.Empty(t, capture.lines(good.Secret))
			assert.Empty(t, capture.lines("sk_"))
		})
	}
}

// otcCache is the cache of the one-time codes of a test, which fails when the
// test says so. As the caches of porto, it names the key in its errors.
type otcCache struct {
	cache.Provider

	mu             sync.Mutex
	getErr, setErr error
	keys           []string
}

// fail makes the calls fail with the errors; nil is a call that works
func (c *otcCache) fail(get, set error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.getErr, c.setErr = get, set
}

// failure returns the error of a call for the key
func (c *otcCache) failure(err *error, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, key)
	return errors.Wrapf(*err, "failed to call key: %s", key)
}

func (c *otcCache) GetAndDelete(ctx context.Context, key string, v any) error {
	err := c.failure(&c.getErr, key)
	if err != nil {
		return err
	}
	return c.Provider.GetAndDelete(ctx, key, v)
}

// Get fails the test: a read that leaves the code is not an exchange of it
func (c *otcCache) Get(_ context.Context, key string, _ any) error {
	return errors.Errorf("the code is read and kept: %s", key)
}

func (c *otcCache) Set(ctx context.Context, key string, v any, ttl time.Duration) error {
	err := c.failure(&c.setErr, key)
	if err != nil {
		return err
	}
	return c.Provider.Set(ctx, key, v, ttl)
}

func newOTCCache(t *testing.T) *otcCache {
	t.Helper()
	mem := cache.NewMemoryProvider("otc-" + testDb.NextID().String())
	t.Cleanup(func() { _ = mem.Close() })
	return &otcCache{Provider: mem}
}

// codeLogin signs a new user in with the local provider, and returns the
// parameters of the redirect to the client
func codeLogin(t *testing.T, service *auth.Service) url.Values {
	t.Helper()
	email := newEmail()
	deleteUserOnCleanup(t, email)
	w := localLogin(t, service, url.Values{
		"idpuser.email":         {"local+" + email},
		"redirect_uri":          {consoleRedirect},
		"response_type":         {pb.OAuthResponseTypeCode},
		"response_mode":         {"query"},
		"code_challenge":        {certutil.SHA256Base64([]byte(otcVerifier))},
		"code_challenge_method": {"S256"},
	})
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	return loc.Query()
}

func exchange(ctx context.Context, service *auth.Service, code string) (*pb.Token, error) {
	return service.ExchangeCode(ctx, &pb.ExchangeCodeRequest{
		Code:     code,
		Verifier: otcVerifier,
	})
}

// Test_ExchangeCode_Unchecked checks the exchange of a good one-time code when
// the cache fails: a failure of the server, whatever its text says, HTTP 408
// when the request ended, and never a token. The code is still used once: the
// client that tries again gets the token, and nobody gets it after that.
func Test_ExchangeCode_Unchecked(t *testing.T) {
	t.Parallel()
	otc := newOTCCache(t)
	service := testServer.Service(auth.ServiceName).(*auth.Service).WithCache(otc)

	failures := statusFailures()
	for _, text := range dbFailures {
		failures = append(failures, errors.New(text))
	}
	// the text and the type of the error of a code that is not there
	failures = append(failures, errors.New(cache.ErrNotFound.Error()))

	code := codeLogin(t, service).Get(pb.OAuthResponseTypeCode)
	require.NotEmpty(t, code)
	for _, failure := range failures {
		otc.fail(failure, nil)
		token, err := exchange(t.Context(), service, code)
		assert.Nil(t, token)
		var he *httperror.Error
		require.True(t, errors.As(err, &he), "an httperror: %v", err)
		assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus, "%v", failure)
		assert.Equal(t, otcUnread, he.Message)
		assert.Equal(t, codes.Internal, status.Code(err))
		// the cause has the failure and not the code, in any format
		require.Error(t, he.Cause())
		assert.Contains(t, he.Cause().Error(), failure.Error())
		assert.NotContains(t, fmt.Sprintf("%+v %#v", he.Cause(), he.Cause().Error()), code)
	}
	for _, ended := range []error{context.Canceled, context.DeadlineExceeded} {
		otc.fail(ended, nil)
		token, err := exchange(t.Context(), service, code)
		assert.Nil(t, token)
		requireRequestEnded(t, err, otcUnread)
	}

	otc.fail(nil, nil)
	token, err := exchange(t.Context(), service, code)
	require.NoError(t, err)
	assert.NotEmpty(t, token.AccessToken)
	token, err = exchange(t.Context(), service, code)
	assert.Nil(t, token)
	assert.Equal(t, otcRefused, errorOf(t, err))
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// Test_ExchangeCode_Once checks simultaneous exchanges of one code, with the
// memory cache and with Redis: one gets the token, and the others are refused
// as for a code that is not there
func Test_ExchangeCode_Once(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	for name, service := range map[string]*auth.Service{
		"memory": shared.WithCache(newOTCCache(t)),
		"redis":  shared,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const clients = 16
			code := codeLogin(t, service).Get(pb.OAuthResponseTypeCode)
			require.NotEmpty(t, code)
			start := make(chan struct{})
			errs := make([]error, clients)
			var wg sync.WaitGroup
			for i := range clients {
				wg.Go(func() {
					<-start
					_, errs[i] = exchange(t.Context(), service, code)
				})
			}
			close(start)
			wg.Wait()
			tokens := 0
			for _, err := range errs {
				if err == nil {
					tokens++
					continue
				}
				assert.Equal(t, otcRefused, errorOf(t, err))
			}
			assert.Equal(t, 1, tokens)
		})
	}
}

// calls returns the keys of the calls so far
func (c *otcCache) calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.keys)
}

// Test_ExchangeCode_Form checks that the form of a code is checked before the
// cache is read: a code of another form is refused as one that is not there,
// without a call of the cache
func Test_ExchangeCode_Form(t *testing.T) {
	t.Parallel()
	otc := newOTCCache(t)
	service := testServer.Service(auth.ServiceName).(*auth.Service).WithCache(otc)
	code := certutil.RandomString(32)
	middle := func(text string) string {
		return code[:10] + text + code[10+len(text):]
	}

	for _, tc := range []struct {
		name string
		code string
	}{
		{"empty", ""},
		{"too_short", code[1:]},
		{"too_long", code + "a"},
		{"other_letter", middle("é")},
		{"dash", middle("-")},
		{"dot", middle(".")},
		{"slash", middle("/")},
		{"space", middle(" ")},
		{"space_at_the_end", code[1:] + " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := exchange(t.Context(), service, tc.code)
			assert.Nil(t, token)
			assert.Equal(t, otcRefused, errorOf(t, err))
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Empty(t, otc.calls())
		})
	}

	// a code of the right form that nobody was given: one call
	token, err := exchange(t.Context(), service, code)
	assert.Nil(t, token)
	assert.Equal(t, otcRefused, errorOf(t, err))
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	keys := otc.calls()
	require.Len(t, keys, 1)
	assert.True(t, strings.HasSuffix(keys[0], "/"+code), keys[0])
}

// Test_ExchangeCode_RedisDown exchanges a code with a Redis that is not there:
// the error of its client is a failure of the server, not a code that is not
// found
func Test_ExchangeCode_RedisDown(t *testing.T) {
	t.Parallel()
	addr := testutils.ClosedAddr(t)
	redis, err := cache.NewRedisProvider(cache.RedisConfig{Server: "redis://" + addr}, "otc-down")
	require.NoError(t, err)
	t.Cleanup(func() { _ = redis.Close() })
	service := testServer.Service(auth.ServiceName).(*auth.Service).WithCache(redis)

	code := certutil.RandomString(32)
	_, err = exchange(t.Context(), service, code)
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus)
	assert.Equal(t, otcUnread, he.Message)
	require.Error(t, he.Cause())
	assert.Contains(t, he.Cause().Error(), addr)
	assert.NotContains(t, fmt.Sprintf("%+v", he.Cause()), code)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = exchange(ctx, service, code)
	requireRequestEnded(t, err, otcUnread)
}

// Test_OTC_FailureLogged checks the log of a cache that fails while a code is
// stored and while it is exchanged: one error with the cause, and never the
// code. A code that is not there leaves no error. It replaces the log
// formatter: not parallel.
func Test_OTC_FailureLogged(t *testing.T) {
	otc := newOTCCache(t)
	service := testServer.Service(auth.ServiceName).(*auth.Service).WithCache(otc)
	capture := captureLog(t)
	post := func(code string) *httptest.ResponseRecorder {
		t.Helper()
		w, r, err := testutils.CreateRequest(http.MethodPost, pb.Auth_ExchangeCode_FullMethodName, &pb.ExchangeCodeRequest{
			Code:     code,
			Verifier: otcVerifier,
		}, nil)
		require.NoError(t, err)
		service.AuthHTTPHandler()(w, r, nil)
		return w
	}

	// the login fails, on the redirect URI of the client
	cause := "dial tcp: connection refused " + testDb.NextID().String()
	otc.fail(nil, errors.New(cause))
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorServerError},
		pb.OAuthParamErrorDescription: {http.StatusText(http.StatusInternalServerError)},
	}, codeLogin(t, service))
	require.NotEmpty(t, otc.keys)
	key := otc.keys[len(otc.keys)-1]
	unsent := key[strings.LastIndex(key, "/")+1:]
	require.Len(t, unsent, 32)
	assert.NotEmpty(t, capture.lines(cause))
	assert.Len(t, capture.lines(levelError), 1)
	assert.Empty(t, capture.lines(unsent))

	otc.fail(nil, nil)
	for _, refused := range []string{"not-a-code", certutil.RandomString(32)} {
		w := post(refused)
		assert.Equal(t, http.StatusForbidden, w.Code)
		assert.Contains(t, w.Body.String(), "invalid otc")
		assert.Len(t, capture.lines(levelError), 1)
		assert.Empty(t, capture.lines(levelWarning))
		assert.Empty(t, capture.lines(refused))
	}

	code := codeLogin(t, service).Get(pb.OAuthResponseTypeCode)
	require.NotEmpty(t, code)
	cause = "dial tcp: connection refused " + testDb.NextID().String()
	otc.fail(errors.New(cause), nil)
	w := post(code)
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Contains(t, w.Body.String(), otcUnread)
	assert.NotContains(t, w.Body.String(), cause)
	assert.NotEmpty(t, capture.lines(cause))
	assert.Len(t, capture.lines(levelError), 2)
	assert.Empty(t, capture.lines(code))
}
