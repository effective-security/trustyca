package auth_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	// loginUnavailable is the answer of a login by email when the DB cannot
	// say whether the address is admitted
	loginUnavailable = "login is temporarily unavailable"
	// levelError and levelInfo are the levels of a line of the log
	levelError = "level=E"
	levelInfo  = "level=I"
	// loginUnavailableJSON is that answer of a REST handler
	loginUnavailableJSON = `{"code":"unavailable","message":"` + loginUnavailable + `"}`
)

// emailDb is the DB of the service that counts the times the admission of a
// login by email asks it about an address, and fails those reads on demand
type emailDb struct {
	db.OrgsDb

	mu         sync.Mutex
	userErr    error
	invitesErr error
	reads      map[string]int
	// held receives a read of the invitations that waits for release, when
	// the test holds them
	held    chan struct{}
	release chan struct{}
}

func newEmailDb() *emailDb {
	return &emailDb{
		OrgsDb: testDb,
		reads:  map[string]int{},
	}
}

// fail makes the reads of the users and of the invitations fail with the
// errors; a nil error is a read that works
func (d *emailDb) fail(userErr, invitesErr error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.userErr = userErr
	d.invitesErr = invitesErr
}

// count returns the number of times the DB was asked for the user of the
// address
func (d *emailDb) count(email string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads[email]
}

func (d *emailDb) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	d.mu.Lock()
	d.reads[email]++
	err := d.userErr
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return d.OrgsDb.GetUserByEmail(ctx, email)
}

// hold makes the reads of the invitations wait with their answer, each
// announced on the channel it returns, until the test calls the function
func (d *emailDb) hold() (<-chan struct{}, func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	held, release := make(chan struct{}), make(chan struct{})
	d.held, d.release = held, release
	return held, func() {
		d.mu.Lock()
		d.held, d.release = nil, nil
		d.mu.Unlock()
		close(release)
	}
}

func (d *emailDb) GetUserInvites(ctx context.Context, email string) (model.InviteSlice, error) {
	d.mu.Lock()
	err := d.invitesErr
	held, release := d.held, d.release
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	invites, err := d.OrgsDb.GetUserInvites(ctx, email)
	if held != nil {
		held <- struct{}{}
		<-release
	}
	return invites, err
}

// testClock is the time of a service whose refusals expire when the test
// says so
type testClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// inviteEmail invites the address to a new org, as another instance does:
// the service is not told
func inviteEmail(t *testing.T, email string) {
	t.Helper()
	owner, org := newOwnerOrg(t)
	_, err := testDb.CreateInvite(t.Context(), &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     email,
		Role:      pb.Role_User,
	})
	require.NoError(t, err)
}

// admitEmail tells the auth services of the test server that the address
// may start a login by email, as the orgs service does after it creates an
// invitation: through the discovery of the server, by the interface
func admitEmail(t *testing.T, email string) {
	t.Helper()
	var (
		admission interface{ EmailAdmitted(email string) }
		told      int
	)
	err := testServer.Discovery().ForEach(&admission, func(string) error {
		admission.EmailAdmitted(email)
		told++
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1, told)
}

// admissions is an auth service of another listener: it records the
// addresses it is told about
type admissions struct {
	mu       sync.Mutex
	admitted []string
}

func (a *admissions) EmailAdmitted(email string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.admitted = append(a.admitted, email)
}

func (a *admissions) emails() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.admitted)
}

// requireRestricted asks for the provider of an address nobody admitted
func requireRestricted(t *testing.T, service *auth.Service, email string) {
	t.Helper()
	_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
	require.Error(t, err)
	assert.Equal(t, http.StatusForbidden, httperror.Status(err))
	assert.Contains(t, err.Error(), restrictedLogin)
}

// requireUnavailable asks for the provider of an address while the DB
// fails with the cause, which the answer keeps for the log only
func requireUnavailable(t *testing.T, service *auth.Service, email string, cause error) {
	t.Helper()
	_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
	require.Error(t, err)
	assert.Equal(t, "unavailable: "+loginUnavailable, err.Error())
	assert.Equal(t, http.StatusServiceUnavailable, httperror.Status(err))
	assert.Equal(t, codes.Unavailable, httperror.GRPCCode(err))
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.ErrorIs(t, he.Cause(), cause)
}

// TestAuthProviderForEmail_DbFailure is the login by email while the DB
// cannot say whether the address is admitted: the answer is unavailable, not
// the refusal of an address nobody invited, and it is not remembered. It
// registers a Google client with the shared service: not parallel.
func TestAuthProviderForEmail_DbFailure(t *testing.T) {
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	mx := newMXStub()
	edb := newEmailDb()
	service := shared.WithMXLookup(mx.lookup).WithDb(edb)
	registerGoogle(t, shared)

	domain := newDomain()
	mx.set(domain, googleMX)
	errDb := errors.New("pq: connection refused")
	t.Cleanup(func() { edb.fail(nil, nil) })

	tcs := []struct {
		name       string
		userErr    error
		invitesErr error
	}{
		{
			name:    "users",
			userErr: errDb,
		},
		{
			name:       "invitations",
			invitesErr: errDb,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			email := emailAt(domain)
			inviteEmail(t, email)

			edb.fail(tc.userErr, tc.invitesErr)
			for range 2 {
				requireUnavailable(t, service, email, errDb)
			}
			// the failure is not remembered: each attempt asked the DB
			assert.Equal(t, 2, edb.count(email))

			// and neither is a refusal: the DB is back, the invitee is admitted
			edb.fail(nil, nil)
			requireProvider(t, service, email, pb.IDP_Google)
			assert.Equal(t, 3, edb.count(email))
		})
	}

	t.Run("not_admitted", func(t *testing.T) {
		email := emailAt(domain)
		edb.fail(errDb, nil)
		requireUnavailable(t, service, email, errDb)

		// the DB is back: the refusal of an address nobody admitted is
		// remembered, the DB is not asked again
		edb.fail(nil, nil)
		for range 3 {
			requireRestricted(t, service, email)
		}
		assert.Equal(t, 2, edb.count(email))
	})

	t.Run("allowed_domain", func(t *testing.T) {
		// an address the configuration admits needs no DB
		allowed := newDomain()
		allowDomains(t, allowed)
		mx.set(allowed, googleMX)
		email := emailAt(allowed)

		edb.fail(errDb, errDb)
		requireProvider(t, service, email, pb.IDP_Google)
		assert.Zero(t, edb.count(email))
	})

	t.Run("providers_handler", func(t *testing.T) {
		email := emailAt(domain)
		edb.fail(errDb, nil)

		body := strings.NewReader(`{"Email":"` + email + `"}`)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://"+apiHost+pb.PathForAuthProviders, body)
		r.Header.Set(header.ContentType, header.ApplicationJSON)
		service.AuthProvidersHandler()(w, r, nil)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		// the client learns nothing about the failure or the address
		assert.Equal(t, loginUnavailableJSON, w.Body.String())
	})

	t.Run("authorize", func(t *testing.T) {
		email := emailAt(domain)
		edb.fail(nil, errDb)

		w := httptest.NewRecorder()
		service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(url.Values{
			"idpuser.email": {email},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
		}), nil), nil)
		// not the "unsupported IDP" of an address nobody admitted
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.Equal(t, loginUnavailableJSON, w.Body.String())
	})

	t.Run("callback", func(t *testing.T) {
		// a state without a provider the service has: the callback asks for
		// the provider of the address
		email := emailAt(domain)
		st, err := service.Protect(t.Context(), &auth.State{
			Email:        email,
			RedirectURL:  consoleRedirect,
			ResponseMode: "query",
			ResponseType: pb.OAuthResponseTypeToken,
			IssuedAt:     time.Now().Unix(),
		})
		require.NoError(t, err)
		edb.fail(errDb, nil)

		cb := url.Values{
			"code":  {"code"},
			"state": {st},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://"+apiHost+pb.PathForAuthCallback+"?"+cb.Encode(), nil)
		service.CallbackHandler()(w, r, nil)
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		loc, err := url.Parse(w.Header().Get(header.Location))
		require.NoError(t, err)
		assert.Equal(t, url.Values{
			pb.OAuthParamError:            {pb.OAuthErrorTemporarilyUnavailable},
			pb.OAuthParamErrorDescription: {http.StatusText(http.StatusServiceUnavailable)},
		}, loc.Query())
	})

	t.Run("request_ended", func(t *testing.T) {
		// the DB read of a request that has ended fails with its context:
		// still unavailable and not remembered, with the gRPC code of the
		// context, which is not the one of a failure of the server
		edb.fail(nil, nil)
		email := emailAt(domain)
		inviteEmail(t, email)

		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()

		for i, tc := range []struct {
			ctx  context.Context
			code codes.Code
		}{
			{canceled, codes.Canceled},
			{expired, codes.DeadlineExceeded},
		} {
			_, err := service.GetProviders(tc.ctx, &pb.AuthProvidersRequest{Email: email})
			require.Error(t, err)
			assert.Equal(t, "unavailable: "+loginUnavailable, err.Error())
			assert.Equal(t, http.StatusServiceUnavailable, httperror.Status(err))
			assert.Equal(t, tc.code, httperror.GRPCCode(err))
			assert.Equal(t, i+1, edb.count(email))
		}
		requireProvider(t, service, email, pb.IDP_Google)
	})

	t.Run("too_long", func(t *testing.T) {
		// an address longer than the API takes is refused on every route
		// before the DB is asked or anything is remembered
		edb.fail(nil, nil)
		const tooLong = "bad_request: Email: maximum length is 160"
		at := "@" + domain
		long := strings.Repeat("a", 161-len(at)) + at
		for range 2 {
			_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: long})
			assert.EqualError(t, err, tooLong)
			assert.Equal(t, http.StatusBadRequest, httperror.Status(err))
		}

		body := strings.NewReader(`{"Email":"` + long + `"}`)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://"+apiHost+pb.PathForAuthProviders, body)
		r.Header.Set(header.ContentType, header.ApplicationJSON)
		service.AuthProvidersHandler()(w, r, nil)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.JSONEq(t, `{"code":"bad_request","message":"Email: maximum length is 160"}`, w.Body.String())

		w = httptest.NewRecorder()
		service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(url.Values{
			"idpuser.email": {long},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
		}), nil), nil)
		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Zero(t, edb.count(long))

		// the longest address the API takes is looked up
		longest := long[1:]
		requireRestricted(t, service, longest)
		assert.Equal(t, 1, edb.count(longest))
	})

	t.Run("address_the_db_refuses", func(t *testing.T) {
		// PostgreSQL fails a query for such a text and holds none, so no user
		// and no invitee has the address: it is the refusal of any other
		// address, without the DB, and not a failure a caller can repeat
		edb.fail(nil, nil)
		for _, local := range []string{"nul\x00", "utf8\xff"} {
			email := local + emailAt(domain)
			for range 2 {
				_, err := service.AuthProviderForEmail(t.Context(), email)
				require.Error(t, err, "%q", email)
				assert.Equal(t, http.StatusForbidden, httperror.Status(err), "%q", email)
				assert.Contains(t, err.Error(), restrictedLogin, "%q", email)
			}
			assert.Zero(t, edb.count(email), "%q", email)
		}
	})
}

// logCapture is the log output of a test, written by every goroutine
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

// lines returns the logged lines that have the text
func (c *logCapture) lines(text string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var res []string
	for line := range strings.SplitSeq(c.buf.String(), "\n") {
		if strings.Contains(line, text) {
			res = append(res, line)
		}
	}
	return res
}

// TestAuthProviderForEmail_FailureLogged checks the log of a login by email
// that is unavailable: a failure of the DB is logged once, as an error, by
// what answers the request, and the failed read of a request that has ended
// once, below that. It replaces the log formatter of the process: not
// parallel.
func TestAuthProviderForEmail_FailureLogged(t *testing.T) {
	capture := &logCapture{}
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(capture))
	t.Cleanup(func() { xlog.SetFormatter(prev) })

	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	edb := newEmailDb()
	service := shared.WithDb(edb)
	domain := newDomain()

	ended, cancel := context.WithCancel(t.Context())
	cancel()

	providers := func(ctx context.Context, email string) *httptest.ResponseRecorder {
		body := strings.NewReader(`{"Email":"` + email + `"}`)
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://"+apiHost+pb.PathForAuthProviders, body)
		r.Header.Set(header.ContentType, header.ApplicationJSON)
		service.AuthProvidersHandler()(w, r, nil)
		return w
	}
	authorize := func(ctx context.Context, email string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		service.AuthorizeHandler()(w, httptest.NewRequestWithContext(ctx, http.MethodGet, authorizeURL(url.Values{
			"idpuser.email": {email},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
		}), nil), nil)
		return w
	}
	callback := func(ctx context.Context, email string) *httptest.ResponseRecorder {
		st, err := service.Protect(t.Context(), &auth.State{
			Email:        email,
			RedirectURL:  consoleRedirect,
			ResponseMode: "query",
			ResponseType: pb.OAuthResponseTypeToken,
			IssuedAt:     time.Now().Unix(),
		})
		require.NoError(t, err)
		cb := url.Values{
			"code":  {"code"},
			"state": {st},
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+pb.PathForAuthCallback+"?"+cb.Encode(), nil)
		service.CallbackHandler()(w, r, nil)
		return w
	}

	tcs := []struct {
		name   string
		call   func(ctx context.Context, email string) *httptest.ResponseRecorder
		status int
		// reason is in the line of a request that has ended
		reason string
	}{
		{
			name:   "providers",
			call:   providers,
			status: http.StatusServiceUnavailable,
			reason: auth.ReasonRequestEnded,
		},
		{
			name:   "authorize",
			call:   authorize,
			status: http.StatusServiceUnavailable,
			reason: auth.ReasonRequestEnded,
		},
		{
			name:   "callback",
			call:   callback,
			status: http.StatusSeeOther,
			reason: "login_failed",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			// the DB fails: one line, an error, with the cause
			cause := "pq: connection refused " + testDb.NextID().String()
			edb.fail(errors.New(cause), nil)
			w := tc.call(t.Context(), emailAt(domain))
			require.Equal(t, tc.status, w.Code, w.Body.String())
			lines := capture.lines(cause)
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], levelError)

			// the request ended: one line, below an error
			cause = "context canceled " + testDb.NextID().String()
			edb.fail(errors.New(cause), nil)
			w = tc.call(ended, emailAt(domain))
			require.Equal(t, tc.status, w.Code, w.Body.String())
			lines = capture.lines(cause)
			require.Len(t, lines, 1)
			assert.Contains(t, lines[0], levelInfo)
			assert.Contains(t, lines[0], "reason="+tc.reason)
		})
	}

	// the service itself logs nothing: the gRPC server logs what it returns
	cause := "pq: connection refused " + testDb.NextID().String()
	edb.fail(errors.New(cause), nil)
	_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: emailAt(domain)})
	require.Error(t, err)
	assert.Empty(t, capture.lines(cause))
}

// TestAuthProviderForEmail_Admitted is an address that is refused, then
// admitted: the refusal does not outlive its reason. It registers a Google
// client with the shared service: not parallel.
func TestAuthProviderForEmail_Admitted(t *testing.T) {
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	mx := newMXStub()
	edb := newEmailDb()
	service := shared.WithMXLookup(mx.lookup).WithDb(edb)
	registerGoogle(t, shared)

	domain := newDomain()
	mx.set(domain, googleMX)

	t.Run("invited", func(t *testing.T) {
		email := emailAt(domain)
		for range 2 {
			requireRestricted(t, service, email)
		}
		assert.Equal(t, 1, edb.count(email))

		// the instance that creates the invitation is told, here with the
		// address as the inviter typed it
		inviteEmail(t, email)
		admitEmail(t, strings.ToUpper(email))
		requireProvider(t, service, email, pb.IDP_Google)
		assert.Equal(t, 2, edb.count(email))
	})

	t.Run("invited_on_another_instance", func(t *testing.T) {
		// an instance with a memory of its own, which nobody tells about the
		// invitation: its refusal lasts auth.RefusalTTL
		clock := &testClock{at: time.Now()}
		other := service.WithEmailMemory(clock.now)

		email := emailAt(domain)
		requireRestricted(t, other, email)
		inviteEmail(t, email)

		clock.add(auth.RefusalTTL - time.Second)
		requireRestricted(t, other, email)
		assert.Equal(t, 1, edb.count(email))

		clock.add(time.Second)
		requireProvider(t, other, email, pb.IDP_Google)
		assert.Equal(t, 2, edb.count(email))
	})

	t.Run("signed_up", func(t *testing.T) {
		// a login that names its provider makes the address a user
		email := emailAt(domain)
		deleteUserOnCleanup(t, email)
		requireRestricted(t, service, email)

		w := localLogin(t, service, url.Values{
			"idpuser.email": {"local+" + email},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
			"response_mode": {"query"},
		})
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		loc, err := url.Parse(w.Header().Get(header.Location))
		require.NoError(t, err)
		require.NotEmpty(t, loc.Query().Get(pb.OAuthResponseTypeToken), loc.String())

		requireProvider(t, service, email, pb.IDP_Google)
	})

	t.Run("invited_during_lookup", func(t *testing.T) {
		// logins that read the DB before the invitation and answer after it:
		// they are refused, and none leaves its refusal behind
		const logins = 4
		email := emailAt(domain)
		held, release := edb.hold()

		var wg sync.WaitGroup
		errs := make([]error, logins)
		for i := range logins {
			wg.Go(func() {
				_, errs[i] = service.GetProviders(context.Background(), &pb.AuthProvidersRequest{Email: email})
			})
		}
		for range logins {
			<-held
		}
		inviteEmail(t, email)
		service.EmailAdmitted(email)
		release()
		wg.Wait()

		for _, err := range errs {
			require.Error(t, err)
			assert.Contains(t, err.Error(), restrictedLogin)
		}
		requireProvider(t, service, email, pb.IDP_Google)
		assert.Equal(t, logins+1, edb.count(email))
	})

	t.Run("answered_late", func(t *testing.T) {
		// a login on an instance that nobody tells reads the DB, the address
		// is invited on another instance, and the login answers late: its
		// refusal ends RefusalTTL after it asked, not after it answered
		const late = 20 * time.Second
		clock := &testClock{at: time.Now()}
		other := service.WithEmailMemory(clock.now)
		email := emailAt(domain)
		held, release := edb.hold()

		done := make(chan error, 1)
		go func() {
			_, err := other.GetProviders(context.Background(), &pb.AuthProvidersRequest{Email: email})
			done <- err
		}()
		<-held
		inviteEmail(t, email)
		clock.add(late)
		release()
		err := <-done
		require.Error(t, err)
		assert.Contains(t, err.Error(), restrictedLogin)

		clock.add(auth.RefusalTTL - late - time.Second)
		requireRestricted(t, other, email)
		assert.Equal(t, 1, edb.count(email))
		clock.add(time.Second)
		requireProvider(t, other, email, pb.IDP_Google)

		// an answer that comes after that time is not remembered at all
		email = emailAt(domain)
		held, release = edb.hold()
		go func() {
			_, err := other.GetProviders(context.Background(), &pb.AuthProvidersRequest{Email: email})
			done <- err
		}()
		<-held
		inviteEmail(t, email)
		clock.add(auth.RefusalTTL)
		release()
		require.Error(t, <-done)
		requireProvider(t, other, email, pb.IDP_Google)
	})

	t.Run("signed_up_other_listener", func(t *testing.T) {
		// the first login of a user tells the auth services of the other
		// listeners of the process too
		listener := &admissions{}
		disco := discovery.New()
		require.NoError(t, disco.Register("other", listener))
		login := service.WithDiscovery(disco)

		email := emailAt(domain)
		deleteUserOnCleanup(t, email)
		requireRestricted(t, service, email)

		w := localLogin(t, login, url.Values{
			"idpuser.email": {"local+" + email},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
			"response_mode": {"query"},
		})
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		assert.Equal(t, []string{email}, listener.emails())
		// and the service of the login itself, which this discovery lacks
		requireProvider(t, service, email, pb.IDP_Google)
	})
}
