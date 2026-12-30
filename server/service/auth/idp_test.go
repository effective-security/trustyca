package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	// idpRedirect is the redirect URI of the client of the logins of idpStub
	idpRedirect = "https://localhost:38989/landing"
	// idpTokenPrefix starts the access tokens of idpStub, which no log has
	idpTokenPrefix = "idp-token-"
	// idpClientID is the ID of the client of idpStub; it and the secret of
	// the stub need no escaping
	idpClientID = "idp-client"

	// the paths of idpStub; nothing answers at idpMovedPath until a test
	// sets it
	idpTokenPath  = "/token"
	idpUserPath   = "/user"
	idpEmailsPath = "/user/emails"
	idpMovedPath  = "/moved"

	// idpShortLimit is the time limit of the calls to an identity provider
	// of a test whose provider does not answer, and idpRequestLimit the
	// deadline of the request of that test, which is not reached when the
	// calls have their limit
	idpShortLimit   = 50 * time.Millisecond
	idpRequestLimit = 100 * idpShortLimit

	exchangeRefused     = "authorization failed: unable to exchange token"
	exchangeUnavailable = "unable to exchange token"
	noVerifiedEmail     = "no verified email address: verify an email address in your GitHub account settings, then sign in again"
)

// idpStub is a stand-in of GitHub as an identity provider: its token endpoint,
// its user and the addresses of the user, which is where the address of a
// login comes from, since the user has none in public. It signs in the address
// sent as the authorization code. A test replaces the answer of a path.
type idpStub struct {
	srv *httptest.Server
	// secret is the secret of the client of the stub
	secret string

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
}

// newIdpStub starts the stub on the loopback address, closed when the test
// ends
func newIdpStub(t *testing.T) *idpStub {
	t.Helper()
	stub := &idpStub{
		secret:   "idp-secret-" + certutil.RandomString(16),
		handlers: map[string]http.HandlerFunc{},
	}
	answers := map[string]http.HandlerFunc{
		idpTokenPath: func(w http.ResponseWriter, r *http.Request) {
			writeIdpJSON(w, map[string]any{
				"access_token": idpTokenPrefix + r.FormValue("code"),
				"token_type":   "bearer",
				"expires_in":   3600,
			})
		},
		idpUserPath: func(w http.ResponseWriter, r *http.Request) {
			login, _, _ := strings.Cut(idpEmail(r), "@")
			writeIdpJSON(w, map[string]any{
				"id":    int64(35234523453),
				"login": "github-" + login,
				"email": nil,
				"name":  "Idp User",
			})
		},
		idpEmailsPath: func(w http.ResponseWriter, r *http.Request) {
			writeIdpJSON(w, []map[string]any{{
				"email":    idpEmail(r),
				"primary":  true,
				"verified": true,
			}})
		},
	}
	answers[idpMovedPath] = http.NotFound
	mux := http.NewServeMux()
	for path, answer := range answers {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			stub.mu.Lock()
			replaced := stub.handlers[path]
			stub.mu.Unlock()
			if replaced != nil {
				replaced(w, r)
				return
			}
			answer(w, r)
		})
	}
	stub.srv = httptest.NewServer(mux)
	t.Cleanup(stub.srv.Close)
	return stub
}

// idpEmail returns the address that the access token of the request signs in
func idpEmail(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get(header.Authorization), "Bearer "+idpTokenPrefix)
}

func writeIdpJSON(w http.ResponseWriter, v any) {
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	_ = json.NewEncoder(w).Encode(v)
}

// answer replaces the answer of a path, until the stub works again
func (s *idpStub) answer(path string, handler http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[path] = handler
}

// works makes every path answer as a provider that works
func (s *idpStub) works() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.handlers)
}

// service returns a copy of the shared service whose GitHub client is the one
// of the stub, with the token endpoint at tokenURL: the shared service keeps
// its providers and its BaseURL
func (s *idpStub) service(t *testing.T, tokenURL string) *auth.Service {
	t.Helper()
	return s.serviceAt(t, tokenURL, s.srv.URL+idpUserPath)
}

// serviceAt is service with the URL of the user as the configuration of the
// client has it
func (s *idpStub) serviceAt(t *testing.T, tokenURL, userURL string) *auth.Service {
	t.Helper()
	providers, err := oauth2client.NewProvider(&oauth2client.Config{
		Clients: []*oauth2client.ClientConfig{{
			ProviderID:   strings.ToLower(pb.IDP_Github.String()),
			ClientID:     idpClientID,
			ClientSecret: s.secret,
			Scopes:       []string{"user:email"},
			ResponseType: pb.OAuthResponseTypeCode,
			AuthURL:      s.srv.URL + "/authorize",
			TokenURL:     tokenURL,
			UserinfoURL:  userURL,
		}},
	})
	require.NoError(t, err)
	service := testServer.Service(auth.ServiceName).(*auth.Service).WithOAuthProvider(providers)
	// the user info and the addresses are asked at BaseURL
	service.BaseURL, err = url.Parse(s.srv.URL)
	require.NoError(t, err)
	return service
}

// idpAnswer returns a handler that answers the status and the body as JSON
func idpAnswer(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// idpHangUp is a handler that closes the connection without an answer
func idpHangUp(w http.ResponseWriter, _ *http.Request) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// idpCallback sends the callback of a login with GitHub and the code, and
// returns the parameters of the redirect to the client
func idpCallback(ctx context.Context, t *testing.T, service *auth.Service, code string) url.Values {
	t.Helper()
	st, err := service.Protect(t.Context(), &auth.State{
		ResponseType: pb.OAuthResponseTypeToken,
		ResponseMode: "query",
		RedirectURL:  idpRedirect,
		Provider:     pb.IDP_Github,
		IssuedAt:     time.Now().Unix(),
	})
	require.NoError(t, err)
	params := url.Values{
		"code":  {code},
		"state": {st},
	}
	w := httptest.NewRecorder()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, pb.PathForAuthCallback+"?"+params.Encode(), nil)
	require.NoError(t, err)
	service.CallbackHandler()(w, r, nil)

	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	assert.Equal(t, idpRedirect, loc.Scheme+"://"+loc.Host+loc.Path)
	return loc.Query()
}

// idpError returns the parameters of the redirect of a login that failed
func idpError(code, description string) url.Values {
	return url.Values{
		pb.OAuthParamError:            {code},
		pb.OAuthParamErrorDescription: {description},
	}
}

// Test_CallbackHandler_IdentityProvider checks what the client of a login is
// told when the identity provider refuses, fails or does not answer, in each
// of its calls: the exchange of the code, the user, and the addresses of a
// GitHub user. Only an answer of the provider refuses the login
// (access_denied); a provider that does not answer is temporarily_unavailable,
// and nobody is signed in either way.
func Test_CallbackHandler_IdentityProvider(t *testing.T) {
	t.Parallel()
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)

	client := service.OAuthProvider().ClientForProvider(strings.ToLower(pb.IDP_Github.String())).Config()
	token := &oauth2.Token{AccessToken: idpTokenPrefix + newEmail()}

	refused := idpError(pb.OAuthErrorAccessDenied, exchangeRefused)
	unavailable := idpError(pb.OAuthErrorTemporarilyUnavailable, http.StatusText(http.StatusServiceUnavailable))
	unverified := idpError(pb.OAuthErrorAccessDenied, noVerifiedEmail)

	tcs := []struct {
		name    string
		path    string
		handler http.HandlerFunc
		exp     url.Values
	}{
		// the provider refuses the code
		{"code_refused", idpTokenPath, idpAnswer(http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Bad Request"}`), refused},
		{"code_refused_with_http_200", idpTokenPath, idpAnswer(http.StatusOK, `{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}`), refused},
		// the token endpoint fails, or answers what is no token
		{"token_http_500", idpTokenPath, idpAnswer(http.StatusInternalServerError, `{"message":"try later"}`), unavailable},
		{"token_http_503", idpTokenPath, idpAnswer(http.StatusServiceUnavailable, ""), unavailable},
		{"token_http_429", idpTokenPath, idpAnswer(http.StatusTooManyRequests, `{"error":"slow_down"}`), unavailable},
		{"token_not_json", idpTokenPath, idpAnswer(http.StatusOK, "<html></html>"), unavailable},
		{"token_past_its_time", idpTokenPath, idpAnswer(http.StatusOK, `{"access_token":"at","token_type":"bearer","expires_in":-60}`), unavailable},
		{"token_connection_closed", idpTokenPath, idpHangUp, unavailable},
		// the user
		{"user_http_500", idpUserPath, idpAnswer(http.StatusInternalServerError, `{"message":"try later"}`), unavailable},
		{"user_connection_closed", idpUserPath, idpHangUp, unavailable},
		// the addresses of the user: a call that fails says nothing of them
		{"emails_http_500", idpEmailsPath, idpAnswer(http.StatusInternalServerError, `{"message":"try later"}`), unavailable},
		{"emails_http_404", idpEmailsPath, idpAnswer(http.StatusNotFound, `{"message":"Not Found"}`), unavailable},
		{"emails_not_json", idpEmailsPath, idpAnswer(http.StatusOK, "<html></html>"), unavailable},
		{"emails_connection_closed", idpEmailsPath, idpHangUp, unavailable},
		// GitHub answered: the user has no address that is verified
		{"emails_none", idpEmailsPath, idpAnswer(http.StatusOK, `[]`), unverified},
		{"emails_none_verified", idpEmailsPath, idpAnswer(http.StatusOK, `[{"email":"person@example.com","primary":true,"verified":false}]`), unverified},
		{"emails_no_reply_only", idpEmailsPath, idpAnswer(http.StatusOK, `[{"email":"1+person@users.noreply.github.com","primary":true,"verified":true}]`), unverified},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			stub.works()
			stub.answer(tc.path, tc.handler)
			email := newEmail()
			assert.Equal(t, tc.exp, idpCallback(t.Context(), t, service, email))
			_, err := testDb.GetUserByEmail(t.Context(), email)
			assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
		})
	}

	// the auth style of the configuration reaches the exchange: one that fails
	// is sent once, and a refusal of the client is a failure of the server
	t.Run("client_refused_with_auth_style", func(t *testing.T) {
		stub.works()
		var requests atomic.Int32
		stub.answer(idpTokenPath, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			_, _, inHeader := r.BasicAuth()
			assert.False(t, inHeader)
			assert.Equal(t, stub.secret, r.PostFormValue("client_secret"))
			idpAnswer(http.StatusUnauthorized, `{"error":"invalid_client"}`)(w, r)
		})
		styled := *client
		styled.AuthStyle = oauth2client.AuthStyleParams
		providers, err := oauth2client.NewProvider(&oauth2client.Config{
			Clients: []*oauth2client.ClientConfig{&styled},
		})
		require.NoError(t, err)
		email := newEmail()
		assert.Equal(t,
			idpError(pb.OAuthErrorServerError, http.StatusText(http.StatusInternalServerError)),
			idpCallback(t.Context(), t, service.WithOAuthProvider(providers), email))
		assert.Equal(t, int32(1), requests.Load(), "the code is sent once")
		_, err = testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
	})

	t.Run("token_no_listener", func(t *testing.T) {
		stub.works()
		down := stub.service(t, "http://"+testutils.ClosedAddr(t)+idpTokenPath)
		email := newEmail()
		assert.Equal(t, unavailable, idpCallback(t.Context(), t, down, email))
		_, err := testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
	})

	// a token endpoint that does not answer: the exchange ends at the time
	// limit of the client of the service, for a request that is still there
	t.Run("token_time_limit", func(t *testing.T) {
		stub.works()
		stub.answer(idpTokenPath, func(_ http.ResponseWriter, r *http.Request) {
			// the server sees that the client left once the body is read
			_ = r.ParseForm()
			select {
			case <-r.Context().Done():
			case <-time.After(callTimeout):
			}
		})
		ctx, cancel := context.WithTimeout(t.Context(), idpRequestLimit)
		defer cancel()
		email := newEmail()
		assert.Equal(t, unavailable, idpCallback(ctx, t, service.WithIdpTimeout(idpShortLimit), email))
		assert.NoError(t, ctx.Err(), "the request is still there")
		_, err := testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
	})

	// a token endpoint that redirects is not followed: it has not answered
	t.Run("token_redirect", func(t *testing.T) {
		stub.works()
		var followed atomic.Int32
		// the body of the redirect has an OAuth error, which refuses nothing
		stub.answer(idpTokenPath, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(header.Location, idpMovedPath)
			w.Header().Set(header.ContentType, header.ApplicationJSON)
			w.WriteHeader(http.StatusTemporaryRedirect)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":             "invalid_grant",
				"error_description": "the code is not valid",
			})
		})
		stub.answer(idpMovedPath, func(w http.ResponseWriter, r *http.Request) {
			followed.Add(1)
			writeIdpJSON(w, map[string]any{
				"access_token": idpTokenPrefix + r.FormValue("code"),
				"token_type":   "bearer",
				"expires_in":   3600,
			})
		})
		email := newEmail()
		assert.Equal(t, unavailable, idpCallback(t.Context(), t, service, email))
		assert.Zero(t, followed.Load())
		_, err := testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
	})

	// a request that ended is told so, if anybody is still there
	t.Run("request_ended", func(t *testing.T) {
		stub.works()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		email := newEmail()
		assert.Equal(t,
			idpError(pb.OAuthErrorTemporarilyUnavailable, exchangeUnavailable),
			idpCallback(ctx, t, service, email))
		_, err := testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "nobody is signed in: %v", err)
	})

	// a call for the user or for the addresses that fails because the request
	// ended is answered as such
	t.Run("user_request_ended", func(t *testing.T) {
		stub.works()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, _, err := service.GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
		requireRequestEnded(t, err, "unable to get user info")
	})
	t.Run("emails_request_ended", func(t *testing.T) {
		stub.works()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stub.answer(idpEmailsPath, func(_ http.ResponseWriter, r *http.Request) {
			cancel()
			select {
			case <-r.Context().Done():
			case <-time.After(callTimeout):
			}
		})
		_, _, err := service.GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
		requireRequestEnded(t, err, "unable to get user emails")
	})

	// the provider works again: the user who tries again signs in, with the
	// verified address of the account
	t.Run("signed_in", func(t *testing.T) {
		stub.works()
		email := newEmail()
		deleteUserOnCleanup(t, email)
		res := idpCallback(t.Context(), t, service, email)
		assert.Empty(t, res.Get(pb.OAuthParamError), res.Get(pb.OAuthParamErrorDescription))
		assert.NotEmpty(t, res.Get(pb.OAuthResponseTypeToken))
		requireUser(t, email)
	})
}

// Test_CallbackHandler_IdentityProviderLogged checks the log of a login whose
// identity provider does not answer: one error with the cause, by what answers
// the request. A code that the provider refuses is a warning, and a request
// that ended is neither. No line has the code, the secret of the client or the
// token of the provider, at the most verbose level. It replaces the log
// formatter: not parallel.
func Test_CallbackHandler_IdentityProviderLogged(t *testing.T) {
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)
	closedAddr := testutils.ClosedAddr(t)
	down := stub.service(t, "http://"+closedAddr+idpTokenPath)
	unavailable := idpError(pb.OAuthErrorTemporarilyUnavailable, http.StatusText(http.StatusServiceUnavailable))

	logEverything(t)
	capture := captureLog(t)
	newCode := func() string {
		return "code-" + certutil.RandomString(24)
	}
	var codes []string
	// basic is the Basic authorization of the client of the stub
	basic := base64.StdEncoding.EncodeToString([]byte(idpClientID + ":" + stub.secret))
	// requireNoSecret checks every line so far
	requireNoSecret := func() {
		t.Helper()
		for _, code := range codes {
			assert.Empty(t, capture.lines(code))
		}
		assert.Empty(t, capture.lines(stub.secret))
		assert.Empty(t, capture.lines(basic))
		assert.Empty(t, capture.lines(idpTokenPrefix))
	}

	// the token endpoint is not there
	code := newCode()
	codes = append(codes, code)
	assert.Equal(t, unavailable, idpCallback(t.Context(), t, down, code))
	failed := capture.lines(levelError)
	require.Len(t, failed, 1)
	assert.Contains(t, failed[0], "login_failed")
	assert.Contains(t, failed[0], pb.OAuthErrorTemporarilyUnavailable)
	assert.Contains(t, failed[0], exchangeUnavailable)
	assert.Contains(t, failed[0], closedAddr)
	assert.Contains(t, failed[0], "connection refused")
	assert.Empty(t, capture.lines(levelWarning))
	requireNoSecret()

	// it fails, with a body that has what no log should
	code = newCode()
	codes = append(codes, code)
	stub.answer(idpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		idpAnswer(http.StatusBadGateway, `{"access_token":"`+idpTokenPrefix+`x","code":"`+r.FormValue("code")+`","secret":"`+stub.secret+`"}`)(w, r)
	})
	assert.Equal(t, unavailable, idpCallback(t.Context(), t, service, code))
	failed = capture.lines(levelError)
	require.Len(t, failed, 2)
	assert.Contains(t, failed[1], "answered HTTP 502")
	assert.Empty(t, capture.lines(levelWarning))
	requireNoSecret()

	// it refuses the code, and repeats the secrets of the request
	code = newCode()
	codes = append(codes, code)
	stub.answer(idpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		writeIdpJSON(w, map[string]any{
			"error":             "invalid_grant",
			"error_description": "code " + r.FormValue("code") + " of the client with " + stub.secret,
		})
	})
	assert.Equal(t,
		idpError(pb.OAuthErrorAccessDenied, exchangeRefused),
		idpCallback(t.Context(), t, service, code))
	assert.Len(t, capture.lines(levelError), 2)
	refused := capture.lines(levelWarning)
	require.Len(t, refused, 1)
	assert.Contains(t, refused[0], "login_failed")
	assert.Contains(t, refused[0], "answered HTTP 200, content type application/json, ")
	assert.Contains(t, refused[0], " bytes: OAuth error invalid_grant")
	assert.NotContains(t, refused[0], "of the client with")
	requireNoSecret()

	// the addresses of the user are not returned
	stub.works()
	stub.answer(idpEmailsPath, idpAnswer(http.StatusInternalServerError, `{"message":"try later"}`))
	assert.Equal(t, unavailable, idpCallback(t.Context(), t, service, newEmail()))
	failed = capture.lines(levelError)
	require.Len(t, failed, 3)
	assert.Contains(t, failed[2], "unable to get user emails")
	assert.Contains(t, failed[2], "user emails endpoint "+stub.srv.URL+idpEmailsPath+
		" answered HTTP 500, content type application/json, 23 bytes: the status is not 200")
	assert.NotContains(t, failed[2], "try later")
	assert.Len(t, capture.lines(levelWarning), 1)
	requireNoSecret()

	// the request ended: no failure of the server or of the provider
	stub.works()
	code = newCode()
	codes = append(codes, code)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.Equal(t,
		idpError(pb.OAuthErrorTemporarilyUnavailable, exchangeUnavailable),
		idpCallback(ctx, t, service, code))
	assert.Len(t, capture.lines(levelError), 3)
	assert.Len(t, capture.lines(levelWarning), 1)
	ended := capture.lines(exchangeUnavailable + ": ")
	require.NotEmpty(t, ended)
	assert.Contains(t, ended[len(ended)-1], levelInfo)
	assert.Contains(t, ended[len(ended)-1], "did not answer: canceled")
	requireNoSecret()

	// the token endpoint redirects to a URL that has the code and the secret
	// of the client, which need escaping: not followed, and one error
	stub.works()
	code = "4/0A b+c=&" + newCode()
	codes = append(codes, code, url.QueryEscape(code), url.PathEscape(code))
	stub.answer(idpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		http.Redirect(w, r, idpMovedPath+"/"+url.PathEscape(r.PostForm.Get("code"))+"?"+r.PostForm.Encode(),
			http.StatusTemporaryRedirect)
	})
	assert.Equal(t, unavailable, idpCallback(t.Context(), t, service, code))
	failed = capture.lines(levelError)
	require.Len(t, failed, 4)
	assert.Contains(t, failed[3], "answered HTTP 307")
	assert.Len(t, capture.lines(levelWarning), 1)
	requireNoSecret()

	// it repeats the request in its refusal, as it got it
	code = "4/0A b+c=&" + newCode()
	codes = append(codes, code, url.QueryEscape(code), url.PathEscape(code))
	var authorization atomic.Value
	stub.answer(idpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if value := r.Header.Get(header.Authorization); value != "" {
			authorization.Store(value)
		}
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": fmt.Sprintf("%v %s", authorization.Load(), r.PostForm.Encode()),
		})
	})
	assert.Equal(t,
		idpError(pb.OAuthErrorAccessDenied, exchangeRefused),
		idpCallback(t.Context(), t, service, code))
	assert.Len(t, capture.lines(levelError), 4)
	refused = capture.lines(levelWarning)
	require.Len(t, refused, 2)
	assert.Contains(t, refused[1], " bytes: OAuth error invalid_grant")
	assert.NotContains(t, refused[1], "Basic")
	assert.NotContains(t, refused[1], "grant_type")
	requireNoSecret()

	// a login that works leaves no token of the provider in the log
	stub.works()
	email := newEmail()
	deleteUserOnCleanup(t, email)
	res := idpCallback(t.Context(), t, service, email)
	assert.NotEmpty(t, res.Get(pb.OAuthResponseTypeToken), res.Get(pb.OAuthParamErrorDescription))
	assert.Len(t, capture.lines(levelError), 4)
	requireNoSecret()
}
