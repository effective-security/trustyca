package auth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// apiHost is the wfe under the dev cookie domain, the host the console
	// in cookie mode starts its login on
	apiHost = "api.local.trustyca.io:8880"
	// consoleRedirect is the landing page of the console, in
	// auth.allowed_redirect_domains of the dev configuration
	consoleRedirect = "https://app.local.trustyca.io:4200/auth/authenticated"
)

// authorizeURL returns the authorize URL on apiHost with the parameters
func authorizeURL(params url.Values) string {
	return "https://" + apiHost + pb.PathForAuthorize + "?" + params.Encode()
}

// localLogin runs the login of the local provider through the authorize
// and callback handlers, as a browser follows the redirects, and returns
// the response of the callback
func localLogin(t *testing.T, service *auth.Service, params url.Values) *httptest.ResponseRecorder {
	t.Helper()

	w := httptest.NewRecorder()
	service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(params), nil), nil)
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())

	// the local provider has no IdP: the authorize end-point sends the
	// browser to the callback on the host it was called on
	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	assert.Equal(t, "https", loc.Scheme)
	assert.Equal(t, apiHost, loc.Host)
	assert.Equal(t, pb.PathForAuthCallback, loc.Path)
	assert.Equal(t, "local", loc.Query().Get("code"))
	require.NotEmpty(t, loc.Query().Get("state"))

	w = httptest.NewRecorder()
	service.CallbackHandler()(w, httptest.NewRequest(http.MethodGet, loc.String(), nil), nil)
	return w
}

// parseClaims verifies the token the service signed and returns its claims
func parseClaims(t *testing.T, service *auth.Service, token string) jwt.MapClaims {
	t.Helper()
	claims, err := service.JwtParser.ParseToken(t.Context(), token, &jwt.VerifyConfig{})
	require.NoError(t, err)
	return claims
}

func TestRequireInvitations(t *testing.T) {
	service := testServer.Service(auth.ServiceName).(*auth.Service)
	old := testCfg.Auth.RequireInvitations
	t.Cleanup(func() { testCfg.Auth.RequireInvitations = old })
	login := func(email string) url.Values {
		t.Helper()
		w := localLogin(t, service, url.Values{
			"idpuser.email": {"local+" + email},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
			"response_mode": {"query"},
		})
		require.Equal(t, http.StatusSeeOther, w.Code)
		loc, err := url.Parse(w.Header().Get(header.Location))
		require.NoError(t, err)
		return loc.Query()
	}

	email := newEmail()
	deleteUserOnCleanup(t, email)
	testCfg.Auth.RequireInvitations = true
	denied := url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorAccessDenied},
		pb.OAuthParamErrorDescription: {"you are not invited to any org"},
	}
	assert.Equal(t, denied, login(email))
	_, err := testDb.GetUserByEmail(t.Context(), email)
	require.True(t, xdb.IsNotFoundError(err), "%v", err)

	testCfg.Auth.RequireInvitations = false
	require.NotEmpty(t, login(email).Get(pb.OAuthResponseTypeToken))
	testCfg.Auth.RequireInvitations = true
	assert.Equal(t, denied, login(email))

	owner, org := newOwnerOrg(t)
	project := newProject(t, org.ID)
	_, err = testDb.CreateInvite(t.Context(), &model.Invite{
		OrgID:     org.ID,
		ProjectID: project.ID,
		InviterID: owner.ID,
		Email:     email,
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)
	// The first login accepts the project invitation, the next uses the grant.
	for range 2 {
		claims := parseClaims(t, service, login(email).Get(pb.OAuthResponseTypeToken))
		assert.Equal(t, org.ID.String(), claims.String(authctx.ClaimOrg))
	}
}

// Test_AuthorizeHandler_RedirectHost drives the check of the redirect URI
// through the handlers: a host of auth.allowed_redirect_domains is accepted in
// any case, and the browser lands on it with the case the client wrote; another
// host is refused before anything is redirected
func Test_AuthorizeHandler_RedirectHost(t *testing.T) {
	t.Parallel()
	service := testServer.Service(auth.ServiceName).(*auth.Service)

	t.Run("accepted", func(t *testing.T) {
		const redirect = "https://App.Local.TrustyCA.io:4200/auth/authenticated"
		email := newEmail()
		deleteUserOnCleanup(t, email)

		w := localLogin(t, service, url.Values{
			"idpuser.email": {"local+" + email},
			"redirect_uri":  {redirect},
			"response_type": {pb.OAuthResponseTypeCode},
			"response_mode": {"query"},
		})
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
		target, _, _ := strings.Cut(w.Header().Get(header.Location), "?")
		assert.Equal(t, redirect, target)
	})

	for _, tc := range []struct {
		name     string
		redirect string
	}{
		{"other_host", "https://App.Local.TrustyCA.io.evil.example/auth/authenticated"},
		{"user_is_host", "https://app.local.trustyca.io@evil.example/auth/authenticated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, authorizeURL(url.Values{
				"provider":     {"local"},
				"redirect_uri": {tc.redirect},
			}), nil)
			service.AuthorizeHandler()(w, r, nil)
			assert.Equal(t, http.StatusForbidden, w.Code)
			assert.Equal(t, `{"code":"forbidden","message":"redirect_url not_allowed"}`, w.Body.String())
			assert.Empty(t, w.Header().Get(header.Location))
		})
	}
}

func Test_LocalProvider_Providers(t *testing.T) {
	t.Parallel()
	service := testServer.Service(auth.ServiceName).(*auth.Service)

	// the prefix selects the local provider, without an invitation
	res, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: "local+" + newEmail()})
	require.NoError(t, err)
	assert.Equal(t, []string{"local"}, res.ProviderNames)
	assert.Equal(t, []pb.IDP_Enum{pb.IDP_Local}, res.Providers)
}

func Test_LocalProvider_Token(t *testing.T) {
	t.Parallel()
	service := testServer.Service(auth.ServiceName).(*auth.Service)

	email := newEmail()
	deleteUserOnCleanup(t, email)

	params := url.Values{
		"idpuser.email": {"local+" + email},
		"redirect_uri":  {consoleRedirect},
		"response_type": {pb.OAuthResponseTypeToken},
		"response_mode": {"query"},
	}
	w := localLogin(t, service, params)
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())

	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	assert.Equal(t, consoleRedirect, loc.Scheme+"://"+loc.Host+loc.Path)
	token := loc.Query().Get(pb.OAuthResponseTypeToken)
	require.NotEmpty(t, token)

	// the address is signed in without the prefix
	claims := parseClaims(t, service, token)
	assert.NotContains(t, claims, authctx.ClaimOrg)
	assert.Equal(t, email, claims.String("email"))
	assert.Equal(t, strings.TrimSuffix(email, "@example.com"), claims.String("name"))
	// the claim holds the name of the provider
	assert.Equal(t, pb.IDP_Local.String(), claims.String("provider"))
	subject := claims.String("sub")
	require.NotEmpty(t, subject)

	user, err := testDb.GetUserByEmail(t.Context(), email)
	require.NoError(t, err)
	assert.Equal(t, user.ID.String(), subject)

	// a second login of the address is the same user, still without an org
	w = localLogin(t, service, params)
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err = url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	again := parseClaims(t, service, loc.Query().Get(pb.OAuthResponseTypeToken))
	assert.Equal(t, subject, again.String("sub"))
	assert.NotContains(t, again, authctx.ClaimOrg)
}

// Test_LocalProvider_Code is the login of the CLI: the callback answers a
// one-time code, which is exchanged once, with the verifier of its
// challenge, for the token. The code is kept in the cache of the
// deployment: Redis, or the memory of a single process.
func Test_LocalProvider_Code(t *testing.T) {
	t.Parallel()
	configured := testServer.Service(auth.ServiceName).(*auth.Service)

	tcs := []struct {
		name    string
		service *auth.Service
	}{
		{"configured", configured},
		{"memory", configured.WithCache(cache.NewMemoryProvider("otc-test"))},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			email := newEmail()
			deleteUserOnCleanup(t, email)

			const verifier = "a-verifier-of-the-cli-that-only-it-knows"
			params := url.Values{
				"idpuser.email":         {"local+" + email},
				"redirect_uri":          {consoleRedirect},
				"response_type":         {pb.OAuthResponseTypeCode},
				"response_mode":         {"query"},
				"code_challenge":        {certutil.SHA256Base64([]byte(verifier))},
				"code_challenge_method": {"S256"},
			}
			// login returns the code of a new login
			login := func() string {
				w := localLogin(t, tc.service, params)
				require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
				loc, err := url.Parse(w.Header().Get(header.Location))
				require.NoError(t, err)
				assert.Empty(t, loc.Query().Get(pb.OAuthResponseTypeToken), "the token is not in the redirect")
				code := loc.Query().Get(pb.OAuthResponseTypeCode)
				require.NotEmpty(t, code)
				return code
			}

			code := login()
			token, err := tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{
				Code:     code,
				Verifier: verifier,
			})
			require.NoError(t, err)
			claims := parseClaims(t, tc.service, token.AccessToken)
			assert.NotContains(t, claims, authctx.ClaimOrg)
			assert.Equal(t, email, claims.String("email"))
			assert.NotZero(t, token.ExpiresIn)

			// a code is used once
			_, err = tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{
				Code:     code,
				Verifier: verifier,
			})
			assert.EqualError(t, err, "forbidden: invalid otc")

			// another verifier gets nothing, and the code is spent
			code = login()
			_, err = tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{
				Code:     code,
				Verifier: "another-verifier",
			})
			assert.EqualError(t, err, "forbidden: invalid code verifier")
			_, err = tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{
				Code:     code,
				Verifier: verifier,
			})
			assert.EqualError(t, err, "forbidden: invalid otc")

			_, err = tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{Code: code})
			assert.EqualError(t, err, "forbidden: invalid code or verifier")
			_, err = tc.service.ExchangeCode(t.Context(), &pb.ExchangeCodeRequest{
				Code:     "not-a-code",
				Verifier: verifier,
			})
			assert.EqualError(t, err, "forbidden: invalid otc")
		})
	}
}

func Test_LocalProvider_Cookie(t *testing.T) {
	t.Parallel()
	service := testServer.Service(auth.ServiceName).(*auth.Service)

	email := newEmail()
	deleteUserOnCleanup(t, email)

	w := localLogin(t, service, url.Values{
		"idpuser.email": {"local+" + email},
		"redirect_uri":  {consoleRedirect},
		"response_type": {pb.OAuthResponseTypeCookie},
		"response_mode": {"query"},
		"remember_me":   {"true"},
	})
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())

	// the console learns the name of the CSRF cookie, never the token
	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	q := loc.Query()
	assert.Equal(t, "true", q.Get("cookie_set"))
	assert.Equal(t, testCookies.CSRF, q.Get("csrf"))
	assert.NotEmpty(t, q.Get("expires_in"))
	assert.False(t, q.Has(pb.OAuthResponseTypeToken))
	assert.False(t, q.Has(pb.OAuthResponseTypeCode))

	cookies := responseCookies(w)
	authCookie := cookies[testCookies.Auth]
	require.NotNil(t, authCookie)
	requireAuthCookie(t, authCookie)
	// remember_me keeps the cookie until the token expires
	assert.Positive(t, authCookie.MaxAge)

	csrf := cookies[testCookies.CSRF]
	require.NotNil(t, csrf)
	requireCSRFCookie(t, csrf)
	assert.Equal(t, authCookie.MaxAge, csrf.MaxAge)

	claims := parseClaims(t, service, authCookie.Value)
	assert.NotContains(t, claims, authctx.ClaimOrg)
	assert.Equal(t, email, claims.String("email"))
	assert.NotContains(t, claims, authctx.ClaimOrgRole)
	assert.NotContains(t, claims, authctx.ClaimOrgRoleSource)
}

func Test_LocalProvider_NotLocal(t *testing.T) {
	// changes the environment of the shared configuration: not parallel
	service := testServer.Service(auth.ServiceName).(*auth.Service)
	ctx := t.Context()

	// a state the authorize end-point of a local instance issued
	st, err := service.Protect(ctx, &auth.State{
		Provider:     pb.IDP_Local,
		Email:        newEmail(),
		RedirectURL:  consoleRedirect,
		ResponseMode: "query",
		ResponseType: pb.OAuthResponseTypeToken,
		IssuedAt:     time.Now().Unix(),
	})
	require.NoError(t, err)

	env := testCfg.Service.Environment
	testCfg.Service.Environment = config.EnvironmentDev
	t.Cleanup(func() { testCfg.Service.Environment = env })

	// the prefix is an ordinary address, of a user nobody invited
	_, err = service.GetProviders(ctx, &pb.AuthProvidersRequest{Email: "local+" + newEmail()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), restrictedLogin)

	for _, tc := range []struct {
		params url.Values
		status int
		body   string
	}{
		{
			params: url.Values{"provider": {"local"}},
			status: http.StatusBadRequest,
			body:   unsupportedIDPJSON,
		},
		{
			// an address that is refused, as GetProviders answers it
			params: url.Values{"idpuser.email": {"local+" + newEmail()}},
			status: http.StatusForbidden,
			body:   loginRefusedJSON,
		},
	} {
		tc.params.Set("redirect_uri", consoleRedirect)
		w := httptest.NewRecorder()
		service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(tc.params), nil), nil)
		assert.Equal(t, tc.status, w.Code, tc.params.Encode())
		assert.Equal(t, tc.body, w.Body.String(), tc.params.Encode())
	}

	cb := url.Values{
		"code":  {"local"},
		"state": {st},
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://"+apiHost+pb.PathForAuthCallback+"?"+cb.Encode(), nil)
	service.CallbackHandler()(w, r, nil)
	// the state names the client: the refusal lands on its redirect URI
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	loc, err := url.Parse(w.Header().Get(header.Location))
	require.NoError(t, err)
	assert.Equal(t, consoleRedirect, loc.Scheme+"://"+loc.Host+loc.Path)
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorInvalidRequest},
		pb.OAuthParamErrorDescription: {"unsupported provider: Local"},
	}, loc.Query())
}
