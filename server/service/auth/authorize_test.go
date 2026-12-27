package auth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_AuthorizeHandler_Provider pins the provider an authorize request
// selects, and the whole answer of one that selects none: by the name in the
// request, else by the address. For a request with the address alone it pins
// the answer of AuthProvidersHandler for the same address next to it. It
// changes auth.allowed_domains: not parallel.
func Test_AuthorizeHandler_Provider(t *testing.T) {
	const (
		githubAuthURL = "https://github.test/login/oauth/authorize"
		localAuthURL  = "https://" + apiHost + pb.PathForAuthCallback
		// anyDomain is a client that lists no domain
		anyDomain = ""

		restrictedJSON = `{"code":"forbidden","message":"` + restrictedLogin + `. Please contact support@tbilicode.com"}`
		tooLongJSON    = `{"code":"bad_request","message":"Email: maximum length is 160"}`
		noGitlabJSON   = `{"code":"invalid_request","message":"unsupported provider: Gitlab"}`
	)

	mx := newMXStub()
	googleDomain, otherDomain, failedDomain := newDomain(), newDomain(), newDomain()
	unknownDomain, spelledDomain := newDomain(), newDomain()
	mx.set(googleDomain, googleMX)
	mx.set(otherDomain, "mx."+otherDomain+".")
	mx.fail(failedDomain, errors.New("no resolver"))
	allowDomains(t, googleDomain, otherDomain, failedDomain, unknownDomain, spelledDomain)

	clients := &oauth2client.Config{}
	for _, cl := range []struct {
		id      string
		authURL string
		domain  string
	}{
		{"github", githubAuthURL, anyDomain},
		{"google", googleAuthURL, anyDomain},
		{"local", "https://local.test/notused", anyDomain},
		// a provider that is not in pb.IDP
		{"okta", "https://okta.test/authorize", unknownDomain},
		// one whose client is not found by the name of its pb.IDP value
		{"GitLab", "https://gitlab.test/oauth/authorize", spelledDomain},
	} {
		cfg := &oauth2client.ClientConfig{
			ProviderID:   cl.id,
			ClientID:     cl.id + "-client",
			ClientSecret: "notused",
			Scopes:       []string{"openid"},
			ResponseType: pb.OAuthResponseTypeCode,
			AuthURL:      cl.authURL,
		}
		if cl.domain != anyDomain {
			cfg.Domains = []string{cl.domain}
		}
		clients.Clients = append(clients.Clients, cfg)
	}
	providers, err := oauth2client.NewProvider(clients)
	require.NoError(t, err)
	shared := testServer.Service(auth.ServiceName).(*auth.Service).
		WithMXLookup(mx.lookup).
		WithOAuthProvider(providers)

	googleEmail := emailAt(googleDomain)
	otherEmail := emailAt(otherDomain)
	failedEmail := emailAt(failedDomain)
	noProviderJSON := func(email string) string {
		return `{"code":"forbidden","message":"no provider for email: ` + email + `"}`
	}

	for _, tc := range []struct {
		name string
		// provider, idp and email are the parameters of the request
		provider string
		idp      string
		email    string
		// dbErr is the failure of the read of the admission
		dbErr error
		// authURL is where the login goes, and selected its provider; or
		// status and body are the answer of a request that goes nowhere
		authURL  string
		selected pb.IDP_Enum
		status   int
		body     string
		// reads and lookups are how many times the request asks the DB for
		// the admission of the address and the DNS for its domain
		reads   int
		lookups int
		// providersStatus and providersBody are the answer of
		// AuthProvidersHandler for the address, when the request has nothing
		// else; the body of a provider is its name
		providersStatus int
		providersBody   string
	}{
		{
			name:     "named",
			provider: "github",
			authURL:  githubAuthURL,
			selected: pb.IDP_Github,
		},
		{
			name:     "named_by_idp",
			idp:      "Google",
			authURL:  googleAuthURL,
			selected: pb.IDP_Google,
		},
		{
			name:     "named_local",
			provider: "local",
			authURL:  localAuthURL,
			selected: pb.IDP_Local,
		},
		{
			// the address is not looked up
			name:     "named_with_refused_address",
			provider: "github",
			email:    emailAt(newDomain()),
			authURL:  githubAuthURL,
			selected: pb.IDP_Github,
		},
		{
			name:     "named_not_configured",
			provider: "gitlab",
			status:   http.StatusBadRequest,
			body:     noGitlabJSON,
		},
		{
			name:     "named_unknown",
			provider: "SAML123",
			status:   http.StatusBadRequest,
			body:     unsupportedIDPJSON,
		},
		{
			// an unknown name is no name: the address selects
			name:     "named_unknown_with_address",
			provider: "SAML123",
			email:    emailAt(googleDomain),
			authURL:  googleAuthURL,
			selected: pb.IDP_Google,
			lookups:  1,
		},
		{
			name:            "address_with_provider",
			email:           googleEmail,
			authURL:         googleAuthURL,
			selected:        pb.IDP_Google,
			lookups:         1,
			providersStatus: http.StatusOK,
			providersBody:   "google",
		},
		{
			name:            "address_local",
			email:           "local+" + emailAt(newDomain()),
			authURL:         localAuthURL,
			selected:        pb.IDP_Local,
			providersStatus: http.StatusOK,
			providersBody:   "local",
		},
		{
			name:            "address_refused",
			email:           emailAt(newDomain()),
			status:          http.StatusBadRequest,
			body:            unsupportedIDPJSON,
			reads:           1,
			providersStatus: http.StatusForbidden,
			providersBody:   restrictedJSON,
		},
		{
			name:            "address_without_provider",
			email:           otherEmail,
			status:          http.StatusBadRequest,
			body:            unsupportedIDPJSON,
			lookups:         1,
			providersStatus: http.StatusForbidden,
			providersBody:   noProviderJSON(otherEmail),
		},
		{
			name:            "address_mx_failure",
			email:           failedEmail,
			status:          http.StatusBadRequest,
			body:            unsupportedIDPJSON,
			lookups:         1,
			providersStatus: http.StatusForbidden,
			providersBody:   noProviderJSON(failedEmail),
		},
		{
			name:            "address_db_failure",
			email:           emailAt(newDomain()),
			dbErr:           errors.New("connection refused"),
			status:          http.StatusServiceUnavailable,
			body:            loginUnavailableJSON,
			reads:           1,
			providersStatus: http.StatusServiceUnavailable,
			providersBody:   loginUnavailableJSON,
		},
		{
			name:            "address_too_long",
			email:           strings.Repeat("a", 161),
			status:          http.StatusBadRequest,
			body:            tooLongJSON,
			providersStatus: http.StatusBadRequest,
			providersBody:   tooLongJSON,
		},
		{
			name:            "address_of_unknown_provider",
			email:           emailAt(unknownDomain),
			status:          http.StatusBadRequest,
			body:            unsupportedIDPJSON,
			providersStatus: http.StatusOK,
			providersBody:   "okta",
		},
		{
			name:            "address_of_provider_not_found_by_name",
			email:           emailAt(spelledDomain),
			status:          http.StatusBadRequest,
			body:            noGitlabJSON,
			providersStatus: http.StatusOK,
			providersBody:   "GitLab",
		},
		{
			name:   "no_provider_no_address",
			status: http.StatusBadRequest,
			body:   unsupportedIDPJSON,
		},
		{
			name:   "blank_address",
			email:  "  ",
			status: http.StatusBadRequest,
			body:   unsupportedIDPJSON,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// a memory of its own for each request, so that none is answered
			// from what another one left
			newService := func(t *testing.T) (*auth.Service, *emailDb) {
				edb := newEmailDb()
				edb.fail(tc.dbErr)
				service, err := shared.WithDb(edb).WithEmailMemory(time.Now)
				require.NoError(t, err)
				return service, edb
			}

			service, edb := newService(t)
			domain := tc.email[strings.LastIndex(tc.email, "@")+1:]
			lookups := mx.count(domain)
			params := url.Values{
				"redirect_uri":  {consoleRedirect},
				"response_type": {pb.OAuthResponseTypeToken},
			}
			for name, value := range map[string]string{
				"provider":      tc.provider,
				"idp":           tc.idp,
				"idpuser.email": tc.email,
			} {
				if value != "" {
					params.Set(name, value)
				}
			}
			w := httptest.NewRecorder()
			service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(params), nil), nil)
			assert.Equal(t, tc.reads, edb.count(tc.email))
			assert.Equal(t, tc.lookups, mx.count(domain)-lookups)

			location := w.Header().Get(header.Location)
			if tc.authURL != "" {
				require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
				loc, err := url.Parse(location)
				require.NoError(t, err)
				assert.Equal(t, tc.authURL, loc.Scheme+"://"+loc.Host+loc.Path)
				var st auth.State
				require.NoError(t, service.Unprotect(t.Context(), loc.Query().Get("state"), &st))
				assert.Equal(t, tc.selected, st.Provider)
			} else {
				assert.Equal(t, tc.status, w.Code)
				assert.Equal(t, tc.body, w.Body.String())
				assert.Empty(t, location)
			}

			if tc.providersStatus == 0 {
				return
			}
			service, _ = newService(t)
			body := strings.NewReader(`{"Email":"` + tc.email + `"}`)
			r := httptest.NewRequest(http.MethodPost, "https://"+apiHost+pb.PathForAuthProviders, body)
			r.Header.Set(header.ContentType, header.ApplicationJSON)
			w = httptest.NewRecorder()
			service.AuthProvidersHandler()(w, r, nil)
			assert.Equal(t, tc.providersStatus, w.Code)
			if tc.providersStatus == http.StatusOK {
				assert.Contains(t, w.Body.String(), `"ProviderNames":["`+tc.providersBody+`"]`)
			} else {
				assert.Equal(t, tc.providersBody, w.Body.String())
			}
		})
	}
}
