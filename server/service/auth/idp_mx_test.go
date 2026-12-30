package auth_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// googleMX is a mail exchanger of Google Workspace
	googleMX = "aspmx.l.google.com."
	// googleAuthURL is the authorize end-point of the Google client the MX
	// tests register
	googleAuthURL = "https://accounts.google.test/o/oauth2/v2/auth"
	// restrictedLogin is the refusal of a login by email, whatever refuses
	// the address: nobody admitted it, or it has no provider
	restrictedLogin = "login is not available for this address: ask the administrator of your org"
)

// mxStub answers the MX lookups of a test from its table and counts them. A
// domain that is not in the table does not exist.
type mxStub struct {
	mu      sync.Mutex
	records map[string][]*net.MX
	errs    map[string]error
	calls   map[string]int
}

func newMXStub() *mxStub {
	return &mxStub{
		records: map[string][]*net.MX{},
		errs:    map[string]error{},
		calls:   map[string]int{},
	}
}

// set makes the hosts the mail exchangers of the domain
func (m *mxStub) set(domain string, hosts ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	records := make([]*net.MX, 0, len(hosts))
	for i, host := range hosts {
		records = append(records, &net.MX{
			Host: host,
			Pref: uint16(10 * (i + 1)),
		})
	}
	m.records[domain] = records
	delete(m.errs, domain)
}

// fail makes the lookups of the domain fail
func (m *mxStub) fail(domain string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errs[domain] = err
	delete(m.records, domain)
}

// count returns the number of lookups of the domain
func (m *mxStub) count(domain string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls[domain]
}

func (m *mxStub) lookup(_ context.Context, domain string) ([]*net.MX, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls[domain]++
	if err := m.errs[domain]; err != nil {
		return nil, err
	}
	if records, ok := m.records[domain]; ok {
		return records, nil
	}
	return nil, &net.DNSError{
		Err:        "no such host",
		Name:       domain,
		IsNotFound: true,
	}
}

// newDomain returns a domain no other test uses
func newDomain() string {
	return "d" + testDb.NextID().String() + ".test"
}

// emailAt returns an address of the domain no other test uses: the service
// remembers the provider of an address
func emailAt(domain string) string {
	return testDb.NextID().String() + "@" + domain
}

// registerGoogle replaces the Google client of the service with one that is
// limited to the domains, or serves every domain without one, until the
// test ends
func registerGoogle(t *testing.T, service *auth.Service, domains ...string) {
	t.Helper()
	name := strings.ToLower(pb.IDP_Google.String())
	configured := service.OAuthProvider().ClientForProvider(name)
	require.NotNil(t, configured)
	old := configured.Config()
	t.Cleanup(func() {
		assert.NoError(t, service.SetAuthProvider(context.Background(), old))
	})

	err := service.SetAuthProvider(t.Context(), &oauth2client.ClientConfig{
		ProviderID:   name,
		ClientID:     "google-client",
		ClientSecret: "notused",
		Scopes:       []string{"openid"},
		ResponseType: pb.OAuthResponseTypeCode,
		AuthURL:      googleAuthURL,
		Domains:      domains,
	})
	require.NoError(t, err)
}

// allowDomains adds the domains to auth.allowed_domains until the test ends
func allowDomains(t *testing.T, domains ...string) {
	t.Helper()
	old := testCfg.Auth.AllowedDomains
	t.Cleanup(func() { testCfg.Auth.AllowedDomains = old })
	testCfg.Auth.AllowedDomains = append(slices.Clone(old), domains...)
}

// requireProvider asks the service for the provider of the address, as the
// CLI and the login page do before the authorize request
func requireProvider(t *testing.T, service *auth.Service, email string, exp pb.IDP_Enum) {
	t.Helper()
	res, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
	require.NoError(t, err)
	assert.Equal(t, []pb.IDP_Enum{exp}, res.Providers)
	assert.Equal(t, []string{strings.ToLower(exp.String())}, res.ProviderNames)
}

// TestAuthProviderForEmail_MX is the login by email of an address that no
// provider is configured for: the provider is the one that receives the
// mail of its domain. It changes the providers and the configuration of the
// shared service: not parallel.
func TestAuthProviderForEmail_MX(t *testing.T) {
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	mx := newMXStub()
	service := shared.WithMXLookup(mx.lookup)

	// the refusal of an address with no provider says no more than the one
	// of an address nobody admitted
	noProvider := func(string) string {
		return "forbidden: " + restrictedLogin
	}

	t.Run("allowed_domain", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		allowDomains(t, domain)
		mx.set(domain, googleMX, "alt1."+googleMX)

		email := emailAt(domain)
		requireProvider(t, service, email, pb.IDP_Google)
		// the provider of the address is remembered
		requireProvider(t, service, email, pb.IDP_Google)
		assert.Equal(t, 1, mx.count(domain))

		// the address the user typed, as the handler of the CLI takes it
		body := strings.NewReader(`{"Email":" ` + strings.ToUpper(email) + ` "}`)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "https://"+apiHost+pb.PathForAuthProviders, body)
		r.Header.Set(header.ContentType, header.ApplicationJSON)
		service.AuthProvidersHandler()(w, r, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), `"google"`)
		assert.Equal(t, 1, mx.count(domain))
	})

	t.Run("authorize", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		allowDomains(t, domain)
		mx.set(domain, googleMX)

		// the login starts with the address alone, as the user typed it, and
		// goes to Google
		email := emailAt(domain)
		w := httptest.NewRecorder()
		service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(url.Values{
			"idpuser.email": {" " + strings.ToUpper(email) + " "},
			"redirect_uri":  {consoleRedirect},
			"response_type": {pb.OAuthResponseTypeToken},
		}), nil), nil)
		require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())

		loc, err := url.Parse(w.Header().Get(header.Location))
		require.NoError(t, err)
		assert.Equal(t, googleAuthURL, loc.Scheme+"://"+loc.Host+loc.Path)
		q := loc.Query()
		assert.Equal(t, "google-client", q.Get("client_id"))
		assert.Equal(t, email, q.Get("login_hint"))

		var st auth.State
		require.NoError(t, service.Unprotect(t.Context(), q.Get("state"), &st))
		assert.Equal(t, pb.IDP_Google, st.Provider)
		assert.Equal(t, email, st.Email)
	})

	t.Run("another_mail_host", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		allowDomains(t, domain)
		mx.set(domain, "mail."+domain+".")

		email := emailAt(domain)
		_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
		assert.EqualError(t, err, noProvider(email))

		// the refusal is not remembered: the domain moves its mail to Google
		mx.set(domain, googleMX)
		requireProvider(t, service, email, pb.IDP_Google)
		assert.Equal(t, 2, mx.count(domain))
	})

	t.Run("lookup_fails", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		allowDomains(t, domain)
		mx.fail(domain, errors.New("i/o timeout"))

		// the DNS did not say what the mail exchangers are: the login is
		// unavailable, not refused, and the next one asks again
		email := emailAt(domain)
		for range 2 {
			_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
			assert.EqualError(t, err, "unavailable: "+loginUnavailable)
		}
		assert.Equal(t, 2, mx.count(domain))

		mx.set(domain, googleMX)
		requireProvider(t, service, email, pb.IDP_Google)
	})

	t.Run("no_mail_exchangers", func(t *testing.T) {
		registerGoogle(t, shared)
		// the stub has no records of the domain: the DNS says that it has
		// none, which is an answer and not a failure
		domain := newDomain()
		allowDomains(t, domain)

		email := emailAt(domain)
		_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
		assert.EqualError(t, err, noProvider(email))
		assert.Equal(t, 1, mx.count(domain))
	})

	t.Run("no_address", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		allowDomains(t, domain)
		mx.set(domain, googleMX)

		// what was typed names an allowed domain and is no address: the DNS
		// is not asked, and it is a refusal as any other, not a failure for
		// the caller to repeat
		for _, email := range []string{"@" + domain, "a@b@" + domain} {
			_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
			assert.EqualError(t, err, noProvider(email), email)

			w := httptest.NewRecorder()
			service.AuthorizeHandler()(w, httptest.NewRequest(http.MethodGet, authorizeURL(url.Values{
				"idpuser.email": {email},
				"redirect_uri":  {consoleRedirect},
				"response_type": {pb.OAuthResponseTypeToken},
			}), nil), nil)
			assert.Equal(t, http.StatusForbidden, w.Code, "%s: %s", email, w.Body.String())
			assert.Contains(t, w.Body.String(), restrictedLogin)
		}
		assert.Zero(t, mx.count(domain))
	})

	t.Run("not_admitted", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		mx.set(domain, googleMX)

		// nobody admitted the address: its domain is not looked up
		email := emailAt(domain)
		for range 2 {
			_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
			require.Error(t, err)
			assert.Contains(t, err.Error(), restrictedLogin)
		}
		assert.Zero(t, mx.count(domain))
	})

	t.Run("invited", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		mx.set(domain, googleMX)

		email := emailAt(domain)
		owner, org := newOwnerOrg(t)
		_, err := testDb.CreateInvite(t.Context(), &model.Invite{
			OrgID:     org.ID,
			InviterID: owner.ID,
			Email:     email,
			Role:      pb.Role_User,
		}, nil)
		require.NoError(t, err)
		requireProvider(t, service, email, pb.IDP_Google)
	})

	t.Run("operator", func(t *testing.T) {
		registerGoogle(t, shared)
		domain := newDomain()
		mx.set(domain, googleMX)

		// an operator of the listener needs no invitation and no allowed
		// domain: the mapping of either login method admits the address
		email := emailAt(domain)
		m := testServer.Configuration().IdentityMap
		old := m.DPoP
		t.Cleanup(func() { m.DPoP = old })
		m.DPoP.Enabled = true
		m.DPoP.Roles = map[string][]string{
			authctx.AdminRoleName: {email},
		}
		requireProvider(t, service, email, pb.IDP_Google)

		// another address of the domain is still refused
		_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: emailAt(domain)})
		require.Error(t, err)
		assert.Contains(t, err.Error(), restrictedLogin)
		assert.Equal(t, 1, mx.count(domain))
	})

	t.Run("provider_of_domains", func(t *testing.T) {
		// Google is limited to its own domain here
		corp, other := newDomain(), newDomain()
		registerGoogle(t, shared, corp)
		allowDomains(t, corp, other)
		mx.set(corp, googleMX)
		mx.set(other, googleMX)

		// an address of its domain needs no lookup
		requireProvider(t, service, emailAt(corp), pb.IDP_Google)
		assert.Zero(t, mx.count(corp))

		// the mail exchangers of another domain do not select it, so they
		// are not looked up: no provider serves every domain
		email := emailAt(other)
		for range 2 {
			_, err := service.GetProviders(t.Context(), &pb.AuthProvidersRequest{Email: email})
			assert.EqualError(t, err, noProvider(email))
		}
		assert.Zero(t, mx.count(other))
	})
}
