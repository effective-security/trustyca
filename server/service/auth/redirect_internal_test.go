package auth

import (
	"testing"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_isAllowedRedirect covers the host of a redirect URL: it is one of
// auth.allowed_redirect_domains, whole, and only the case of its ASCII letters
// makes no difference
func Test_isAllowedRedirect(t *testing.T) {
	t.Parallel()

	const (
		notAllowed = "forbidden: redirect_url not_allowed"
		invalid    = "forbidden: invalid redirect_url"
	)
	s := &Service{
		cfg: &config.Configuration{
			Auth: config.Auth{
				AllowedRedirectDomains: []string{
					"app.example.com",
					"kiosk.example.com",
					"2001:db8::1",
					"xn--bcher-kva.example",
				},
			},
		},
	}

	require.NoError(t, config.CheckRedirectDomains(s.cfg.Auth.AllowedRedirectDomains))

	for _, tc := range []struct {
		name     string
		redirect string
		err      string
	}{
		{name: "host", redirect: "https://app.example.com/cb"},
		{name: "port", redirect: "http://app.example.com:8080/cb"},
		{name: "user", redirect: "https://user@app.example.com/cb"},
		{name: "ipv6", redirect: "https://[2001:db8::1]:8443/cb"},
		{name: "other_script", redirect: "https://xn--bcher-kva.example/cb"},

		{name: "capitals", redirect: "https://APP.EXAMPLE.COM/cb"},
		{name: "mixed_case", redirect: "HTTPS://App.Example.com/Cb"},
		{name: "mixed_case_port", redirect: "https://Kiosk.Example.com:8443/cb"},
		{name: "capitals_query_fragment", redirect: "https://App.Example.com/cb?next=%2FHome&a=B#Top"},
		{name: "ipv6_capitals", redirect: "https://[2001:DB8::1]:8443/cb"},
		{name: "other_script_capitals", redirect: "https://XN--Bcher-KVA.example/cb"},

		{name: "other_host", redirect: "https://evil.example/cb", err: notAllowed},
		{name: "parent", redirect: "https://example.com/cb", err: notAllowed},
		{name: "subdomain", redirect: "https://sub.app.example.com/cb", err: notAllowed},
		{name: "prefix", redirect: "https://evilapp.example.com/cb", err: notAllowed},
		{name: "suffix", redirect: "https://app.example.com.evil.example/cb", err: notAllowed},
		{name: "suffix_capitals", redirect: "https://APP.example.com.evil.example/cb", err: notAllowed},
		{name: "trailing_dot", redirect: "https://app.example.com./cb", err: notAllowed},
		{name: "trailing_dot_capitals", redirect: "https://App.example.com./cb", err: notAllowed},
		{name: "consecutive_dots", redirect: "https://app..example.com/cb", err: notAllowed},
		{name: "ipv6_zone", redirect: "https://[2001:db8::1%25eth0]/cb", err: notAllowed},
		{name: "user_is_host", redirect: "https://app.example.com@evil.example/cb", err: notAllowed},
		{name: "user_is_host_capitals", redirect: "https://App.example.com:443@evil.example/cb", err: notAllowed},
		{name: "query_has_host", redirect: "https://evil.example?@app.example.com/cb", err: notAllowed},
		{name: "fragment_has_host", redirect: "https://evil.example#@app.example.com/cb", err: notAllowed},
		{name: "path_has_host", redirect: "https://evil.example/app.example.com", err: notAllowed},

		{name: "kelvin_sign", redirect: "https://\u212Aiosk.example.com/cb", err: notAllowed},
		{name: "kelvin_sign_encoded", redirect: "https://%E2%84%AAiosk.example.com/cb", err: notAllowed},
		{name: "dotless_i", redirect: "https://k\u0131osk.example.com/cb", err: notAllowed},
		{name: "capital_i_with_dot", redirect: "https://k\u0130osk.example.com/cb", err: notAllowed},
		{name: "long_s", redirect: "https://kio\u017Fk.example.com/cb", err: notAllowed},
		{name: "full_width", redirect: "https://\uFF41pp.example.com/cb", err: notAllowed},
		{name: "not_ascii", redirect: "https://b\u00FCcher.example/cb", err: notAllowed},
		{name: "not_ascii_capitals", redirect: "https://b\u00DCcher.example/cb", err: notAllowed},

		{name: "empty", redirect: "", err: notAllowed},
		{name: "relative", redirect: "/cb", err: notAllowed},
		{name: "no_scheme", redirect: "app.example.com/cb", err: notAllowed},
		{name: "no_scheme_port", redirect: "app.example.com:443/cb", err: notAllowed},
		{name: "no_scheme_other_host", redirect: "//evil.example/cb", err: notAllowed},
		{name: "no_host", redirect: "https:///app.example.com/cb", err: notAllowed},
		{name: "opaque", redirect: "https:app.example.com/cb", err: notAllowed},

		{name: "backslash", redirect: "https://app.example.com\\@evil.example/cb", err: invalid},
		{name: "encoded_dot", redirect: "https://app%2Eexample.com/cb", err: invalid},
		{name: "encoded_letter", redirect: "https://%41pp.example.com/cb", err: invalid},
		{name: "white_space", redirect: " https://app.example.com/cb", err: invalid},
		{name: "white_space_in_host", redirect: "https://app.example.com /cb", err: invalid},
		{name: "tab_in_host", redirect: "https://app.example.com\t/cb", err: invalid},
		{name: "nul_in_host", redirect: "https://app.example.com\x00/cb", err: invalid},
		{name: "control_character", redirect: "https://app.example.com\n/cb", err: invalid},
		{name: "invalid_port", redirect: "https://app.example.com:port/cb", err: invalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := s.isAllowedRedirect(tc.redirect)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}

// Test_isAllowedRedirect_NoHost covers a redirect URL in which the parser finds
// no host: it is refused by the check itself, also with a configuration that
// config.CheckRedirectDomains did not see
func Test_isAllowedRedirect_NoHost(t *testing.T) {
	t.Parallel()

	for _, list := range []struct {
		name    string
		domains []string
	}{
		{"hosts", []string{"app.example.com", "localhost"}},
		{"empty_entry", []string{""}},
		{"empty_entry_and_host", []string{"app.example.com", ""}},
	} {
		s := &Service{
			cfg: &config.Configuration{
				Auth: config.Auth{
					AllowedRedirectDomains: list.domains,
				},
			},
		}
		for _, tc := range []struct {
			name     string
			redirect string
		}{
			{"empty", ""},
			{"relative", "/cb"},
			{"no_scheme", "app.example.com/cb"},
			{"no_host", "https:///cb"},
			{"port_only", "https://:8443/cb"},
			{"user_only", "https://user@/cb"},
			{"opaque", "https:app.example.com/cb"},
		} {
			t.Run(list.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				assert.EqualError(t, s.isAllowedRedirect(tc.redirect), "forbidden: redirect_url not_allowed")
			})
		}
	}
}
