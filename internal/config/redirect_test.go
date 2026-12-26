package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestLowerHost covers the characters that strings.ToLower or a comparison
// without case takes to an ASCII letter: they are kept, as is a byte that is
// not UTF-8
func TestLowerHost(t *testing.T) {
	t.Parallel()

	for host, exp := range map[string]string{
		"":                       "",
		"app.example.com":        "app.example.com",
		"App.EXAMPLE.com":        "app.example.com",
		"AZ-09.example.":         "az-09.example.",
		"2001:DB8::1":            "2001:db8::1",
		"@[`{":                   "@[`{",
		"\u212AIOSK.example.com": "\u212Aiosk.example.com", // Kelvin sign
		"K\u0130OSK.example.com": "k\u0130osk.example.com", // capital I with a dot
		"K\u0131OSK.example.com": "k\u0131osk.example.com", // dotless i
		"KIO\u017FK.example.com": "kio\u017Fk.example.com", // long s
		"B\u00DCCHER.example":    "b\u00DCcher.example",
		"A\xff.example":          "a\xff.example",
	} {
		assert.Equal(t, exp, LowerHost(host), "%q", host)
	}
}

// TestCheckRedirectDomains covers the entries of auth.allowed_redirect_domains
// that are refused, by an error that names the entry
func TestCheckRedirectDomains(t *testing.T) {
	t.Parallel()

	const (
		prefix = "auth.allowed_redirect_domains: "
		form   = " matches no redirect URL: write the host in lower case, without white space"
	)
	for _, tc := range []struct {
		name    string
		domains []string
		err     string
	}{
		{
			name: "none",
		},
		{
			name:    "lower_case",
			domains: []string{"app.example.com", "localhost", "127.0.0.1", "2001:db8::1", "xn--bcher-kva.example"},
		},
		{
			// only the ASCII letters have a form
			name:    "not_ascii",
			domains: []string{"\u212Aiosk.example.com", "b\u00DCcher.example"},
		},
		{
			name:    "capitals",
			domains: []string{"localhost", "App.example.com"},
			err:     prefix + `"App.example.com"` + form,
		},
		{
			name:    "white_space_before",
			domains: []string{" app.example.com"},
			err:     prefix + `" app.example.com"` + form,
		},
		{
			name:    "white_space_after",
			domains: []string{"app.example.com\t"},
			err:     prefix + `"app.example.com\t"` + form,
		},
		{
			// two hosts in one entry
			name:    "white_space_inside",
			domains: []string{"app.example.com localhost"},
			err:     prefix + `"app.example.com localhost"` + form,
		},
		{
			name:    "empty_entry",
			domains: []string{"app.example.com", ""},
			err:     prefix + "an entry is empty and names no host: set it to a host name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRedirectDomains(tc.domains)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}
