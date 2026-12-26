package config

import (
	"strings"
	"unicode"

	"github.com/cockroachdb/errors"
)

// LowerHost returns a host name with its ASCII letters in lower case, the form
// in which the host of a redirect URL is compared with
// Auth.AllowedRedirectDomains. Every other byte is kept: strings.ToLower also
// takes some other characters to an ASCII letter (the Kelvin sign to k, a
// capital I with a dot to i), which would make two different names equal.
func LowerHost(host string) string {
	b := []byte(host)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// CheckRedirectDomains refuses an entry of Auth.AllowedRedirectDomains that is
// empty, such as an environment variable that is not set, has white space, or
// is not in the form of LowerHost. Nothing is corrected, since an entry allows
// a host to receive the result of a login: what the configuration says is what
// is allowed. The entries are compared as they are written, so without the
// check one with capitals would silently match no redirect URL.
func CheckRedirectDomains(domains []string) error {
	for _, domain := range domains {
		if domain == "" {
			return errors.New("auth.allowed_redirect_domains: an entry is empty and names no host: set it to a host name")
		}
		if domain != LowerHost(domain) || strings.ContainsFunc(domain, unicode.IsSpace) {
			return errors.Errorf("auth.allowed_redirect_domains: %q matches no redirect URL: write the host in lower case, without white space",
				domain)
		}
	}
	return nil
}
