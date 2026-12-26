package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
)

const (
	// maxHostLabel and maxHostName are the longest label and the longest name
	// of a host in the DNS (RFC 1035), without the dot at the end
	maxHostLabel = 63
	maxHostName  = 253

	// schemeHTTP and schemeHTTPS are the schemes of the redirect URL of a web
	// client
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	digits    = "0123456789"
	hexDigits = digits + "abcdef"
	// hostNameChars are the characters of the labels of a host name
	hostNameChars = "abcdefghijklmnopqrstuvwxyz" + digits + "-_"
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
// not a host in the one form in which a client is expected to write it, by an
// error that names the entry and says what to write. An entry is one of:
//
//   - a host name: labels of 1 to 63 lower-case ASCII letters, digits, hyphens
//     and underscores between single dots, at most 253 characters, without a dot
//     at the end. One label is a name (localhost), and a name in another script
//     is in its xn-- form, whose encoding is not checked. RFC 1123 has no
//     underscore in a host name and no hyphen at either end of a label, but the
//     browsers take both, so a login can use such a host.
//   - an IPv4 address of four decimal numbers without leading zeros. A name whose
//     last label is a number is no other host: a browser reads it as an address.
//   - an IPv6 address without brackets in its canonical form (RFC 5952), which
//     is how a browser writes it. An address has other spellings, and the login
//     compares the one of the client as it is written. An IPv4-mapped address,
//     which browsers and other clients write differently and which is another
//     host than the IPv4 address, and one with a zone, which browsers do not
//     take, are refused.
//
// Nothing is corrected, since an entry allows a host to receive the result of a
// login: what the configuration says is what is allowed. The entries are
// compared as they are written, with the host of a redirect URL without its port
// in the form of LowerHost, so without the check another entry would silently
// not match the host it is meant for.
func CheckRedirectDomains(domains []string) error {
	for _, domain := range domains {
		if domain == "" {
			// such as an environment variable that is not set
			return errors.New("auth.allowed_redirect_domains: an entry is empty and names no host: set it to a host name")
		}
		if fault := hostFault(domain); fault != "" {
			return errors.Errorf("auth.allowed_redirect_domains: %q %s", domain, fault)
		}
	}
	return nil
}

// hostFault says why a host is not in the form CheckRedirectDomains accepts, and
// what to write; it is empty for one that is. The faults of form come before the
// capitals, so that an entry with both is corrected once, and all of them before
// the rules of a name, which would report them as a character.
func hostFault(host string) string {
	lower := LowerHost(host)
	switch {
	case strings.Contains(host, "/") || hasScheme(lower):
		return "has a scheme or a path: write the host alone, such as app.example.com"
	case strings.Contains(host, "*"):
		return "has a wildcard: subdomains are not matched, list each host by its whole name"
	case strings.ContainsAny(host, "[]"):
		return "has brackets: write the IPv6 address alone, without brackets and without a port"
	}

	addr, err := netip.ParseAddr(lower)
	isAddr := err == nil
	if isAddr {
		if fault := addressFault(lower, addr); fault != "" {
			return fault
		}
	} else if strings.Count(host, ":") == 1 {
		return "has a port: the port is not compared, write the host alone"
	}

	switch {
	case host != lower || strings.ContainsFunc(host, unicode.IsSpace):
		return "matches no redirect URL: write the host in lower case, without white space"
	case isAddr:
		return ""
	case strings.Contains(host, ":"):
		return "is not an IPv6 address: write a host name or an address, without a port"
	}
	return nameFault(host)
}

// hasScheme reports whether a host, in the form of LowerHost, is a URL without
// slashes, such as http:app.example.com. A number after the colon is the port
// of a host with the name of a scheme.
func hasScheme(lower string) bool {
	scheme, rest, found := strings.Cut(lower, ":")
	return found && (scheme == schemeHTTP || scheme == schemeHTTPS) && !isDigits(rest)
}

// addressFault is hostFault for a host that is an IP address in some spelling,
// in the form of LowerHost
func addressFault(host string, addr netip.Addr) string {
	switch {
	case addr.Zone() != "":
		return "has a zone, which browsers do not take: write the IPv6 address without it"
	case addr.Is4In6():
		return fmt.Sprintf("is an IPv4-mapped address, which is not supported as an entry: list the IPv4 address %s when clients use that", addr.Unmap())
	}
	if canonical := addr.String(); canonical != host {
		return "is not the canonical form of the IPv6 address, which browsers write: write " + canonical
	}
	return ""
}

// nameFault is hostFault for a host that is not an IP address
func nameFault(host string) string {
	for i, r := range host {
		if strings.ContainsRune(hostNameChars+".", r) {
			continue
		}
		// the bytes as they are, which may not be UTF-8
		_, size := utf8.DecodeRuneInString(host[i:])
		fault := fmt.Sprintf("has %+q, which is in no host name: write lower-case ASCII letters, digits, hyphens, underscores and dots",
			host[i:i+size])
		if r >= utf8.RuneSelf {
			fault += ", and a name in another script in its xn-- form"
		}
		return fault
	}

	if strings.Trim(host, ".") == "" {
		return "has no label: write a host name"
	}
	if strings.HasSuffix(host, ".") {
		return "ends with a dot, which the login does not ignore: write the host name without it"
	}
	if len(host) > maxHostName {
		return fmt.Sprintf("is longer than a host name can be: write at most %d characters", maxHostName)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		switch {
		case label == "":
			return "starts with a dot or has two in a row: write the whole host name, subdomains are not matched"
		case len(label) > maxHostLabel:
			return fmt.Sprintf("has a label that is too long: write at most %d characters between two dots", maxHostLabel)
		}
	}
	last := labels[len(labels)-1]
	switch {
	case !isNumber(last):
		return ""
	case slices.ContainsFunc(labels, func(label string) bool { return !isNumber(label) }):
		return fmt.Sprintf("is neither a host name nor an IPv4 address: a client reads a name whose last label is a number, here %q, as an address", last)
	default:
		return "is not an IPv4 address as clients write it: write four decimal numbers from 0 to 255 without leading zeros, such as 127.0.0.1"
	}
}

// isNumber reports whether a browser reads a host with this last label as an
// IPv4 address: the label is digits, or 0x and hexadecimal ones
func isNumber(label string) bool {
	if hex, found := strings.CutPrefix(label, "0x"); found {
		return strings.Trim(hex, hexDigits) == ""
	}
	return isDigits(label)
}

// isDigits reports whether a text has nothing but decimal digits
func isDigits(s string) bool {
	return strings.Trim(s, digits) == ""
}
