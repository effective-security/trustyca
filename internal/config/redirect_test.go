package config

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// TestCheckRedirectDomains_Accepted covers the forms of an entry, and that the
// login finds each: the host of a URL with the entry, as net/url parses it, is
// the entry in the form of LowerHost, with a port and in capitals too
func TestCheckRedirectDomains_Accepted(t *testing.T) {
	t.Parallel()

	require.NoError(t, CheckRedirectDomains(nil))

	longLabel := strings.Repeat("a", maxHostLabel)
	longName := strings.Repeat(longLabel+".", 3) + strings.Repeat("a", maxHostName-3*(maxHostLabel+1))
	require.Len(t, longName, maxHostName)

	entries := map[string]string{
		"name":                "app.example.com",
		"one_label":           "localhost",
		"one_letter":          "a",
		"digits":              "4app.123.example0",
		"address_in_name":     "127.0.0.1.example.com",
		"not_a_number_at_end": "app.0xyz",
		"hyphens":             "my-app--1.example.com",
		"underscore":          "_my_app.example.com",
		"other_script":        "xn--bcher-kva.example",
		"longest_label":       longLabel + ".example.com",
		"longest_name":        longName,
		"ipv4":                "127.0.0.1",
		"ipv4_highest":        "255.255.255.255",
		"ipv6":                "2001:db8::1",
		"ipv6_loopback":       "::1",
		"ipv6_unspecified":    "::",
		"ipv6_one_zero_field": "2001:db8:0:1:1:1:1:1",
		"ipv6_no_zero_field":  "2001:db8:1:2:3:4:5:6",
	}
	all := make([]string, 0, len(entries))
	for name, entry := range entries {
		all = append(all, entry)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, CheckRedirectDomains([]string{entry}))

			host := entry
			if strings.Contains(entry, ":") {
				host = "[" + entry + "]"
			}
			for _, redirect := range []string{
				"https://" + host + "/cb",
				"https://" + host + ":8443/cb",
				"https://" + strings.ToUpper(host) + "/cb",
			} {
				u, err := url.Parse(redirect)
				require.NoError(t, err)
				assert.Equal(t, entry, LowerHost(u.Hostname()), redirect)
			}
		})
	}
	assert.NoError(t, CheckRedirectDomains(all))
}

// TestCheckRedirectDomains_Refused covers every other entry of
// auth.allowed_redirect_domains: the error names it, with the characters that do
// not show, and says what to write
func TestCheckRedirectDomains_Refused(t *testing.T) {
	t.Parallel()

	const (
		prefix    = "auth.allowed_redirect_domains: "
		form      = " matches no redirect URL: write the host in lower case, without white space"
		address   = " has a scheme or a path: write the host alone, such as app.example.com"
		wildcard  = " has a wildcard: subdomains are not matched, list each host by its whole name"
		brackets  = " has brackets: write the IPv6 address alone, without brackets and without a port"
		port      = " has a port: the port is not compared, write the host alone"
		notIPv6   = " is not an IPv6 address: write a host name or an address, without a port"
		zone      = " has a zone, which browsers do not take: write the IPv6 address without it"
		mapped    = " is an IPv4-mapped address, which clients write in several ways: write the IPv4 address 192.0.2.1"
		canonical = " is not the canonical form of the IPv6 address, which browsers write: write 2001:db8::1"
		noName    = ", which is in no host name: write lower-case ASCII letters, digits, hyphens and dots"
		notASCII  = noName + ", and a name in another script in its xn-- form"
		dotAtEnd  = " ends with a dot, which the login does not ignore: write the host name without it"
		noLabel   = " starts with a dot or has two in a row: write the whole host name, subdomains are not matched"
		hyphen    = " has a label that starts or ends with a hyphen, which no host name has: write the name of the host"
		longLabel = " has a label that is too long: write at most 63 characters between two dots"
		longName  = " is longer than a host name can be: write at most 253 characters"
		notIPv4   = " ends with a number and is not an IPv4 address: write four decimal numbers from 0 to 255 without leading zeros, such as 127.0.0.1"
	)
	tooLong := strings.Repeat("a", maxHostLabel+1) + ".example.com"
	tooLongName := strings.Repeat("a.", maxHostName/2) + "aa"

	for _, tc := range []struct {
		name  string
		entry string
		err   string
	}{
		{name: "empty", entry: "", err: "an entry is empty and names no host: set it to a host name"},
		{name: "capitals", entry: "App.example.com", err: `"App.example.com"` + form},
		{name: "white_space_before", entry: " app.example.com", err: `" app.example.com"` + form},
		{name: "white_space_after", entry: "app.example.com ", err: `"app.example.com "` + form},
		{name: "tab", entry: "app.example.com\t", err: `"app.example.com\t"` + form},
		// two hosts in one entry
		{name: "white_space_inside", entry: "app.example.com localhost", err: `"app.example.com localhost"` + form},
		{name: "ipv6_capitals", entry: "2001:DB8::1", err: `"2001:DB8::1"` + form},

		{name: "scheme", entry: "https://app.example.com", err: `"https://app.example.com"` + address},
		{name: "scheme_port_path", entry: "https://app.example.com:8443/", err: `"https://app.example.com:8443/"` + address},
		{name: "path", entry: "app.example.com/cb", err: `"app.example.com/cb"` + address},
		{name: "port", entry: "localhost:4200", err: `"localhost:4200"` + port},
		{name: "port_empty", entry: "localhost:", err: `"localhost:"` + port},
		{name: "ipv4_port", entry: "127.0.0.1:4200", err: `"127.0.0.1:4200"` + port},
		{name: "wildcard", entry: "*.example.com", err: `"*.example.com"` + wildcard},
		{name: "wildcard_alone", entry: "*", err: `"*"` + wildcard},

		{name: "ipv6_brackets", entry: "[::1]", err: `"[::1]"` + brackets},
		{name: "ipv6_brackets_port", entry: "[::1]:4200", err: `"[::1]:4200"` + brackets},
		{name: "ipv6_leading_zeros", entry: "2001:0db8::0001", err: `"2001:0db8::0001"` + canonical},
		{name: "ipv6_expanded", entry: "2001:db8:0:0:0:0:0:1", err: `"2001:db8:0:0:0:0:0:1"` + canonical},
		{name: "ipv6_ipv4_mapped", entry: "::ffff:192.0.2.1", err: `"::ffff:192.0.2.1"` + mapped},
		{name: "ipv6_ipv4_mapped_hex", entry: "::ffff:c000:201", err: `"::ffff:c000:201"` + mapped},
		{name: "ipv6_zone", entry: "fe80::1%eth0", err: `"fe80::1%eth0"` + zone},
		{name: "ipv6_not_an_address", entry: "2001:db8::1::2", err: `"2001:db8::1::2"` + notIPv6},

		{name: "ipv4_leading_zero", entry: "127.0.0.01", err: `"127.0.0.01"` + notIPv4},
		{name: "ipv4_out_of_range", entry: "127.0.0.256", err: `"127.0.0.256"` + notIPv4},
		{name: "ipv4_short", entry: "127.1", err: `"127.1"` + notIPv4},
		{name: "ipv4_one_number", entry: "2130706433", err: `"2130706433"` + notIPv4},
		{name: "ipv4_hex", entry: "0x7f.0.0.0x1", err: `"0x7f.0.0.0x1"` + notIPv4},

		{name: "dot_at_end", entry: "app.example.com.", err: `"app.example.com."` + dotAtEnd},
		{name: "dot_alone", entry: ".", err: `"."` + dotAtEnd},
		{name: "dot_at_start", entry: ".example.com", err: `".example.com"` + noLabel},
		{name: "consecutive_dots", entry: "app..example.com", err: `"app..example.com"` + noLabel},
		{name: "hyphen_at_start", entry: "app.-example.com", err: `"app.-example.com"` + hyphen},
		{name: "hyphen_at_end", entry: "app-.example.com", err: `"app-.example.com"` + hyphen},
		{name: "long_label", entry: tooLong, err: `"` + tooLong + `"` + longLabel},
		{name: "long_name", entry: tooLongName, err: `"` + tooLongName + `"` + longName},

		{name: "not_ascii", entry: "b\u00FCcher.example", err: "\"b\u00FCcher.example\"" + ` has "\u00fc"` + notASCII},
		{name: "not_ascii_capitals", entry: "b\u00DCcher.example", err: "\"b\u00DCcher.example\"" + ` has "\u00dc"` + notASCII},
		{name: "kelvin_sign", entry: "\u212Aiosk.example.com", err: "\"\u212Aiosk.example.com\"" + ` has "\u212a"` + notASCII},
		{name: "zero_width_space", entry: "app\u200B.example.com", err: `"app\u200b.example.com" has "\u200b"` + notASCII},
		{name: "byte_order_mark", entry: "\uFEFFapp.example.com", err: `"\ufeffapp.example.com" has "\ufeff"` + notASCII},
		{name: "soft_hyphen", entry: "app\u00AD.example.com", err: `"app\u00ad.example.com" has "\u00ad"` + notASCII},
		{name: "invalid_utf8", entry: "app\xff.example.com", err: `"app\xff.example.com" has "\xff"` + notASCII},
		{name: "nul", entry: "app.example.com\x00", err: `"app.example.com\x00" has "\x00"` + noName},
		{name: "user", entry: "user@app.example.com", err: `"user@app.example.com" has "@"` + noName},
		{name: "percent_encoded", entry: "app%2eexample.com", err: `"app%2eexample.com" has "%"` + noName},
		{name: "two_hosts", entry: "app.example.com,localhost", err: `"app.example.com,localhost" has ","` + noName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.EqualError(t, CheckRedirectDomains([]string{tc.entry}), prefix+tc.err)
			// after one that is accepted, the error is the same
			assert.EqualError(t, CheckRedirectDomains([]string{"localhost", tc.entry}), prefix+tc.err)
		})
	}
}
