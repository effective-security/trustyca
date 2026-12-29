package auth

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_idpForMXHost(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		host string
		exp  pb.IDP_Enum
	}{
		{"aspmx.l.google.com.", pb.IDP_Google},
		{"alt1.aspmx.l.google.com.", pb.IDP_Google},
		{"gmail-smtp-in.l.google.com", pb.IDP_Google},
		{"smtp.google.com.", pb.IDP_Google},
		{"ASPMX.GoogleMail.com.", pb.IDP_Google},
		{" aspmx.l.google.com. ", pb.IDP_Google},
		// the suffix itself
		{"l.google.com", pb.IDP_Google},
		// the suffix is a whole label, and the end of the name
		{"evil-l.google.com", pb.IDP_Undefined},
		{"xsmtp.google.com", pb.IDP_Undefined},
		{"aspmx.l.google.com.example.net.", pb.IDP_Undefined},
		{"google.com.", pb.IDP_Undefined},
		{"mail.example.net.", pb.IDP_Undefined},
		{"example-com.mail.protection.outlook.com.", pb.IDP_Undefined},
		{".", pb.IDP_Undefined},
		{"", pb.IDP_Undefined},
	}
	for _, tc := range tcs {
		t.Run(tc.host, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.exp, idpForMXHost(tc.host))
		})
	}
}

func Test_absoluteLookup(t *testing.T) {
	t.Parallel()
	records := []*net.MX{{Host: "aspmx.l.google.com.", Pref: 1}}
	errLookup := errors.New("no answer")

	tcs := []struct {
		domain string
		exp    string
	}{
		// the root dot keeps the search domains of the host out of the query
		{"example.com", "example.com."},
		{"example.com.", "example.com."},
		{"sub.example.com", "sub.example.com."},
	}
	for _, tc := range tcs {
		t.Run(tc.domain, func(t *testing.T) {
			t.Parallel()
			var asked []string
			lookup := absoluteLookup(func(_ context.Context, name string) ([]*net.MX, error) {
				asked = append(asked, name)
				return records, errLookup
			})
			got, err := lookup(t.Context(), tc.domain)
			assert.Equal(t, records, got)
			assert.ErrorIs(t, err, errLookup)
			assert.Equal(t, []string{tc.exp}, asked)
		})
	}
}

func Test_emailDomain(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		email string
		exp   string
	}{
		{"user@example.com", "example.com"},
		{" User@Example.COM ", "example.com"},
		{"local+user@sub.example.com", "sub.example.com"},
	}
	for _, tc := range tcs {
		t.Run(tc.email, func(t *testing.T) {
			t.Parallel()
			domain, err := emailDomain(tc.email)
			require.NoError(t, err)
			assert.Equal(t, tc.exp, domain)
		})
	}

	for _, invalid := range []string{"", "example.com", "@example.com", "user@", "@", "a@b@example.com", "user@example.com@"} {
		t.Run("invalid_"+invalid, func(t *testing.T) {
			t.Parallel()
			domain, err := emailDomain(invalid)
			assert.EqualError(t, err, "invalid email")
			assert.Empty(t, domain)
		})
	}
}

func Test_idpFromMX(t *testing.T) {
	t.Parallel()
	const (
		google  = "aspmx.l.google.com."
		another = "mail.example.net."
	)
	errPartial := errors.New("lookup example.com: DNS response contained records which contain invalid names")

	tcs := []struct {
		name    string
		records []*net.MX
		err     error
		exp     pb.IDP_Enum
		expErr  string
	}{
		{
			name:    "google",
			records: []*net.MX{{Host: google, Pref: 1}, {Host: "alt1." + google, Pref: 5}},
			exp:     pb.IDP_Google,
		},
		{
			name:    "another_host",
			records: []*net.MX{{Host: another, Pref: 10}},
			exp:     pb.IDP_Undefined,
		},
		{
			// the known provider of the lowest preference value, in whatever
			// order the records come
			name:    "backup_at_google",
			records: []*net.MX{{Host: google, Pref: 20}, {Host: another, Pref: 10}},
			exp:     pb.IDP_Google,
		},
		{
			name: "no_records",
			exp:  pb.IDP_Undefined,
		},
		{
			// an answer of the DNS: the domain has no mail exchangers
			name: "not_found",
			err:  &net.DNSError{Err: "no such host", Name: "example.com", IsNotFound: true},
			exp:  pb.IDP_Undefined,
		},
		{
			// no answer of the DNS
			name:   "timeout",
			err:    &net.DNSError{Err: "i/o timeout", Name: "example.com", IsTimeout: true},
			expErr: "failed to lookup MX records of example.com: lookup example.com: i/o timeout",
		},
		{
			name:   "server_failure",
			err:    &net.DNSError{Err: "server misbehaving", Name: "example.com", IsTemporary: true},
			expErr: "failed to lookup MX records of example.com: lookup example.com: server misbehaving",
		},
		{
			// the resolver drops the invalid records and returns the others
			name:    "partial",
			records: []*net.MX{{Host: google, Pref: 1}},
			err:     errPartial,
			exp:     pb.IDP_Google,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			lookup := func(ctx context.Context, domain string) ([]*net.MX, error) {
				asked = append(asked, domain)
				// the query is bounded
				deadline, ok := ctx.Deadline()
				assert.True(t, ok)
				assert.LessOrEqual(t, time.Until(deadline), mxLookupTimeout)
				return tc.records, tc.err
			}
			given := append([]*net.MX(nil), tc.records...)

			idp, err := idpFromMX(t.Context(), lookup, "User@Example.com")
			if tc.expErr != "" {
				require.EqualError(t, err, tc.expErr)
				assert.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.exp, idp)
			assert.Equal(t, []string{"example.com"}, asked)
			assert.Equal(t, given, tc.records, "the records of the resolver keep their order")
		})
	}

	t.Run("invalid_email", func(t *testing.T) {
		t.Parallel()
		lookup := func(context.Context, string) ([]*net.MX, error) {
			assert.Fail(t, "nothing to look up")
			return nil, nil
		}
		// no address: it names no domain to ask the DNS for, which is no
		// failure of a lookup
		for _, email := range []string{"example.com", "@example.com", "a@b@example.com"} {
			idp, err := idpFromMX(t.Context(), lookup, email)
			assert.NoError(t, err, email)
			assert.Equal(t, pb.IDP_Undefined, idp, email)
		}
	})
}
