package auth

import (
	"cmp"
	"context"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
)

const (
	// mxLookupTimeout bounds the DNS query for the mail exchangers of a login
	mxLookupTimeout = 3 * time.Second
	// rootDot ends an absolute DNS name
	rootDot = "."
)

// mxLookup resolves the mail exchangers of a domain, as
// net.Resolver.LookupMX does
type mxLookup func(ctx context.Context, domain string) ([]*net.MX, error)

// resolveMX asks the resolver of the host for the mail exchangers of a domain
func resolveMX(ctx context.Context, domain string) ([]*net.MX, error) {
	return absoluteLookup(net.DefaultResolver.LookupMX)(ctx, domain)
}

// absoluteLookup returns a lookup that asks for the domain as an absolute
// name, with the root dot. A resolver completes a name without it with the
// search domains of the host, before the name itself where `ndots` is high
// (a Kubernetes pod): the mail exchangers of another name would select the
// provider, and the queries that find nothing take the time of the lookup.
func absoluteLookup(lookup mxLookup) mxLookup {
	return func(ctx context.Context, domain string) ([]*net.MX, error) {
		return lookup(ctx, strings.TrimSuffix(domain, rootDot)+rootDot)
	}
}

// mxProviders are the names under which an identity provider receives the
// mail of the domains it hosts. A mail exchanger matches when it is the
// suffix or ends with "." and the suffix, whatever its case and with or
// without the root dot. Only an identity provider that hosts mail is here:
// add its names with its pb.IDP_Enum value.
var mxProviders = []struct {
	suffix   string
	provider pb.IDP_Enum
}{
	// Google Workspace: aspmx.l.google.com and altN.aspmx.l.google.com.
	// Gmail: gmail-smtp-in.l.google.com
	{
		suffix:   "l.google.com",
		provider: pb.IDP_Google,
	},
	// Google Workspace, the single record of the newer setup
	{
		suffix:   "smtp.google.com",
		provider: pb.IDP_Google,
	},
	// the legacy names: aspmx.googlemail.com
	{
		suffix:   "googlemail.com",
		provider: pb.IDP_Google,
	},
}

// idpFromMX returns the identity provider that receives the mail of the
// domain of the address: the one of its most preferred mail exchanger that
// belongs to a provider of mxProviders. pb.IDP_Undefined with no error says
// that the domain has mail exchangers and none of them is of a known
// provider. The query is bounded by mxLookupTimeout; a nil lookup is the
// resolver of the host.
func idpFromMX(ctx context.Context, lookup mxLookup, email string) (pb.IDP_Enum, error) {
	domain, err := emailDomain(email)
	if err != nil {
		return pb.IDP_Undefined, err
	}
	if lookup == nil {
		lookup = resolveMX
	}

	ctx, cancel := context.WithTimeout(ctx, mxLookupTimeout)
	defer cancel()

	records, err := lookup(ctx, domain)
	// the resolver returns the valid records of an answer along with the
	// error for the ones it dropped: only an answer with no record fails
	if err != nil && len(records) == 0 {
		return pb.IDP_Undefined, errors.Wrapf(err, "failed to lookup MX records of %s", domain)
	}

	records = slices.Clone(records)
	slices.SortStableFunc(records, func(a, b *net.MX) int {
		return cmp.Compare(a.Pref, b.Pref)
	})
	for _, mx := range records {
		if idp := idpForMXHost(mx.Host); idp != pb.IDP_Undefined {
			return idp, nil
		}
	}
	return pb.IDP_Undefined, nil
}

// emailDomain returns the domain of an address of the form local@domain, in
// lower case
func emailDomain(email string) (string, error) {
	local, domain, found := strings.Cut(strings.TrimSpace(email), "@")
	if !found || local == "" || domain == "" || strings.Contains(domain, "@") {
		return "", errors.New("invalid email")
	}
	return strings.ToLower(domain), nil
}

// idpForMXHost returns the identity provider the mail exchanger belongs to,
// or pb.IDP_Undefined
func idpForMXHost(host string) pb.IDP_Enum {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), rootDot))
	for _, p := range mxProviders {
		if host == p.suffix || strings.HasSuffix(host, rootDot+p.suffix) {
			return p.provider
		}
	}
	return pb.IDP_Undefined
}

// mxClients returns the clients that the mail exchangers of a domain can
// select, by provider: the providers of mxProviders that are configured,
// and for every domain. A provider that lists its domains is not here: the
// mail exchangers of another domain do not select it
// (oauth2client.Provider.Client).
func (s *Service) mxClients() map[pb.IDP_Enum]*oauth2client.Client {
	clients := map[pb.IDP_Enum]*oauth2client.Client{}
	for _, p := range mxProviders {
		if _, found := clients[p.provider]; found {
			continue
		}
		if cl := s.oauthProvider.Client(strings.ToLower(p.provider.String())); cl != nil {
			clients[p.provider] = cl
		}
	}
	return clients
}

// clientForMX returns the client of the identity provider that receives the
// mail of the domain of the address, or nil: the lookup failed, which is
// logged, the mail is with no known provider, or the provider is not
// configured or is limited to the domains of its own configuration. The
// DNS is not asked when no answer selects a client (mxClients).
func (s *Service) clientForMX(ctx context.Context, email string) *oauth2client.Client {
	clients := s.mxClients()
	if len(clients) == 0 {
		return nil
	}

	idp, err := idpFromMX(ctx, s.lookupMX, email)
	if err != nil {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "mx_lookup",
			"email", email,
			"err", err.Error())
		return nil
	}
	// nil for a provider that is not among the clients, and for none
	return clients[idp]
}
