package auth

import (
	"context"
	"net"
	"slices"
	"time"
	"unsafe"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
)

// WithCache returns a copy of the service that keeps its one-time codes in
// the given cache: the tests of a deployment without Redis
func (s *Service) WithCache(c cache.Provider) *Service {
	svc := *s
	svc.cache = c
	return &svc
}

// WithMXLookup returns a copy of the service that resolves the mail
// exchangers of a login by email with the given lookup. The copy shares the
// remembered providers of the addresses: use an address of its own for each
// case.
func (s *Service) WithMXLookup(lookup func(ctx context.Context, domain string) ([]*net.MX, error)) *Service {
	svc := *s
	svc.lookupMX = lookup
	return &svc
}

// SetMXLookup replaces the lookup of the mail exchangers of the service
// itself, so that no test asks the DNS
func (s *Service) SetMXLookup(lookup func(ctx context.Context, domain string) ([]*net.MX, error)) {
	s.lookupMX = lookup
}

// WithDPoPReplay returns a copy of the service that records the proofs of the
// logins in the given store, at most limit of them at a time
func (s *Service) WithDPoPReplay(store dpop.ReplayStore, limit int) (*Service, error) {
	replay, err := newLoginReplay(store, limit)
	if err != nil {
		return nil, err
	}
	svc := *s
	svc.dpopReplay = replay
	return &svc, nil
}

// WithOAuthProvider returns a copy of the service with the given OAuth2
// clients in place of those of the configuration
func (s *Service) WithOAuthProvider(p *oauth2client.Provider) *Service {
	svc := *s
	svc.oauthProvider = p
	return &svc
}

// WithIdpTimeout returns a copy of the service that ends a call to an
// identity provider after the given time, in place of idpAPITimeout
func (s *Service) WithIdpTimeout(limit time.Duration) *Service {
	svc := *s
	svc.idpTimeout = limit
	return &svc
}

// RefusalTTL is how long the service remembers that an address is not
// admitted to the login by email
const RefusalTTL = refusalTTL

// WithDb returns a copy of the service over the given DB. The copy shares
// the remembered providers and refusals of the logins by email: use an
// address of its own for each case.
func (s *Service) WithDb(d db.OrgsDb) *Service {
	svc := *s
	svc.db = d
	return &svc
}

// SetDb replaces the DB of the service itself, so that the tests know the
// events it records
func (s *Service) SetDb(d db.OrgsDb) {
	s.db = d
}

// WithEmailMemory returns a copy of the service that remembers the
// providers and the refusals of the logins by email on its own, as another
// instance does, and takes the time from now
func (s *Service) WithEmailMemory(now func() time.Time) (*Service, error) {
	refused, err := newEmailRefusals(maxRefusals, refusalTTL, now)
	if err != nil {
		return nil, err
	}
	providers, err := newEmailProviders(maxEmailProviders, emailProviderTTL, now)
	if err != nil {
		return nil, err
	}
	svc := *s
	svc.emailProviders = providers
	svc.refusedEmails = refused
	return &svc, nil
}

// EmailMemory returns the addresses the service remembers of the logins by
// email, as it keeps them: those whose provider it keeps and the refused
// ones, ended or not
func (s *Service) EmailMemory() []string {
	p, r := s.emailProviders, s.refusedEmails
	p.mu.Lock()
	defer p.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Concat(p.entries.Keys(), r.until.Keys())
}

// PartOf reports whether the bytes of sub are bytes of s and not a copy of
// them: kept, sub keeps the whole of s in memory
func PartOf(sub, s string) bool {
	if sub == "" || s == "" {
		return false
	}
	at := uintptr(unsafe.Pointer(unsafe.StringData(sub)))
	start := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return at >= start && at < start+uintptr(len(s))
}

// ReasonRequestEnded is the log reason of a login by email whose request
// ended before the DB answered
const ReasonRequestEnded = reasonRequestEnded

// discoveryServer is the server of a service with another discovery
type discoveryServer struct {
	gserver.GServer
	disco discovery.Discovery
}

func (d *discoveryServer) Discovery() discovery.Discovery {
	return d.disco
}

// WithDiscovery returns a copy of the service on a server with the given
// discovery: the services of the other listeners of its process
func (s *Service) WithDiscovery(d discovery.Discovery) *Service {
	svc := *s
	svc.server = &discoveryServer{
		GServer: s.server,
		disco:   d,
	}
	return &svc
}
