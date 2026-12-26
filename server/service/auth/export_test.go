package auth

import (
	"context"
	"net"

	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/xpki/v2/jwt/dpop"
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
// cache of resolved addresses: use an address of its own for each case.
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
