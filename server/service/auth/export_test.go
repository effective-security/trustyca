package auth

import (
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
