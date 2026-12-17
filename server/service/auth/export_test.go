package auth

import "github.com/effective-security/porto/pkg/cache"

// WithCache returns a copy of the service that keeps its one-time codes in
// the given cache: the tests of a deployment without Redis
func (s *Service) WithCache(c cache.Provider) *Service {
	svc := *s
	svc.cache = c
	return &svc
}
