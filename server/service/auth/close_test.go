package auth_test

import (
	"bytes"
	"context"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serviceCreators are in the stack of a goroutine that the auth service, or a
// memory of golang-lru that it made, started
var serviceCreators = []string{
	"created by github.com/effective-security/trustyca/server/service/auth.",
	"created by github.com/hashicorp/golang-lru/",
}

// serviceGoroutines returns the number of goroutines of the process that
// serviceCreators started
func serviceGoroutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	// the stacks of all goroutines, a blank line between two
	require.NoError(t, pprof.Lookup("goroutine").WriteTo(&stacks, 2))
	count := 0
	for stack := range strings.SplitSeq(stacks.String(), "\n\n") {
		for _, creator := range serviceCreators {
			if strings.Contains(stack, creator) {
				count++
			}
		}
	}
	return count
}

// factoryServer is the server of a service that a test builds with its Factory
type factoryServer struct {
	gserver.GServer
	service *auth.Service
}

func (s *factoryServer) AddService(svc gserver.Service) {
	s.service = svc.(*auth.Service)
}

// newFactoryService returns a service that its Factory builds, over the DB of
// the tests, with a client that serves every address of the domain
func newFactoryService(t *testing.T, domain string) *auth.Service {
	t.Helper()
	provider, err := oauth2client.NewProvider(&oauth2client.Config{})
	require.NoError(t, err)
	require.NoError(t, provider.RegisterClient(&oauth2client.ClientConfig{
		ProviderID: strings.ToLower(pb.IDP_Google.String()),
		Domains:    []string{domain},
	}, true))
	mem := cache.NewMemoryProvider("close-test")
	t.Cleanup(func() { _ = mem.Close() })
	cfg := *testCfg
	cfg.Auth.AllowedDomains = []string{domain}

	server := &factoryServer{GServer: testServer}
	build, ok := auth.Factory(server).(func(
		*config.Configuration,
		*oauth2client.Provider,
		jwt.Parser,
		jwt.Signer,
		dataprotection.Provider,
		db.OrgsDb,
		cache.Provider,
		authctx.Authorizer,
	) error)
	require.True(t, ok)
	require.NoError(t, build(&cfg, provider, nil, nil, testDp, testDb, mem, nil))
	require.NotNil(t, server.service)
	return server.service
}

// TestService_Close_Goroutines checks that nothing a service starts outlives
// it, with what it remembers of the logins by email in use: the process has the
// goroutines it had before. A lookup after Close still answers. Not parallel:
// it counts the goroutines of the process.
func TestService_Close_Goroutines(t *testing.T) {
	const services = 3
	domain := newDomain()
	before := serviceGoroutines(t)
	for range services {
		service := newFactoryService(t, domain)
		email := emailAt(domain)
		_, err := service.AuthProviderForEmail(t.Context(), email)
		require.NoError(t, err)
		require.Equal(t, []string{email}, service.EmailMemory())

		service.Close()
		for _, address := range []string{email, emailAt(domain)} {
			cl, err := service.AuthProviderForEmail(t.Context(), address)
			require.NoError(t, err)
			assert.NotNil(t, cl)
		}
		service.Close()
	}
	require.Eventually(t, func() bool {
		return serviceGoroutines(t) <= before
	}, eventWait, eventTick, "the goroutines of a closed service remain")
}

// TestService_CloseRace closes a service, from several goroutines, under the
// logins by email that look their provider up
func TestService_CloseRace(t *testing.T) {
	t.Parallel()
	const (
		workers = 8
		rounds  = 50
		closers = 3
	)
	domain := newDomain()
	service := newFactoryService(t, domain)
	addresses := make([]string, workers)
	for i := range addresses {
		addresses[i] = emailAt(domain)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			<-start
			for i := range rounds {
				cl, err := service.AuthProviderForEmail(context.Background(), addresses[(w+i)%workers])
				assert.NoError(t, err)
				assert.NotNil(t, cl)
			}
		})
	}
	for range closers {
		wg.Go(func() {
			<-start
			service.Close()
		})
	}
	close(start)
	wg.Wait()
}
