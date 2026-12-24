package appcontainer

import (
	"context"
	"sync"
	"time"

	"github.com/effective-security/porto/pkg/cache"
)

// memoryCleanInterval is how often the memory cache of a process drops its
// expired entries, such as the DPoP proofs, which are never read again
const memoryCleanInterval = time.Minute

// cleanedCache is a cache that drops its expired entries until it is closed:
// the memory provider keeps them otherwise
type cleanedCache struct {
	cache.Provider

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

// newCleanedCache starts the cleaning of the cache at the interval; Close
// stops it
func newCleanedCache(p cache.Provider, interval time.Duration) *cleanedCache {
	c := &cleanedCache{
		Provider: p,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go c.clean(interval)
	return c
}

func (c *cleanedCache) clean(interval time.Duration) {
	defer close(c.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.CleanExpired(context.Background())
		}
	}
}

// Close stops the cleaning, waits for its last run and closes the cache
func (c *cleanedCache) Close() error {
	c.stopOnce.Do(func() { close(c.stop) })
	<-c.done
	return c.Provider.Close()
}
