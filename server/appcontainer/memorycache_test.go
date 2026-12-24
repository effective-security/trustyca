package appcontainer

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingCache counts the calls of CleanExpired
type countingCache struct {
	cache.Provider
	cleaned atomic.Int32
}

func (c *countingCache) CleanExpired(ctx context.Context) {
	c.cleaned.Add(1)
	c.Provider.CleanExpired(ctx)
}

// TestCleanedCache covers the memory cache of a process: its expired entries
// are dropped until it is closed
func TestCleanedCache(t *testing.T) {
	t.Parallel()
	counting := &countingCache{Provider: cache.NewMemoryProvider("/test")}
	c := newCleanedCache(counting, time.Millisecond)
	require.Eventually(t, func() bool { return counting.cleaned.Load() > 1 }, 5*time.Second, time.Millisecond)

	ctx := context.Background()
	stored, err := c.SetIfAbsent(ctx, "key", time.Hour)
	require.NoError(t, err)
	assert.True(t, stored)
	stored, err = c.SetIfAbsent(ctx, "key", time.Hour)
	require.NoError(t, err)
	assert.False(t, stored)

	require.NoError(t, c.Close())
	after := counting.cleaned.Load()
	require.NoError(t, c.Close(), "closed twice")
	assert.Equal(t, after, counting.cleaned.Load(), "Close waits for the last run")
}

// TestProvideCache_Memory covers the cache of a deployment without Redis: the
// closer of the process stops its cleaning
func TestProvideCache_Memory(t *testing.T) {
	t.Parallel()
	closer := NewCloser(1)
	c, err := provideCache(&config.Configuration{}, closer)
	require.NoError(t, err)
	assert.True(t, c.IsLocal())
	assert.IsType(t, &cleanedCache{}, c)
	require.NoError(t, closer.Close())

	_, err = provideCache(&config.Configuration{Cache: config.Cache{Provider: "other"}}, nil)
	assert.EqualError(t, err, "unsupported cache provider: other")
}
