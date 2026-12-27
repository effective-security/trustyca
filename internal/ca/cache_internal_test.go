package ca

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testClock is the clock of a cache in a test: it only moves when the test
// moves it
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Unix(1_700_000_000, 0)}
}

// Now returns the time of the clock
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// eviction is what a cache told its onEvict
type eviction struct {
	key   string
	value int
}

// evictions records what a cache tells of the entries that leave it
type evictions struct {
	mu   sync.Mutex
	list []eviction
	// unlocked is set when a call found the lock of the cache free
	unlocked bool
	cache    *ttlCache[string, int]
}

func (e *evictions) add(key string, value int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, eviction{
		key:   key,
		value: value,
	})
	if e.cache != nil && e.cache.mu.TryLock() {
		e.unlocked = true
		e.cache.mu.Unlock()
	}
}

// take returns what was told since the last call
func (e *evictions) take() []eviction {
	e.mu.Lock()
	defer e.mu.Unlock()
	list := e.list
	e.list = nil
	return list
}

// testCacheTTL is the TTL of the caches of these tests
const testCacheTTL = time.Minute

// manualCache returns a cache with the clock of the test and no goroutine:
// only sweep removes its expired entries
func manualCache(size int, ttl time.Duration) (*ttlCache[string, int], *testClock, *evictions) {
	clock := newTestClock()
	told := new(evictions)
	c := newClockedCache(size, told.add, ttl, clock.Now, 0)
	told.cache = c
	return c, clock, told
}

// TestTTLCache_Expiry covers the time an entry is found for: the TTL after
// its Add, whatever reads it. An expired entry is found by nothing and stays,
// untold, until the cache removes it.
func TestTTLCache_Expiry(t *testing.T) {
	t.Parallel()
	c, clock, told := manualCache(0, testCacheTTL)
	c.Add("a", 1)
	clock.Advance(testCacheTTL / 2)
	c.Add("b", 2)

	// a read does not renew the entry
	clock.Advance(testCacheTTL / 2)
	v, ok := c.Get("a")
	require.True(t, ok, "found until the TTL has passed")
	assert.Equal(t, 1, v)
	v, ok = c.Peek("a")
	require.True(t, ok)
	assert.Equal(t, 1, v)

	clock.Advance(time.Nanosecond)
	_, ok = c.Get("a")
	assert.False(t, ok, "Get finds no expired entry")
	_, ok = c.Peek("a")
	assert.False(t, ok, "Peek finds no expired entry")
	v, ok = c.Get("b")
	require.True(t, ok)
	assert.Equal(t, 2, v)

	// the expired entry is still there, and nothing was told
	assert.Equal(t, 2, c.Len())
	assert.Equal(t, []string{"a", "b"}, c.Keys())
	assert.Equal(t, []int{2}, c.Values(), "Values lists no expired entry, and no zero value in its place")
	assert.Empty(t, told.take())

	c.sweep()
	assert.Equal(t, []eviction{{key: "a", value: 1}}, told.take())
	assert.Equal(t, 1, c.Len())
	assert.Equal(t, []string{"b"}, c.Keys())

	// nothing is left to remove until the next entry expires
	c.sweep()
	assert.Empty(t, told.take())
	clock.Advance(testCacheTTL)
	c.sweep()
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take())
	assert.Zero(t, c.Len())
	assert.False(t, told.unlocked, "onEvict is called under the lock of the cache")
}

// TestTTLCache_AddReplaces covers an Add under a key that the cache has: the
// value is replaced and found for another TTL, and onEvict is not told of the
// former value, expired or not
func TestTTLCache_AddReplaces(t *testing.T) {
	t.Parallel()
	c, clock, told := manualCache(0, testCacheTTL)
	c.Add("a", 1)
	c.Add("b", 2)
	clock.Advance(testCacheTTL - time.Second)
	c.Add("a", 10)
	assert.Empty(t, told.take(), "a replaced value is not told")
	assert.Equal(t, []string{"b", "a"}, c.Keys(), "Add uses the entry")

	// b expires, the entry that was added again does not
	clock.Advance(2 * time.Second)
	c.sweep()
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take())
	v, ok := c.Get("a")
	require.True(t, ok)
	assert.Equal(t, 10, v)

	// over an entry that has expired and is not removed yet
	clock.Advance(testCacheTTL)
	_, ok = c.Get("a")
	require.False(t, ok)
	c.Add("a", 100)
	assert.Empty(t, told.take())
	c.sweep()
	assert.Empty(t, told.take(), "the entry is not expired any more")
	v, ok = c.Get("a")
	require.True(t, ok)
	assert.Equal(t, 100, v)
	assert.Equal(t, 1, c.Len())
}

// TestTTLCache_EvictionOrder covers the size: the least recently used entry
// is evicted, Add and Get use an entry, and Peek, Keys, Values and Len do not
func TestTTLCache_EvictionOrder(t *testing.T) {
	t.Parallel()
	c, _, told := manualCache(3, testCacheTTL)
	c.Add("a", 1)
	c.Add("b", 2)
	c.Add("c", 3)
	assert.Empty(t, told.take(), "the cache is not over its size")
	assert.Equal(t, []string{"a", "b", "c"}, c.Keys())
	assert.Equal(t, []int{1, 2, 3}, c.Values())

	_, ok := c.Get("a")
	require.True(t, ok)
	_, ok = c.Peek("b")
	require.True(t, ok)
	_ = c.Keys()
	_ = c.Values()
	_ = c.Len()
	assert.Equal(t, []string{"b", "c", "a"}, c.Keys(), "from the least to the most recently used")
	assert.Equal(t, []int{2, 3, 1}, c.Values())
	// the entry that was used last stays where it is, and the others too
	for range 2 {
		value, ok := c.Get("a")
		require.True(t, ok)
		assert.Equal(t, 1, value)
	}
	assert.Equal(t, []string{"b", "c", "a"}, c.Keys())
	_, ok = c.Get("c")
	require.True(t, ok)
	assert.Equal(t, []string{"b", "a", "c"}, c.Keys())
	_, ok = c.Get("a")
	require.True(t, ok)
	assert.Equal(t, []string{"b", "c", "a"}, c.Keys())

	c.Add("d", 4)
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take(), "b was only peeked at")
	assert.Equal(t, []string{"c", "a", "d"}, c.Keys())

	c.Add("c", 30)
	c.Add("e", 5)
	assert.Equal(t, []eviction{{key: "a", value: 1}}, told.take(), "Add used c")
	assert.Equal(t, []string{"d", "c", "e"}, c.Keys())
	assert.Equal(t, []int{4, 30, 5}, c.Values())
	assert.Equal(t, 3, c.Len())
	assert.False(t, told.unlocked, "onEvict is called under the lock of the cache")
}

// TestTTLCache_UsedAndExpired covers the two orders together: an entry that is
// used keeps its time to expire, and one that is evicted by the size is not
// told again when its time comes
func TestTTLCache_UsedAndExpired(t *testing.T) {
	t.Parallel()
	c, clock, told := manualCache(2, testCacheTTL)
	c.Add("a", 1)
	clock.Advance(time.Second)
	c.Add("b", 2)
	_, ok := c.Get("a")
	require.True(t, ok)
	clock.Advance(time.Second)
	c.Add("c", 3)
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take(), "a was used after b")

	// a is the first to expire though it was used last of the two
	clock.Advance(testCacheTTL - time.Second)
	c.sweep()
	assert.Equal(t, []eviction{{key: "a", value: 1}}, told.take())
	clock.Advance(testCacheTTL)
	c.sweep()
	assert.Equal(t, []eviction{{key: "c", value: 3}}, told.take(), "b is not told twice")
	assert.Zero(t, c.Len())
}

// TestTTLCache_Remove covers what removes entries by hand: Remove and Purge
// tell onEvict, of an expired entry too
func TestTTLCache_Remove(t *testing.T) {
	t.Parallel()
	c, clock, told := manualCache(0, testCacheTTL)
	c.Add("a", 1)
	c.Add("b", 2)
	c.Add("c", 3)
	assert.True(t, c.Remove("b"))
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take())
	assert.False(t, c.Remove("b"))
	assert.False(t, c.Remove("none"))
	assert.Empty(t, told.take())
	_, ok := c.Get("b")
	assert.False(t, ok)

	clock.Advance(testCacheTTL + time.Second)
	assert.True(t, c.Remove("a"), "an expired entry is removed, and told")
	assert.Equal(t, []eviction{{key: "a", value: 1}}, told.take())

	c.Add("d", 4)
	c.Purge()
	assert.Equal(t, []eviction{{key: "c", value: 3}, {key: "d", value: 4}}, told.take(), "from the least recently used")
	assert.Zero(t, c.Len())
	assert.Empty(t, c.Keys())
	assert.Empty(t, c.Values())
	c.sweep()
	c.Purge()
	assert.Empty(t, told.take())

	// the cache goes on after Purge
	c.Add("e", 5)
	v, ok := c.Get("e")
	require.True(t, ok)
	assert.Equal(t, 5, v)
	assert.False(t, told.unlocked, "onEvict is called under the lock of the cache")
}

// TestTTLCache_NoLimits covers a cache without a size or without a TTL: a
// value of zero or less does not limit, and a cache whose entries do not
// expire starts no goroutine
func TestTTLCache_NoLimits(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, -1} {
		clock := newTestClock()
		told := new(evictions)
		c := newClockedCache(limit, told.add, time.Duration(limit), clock.Now, time.Millisecond)
		select {
		case <-c.done:
		default:
			require.Fail(t, "a cache without a TTL runs a goroutine")
		}
		const entries = 2 * DefaultCacheSize
		for i := range entries {
			c.Add(string(rune(i)), i)
		}
		clock.Advance(1000 * time.Hour)
		c.sweep()
		assert.Equal(t, entries, c.Len())
		assert.Len(t, c.Values(), entries)
		v, ok := c.Get(string(rune(0)))
		require.True(t, ok)
		assert.Equal(t, 0, v)
		assert.Empty(t, told.take(), "nothing is evicted and nothing expires")
		c.Close()
		assert.Len(t, told.take(), entries)
	}

	// without an onEvict nothing is told
	c := newTTLCache[string, int](1, nil, 0)
	c.Add("a", 1)
	c.Add("b", 2)
	assert.True(t, c.Remove("b"))
	c.Add("c", 3)
	c.Purge()
	c.Close()
	assert.Zero(t, c.Len())
}

// TestTTLCache_Sweeps covers the goroutine of a cache: it removes the
// expired entries and tells their eviction on its own, and Close ends it
func TestTTLCache_Sweeps(t *testing.T) {
	t.Parallel()
	clock := newTestClock()
	told := new(evictions)
	c := newClockedCache(0, told.add, testCacheTTL, clock.Now, time.Millisecond)
	told.cache = c
	c.Add("a", 1)
	clock.Advance(testCacheTTL / 2)
	c.Add("b", 2)
	clock.Advance(testCacheTTL/2 + time.Second)
	require.Eventually(t, func() bool {
		return c.Len() == 1
	}, 10*time.Second, time.Millisecond, "the expired entry is removed with no call of the cache")
	assert.Equal(t, []eviction{{key: "a", value: 1}}, told.take())
	assert.Equal(t, []string{"b"}, c.Keys())

	c.Close()
	select {
	case <-c.done:
	default:
		require.Fail(t, "Close returned before the goroutine ended")
	}
	assert.Equal(t, []eviction{{key: "b", value: 2}}, told.take(), "Close tells what the cache held")
	assert.False(t, told.unlocked, "onEvict is called under the lock of the cache")
}

// TestTTLCache_ShortTTL covers a TTL that is shorter than the number of
// removals in it: the cache is built, and removes its entries
func TestTTLCache_ShortTTL(t *testing.T) {
	t.Parallel()
	c := newTTLCache[string, int](0, nil, time.Nanosecond)
	t.Cleanup(c.Close)
	c.Add("a", 1)
	require.Eventually(t, func() bool {
		return c.Len() == 0
	}, 10*time.Second, time.Millisecond)
	_, ok := c.Get("a")
	assert.False(t, ok)
}

// TestTTLCache_Close covers a closed cache: Close tells what the cache held,
// and the cache then holds nothing, keeps nothing and tells nothing
func TestTTLCache_Close(t *testing.T) {
	t.Parallel()
	clock := newTestClock()
	told := new(evictions)
	c := newClockedCache(2, told.add, testCacheTTL, clock.Now, time.Millisecond)
	told.cache = c
	c.Add("a", 1)
	c.Add("b", 2)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(c.Close)
	}
	wg.Wait()
	c.Close()
	assert.Equal(t, []eviction{{key: "a", value: 1}, {key: "b", value: 2}}, told.take(), "told once, whoever closes")

	c.Add("c", 3)
	_, ok := c.Get("c")
	assert.False(t, ok, "a closed cache keeps nothing")
	_, ok = c.Peek("a")
	assert.False(t, ok)
	assert.False(t, c.Remove("a"))
	assert.Zero(t, c.Len())
	assert.Empty(t, c.Keys())
	assert.Empty(t, c.Values())
	c.Purge()
	c.sweep()
	clock.Advance(2 * testCacheTTL)
	c.sweep()
	assert.Empty(t, told.take(), "a value that a closed cache drops is not told")
	assert.False(t, told.unlocked, "onEvict is called under the lock of the cache")
}

// TestTTLCache_Race uses a cache from many goroutines while its entries
// expire and are evicted, and purges and closes it under them: for the race
// detector. The closed cache holds nothing.
func TestTTLCache_Race(t *testing.T) {
	t.Parallel()
	const (
		workers = 8
		keys    = 64
		rounds  = 2000
	)
	var mu sync.Mutex
	told := map[int]int{}
	c := newTTLCache(keys/2, func(key, _ int) {
		mu.Lock()
		defer mu.Unlock()
		told[key]++
	}, 2*time.Millisecond)

	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				key := (w*31 + i) % keys
				switch i % 8 {
				case 0, 1, 2:
					c.Add(key, i)
				case 3:
					c.Remove(key)
				case 4:
					_, _ = c.Peek(key)
				case 5:
					_ = c.Keys()
					_ = c.Len()
				case 6:
					_ = c.Values()
				default:
					_, _ = c.Get(key)
				}
				if w == 0 && i == rounds/2 {
					c.Purge()
				}
				if w == 1 && i == rounds*3/4 {
					c.Close()
				}
			}
		})
	}
	wg.Wait()
	c.Close()
	assert.Zero(t, c.Len())
	assert.Empty(t, c.Values())
	mu.Lock()
	defer mu.Unlock()
	assert.NotEmpty(t, told)
}
