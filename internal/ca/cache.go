package ca

import (
	"sync"
	"time"
)

const (
	// cacheSweeps is the number of times in a TTL that a cache removes its
	// expired entries: an entry leaves the memory, and its eviction is
	// told, within a hundredth of the TTL after it expired
	cacheSweeps = 100
	// minSweepInterval is the shortest time between two removals of the
	// expired entries, for a TTL that is shorter than cacheSweeps of it
	minSweepInterval = time.Millisecond
)

// ttlCache keeps a limited number of values, each for a limited time, and
// can be stopped. It takes the place of expirable.LRU of golang-lru, whose
// goroutine nothing stops, and keeps what the registry and the key providers
// of the orgs rely on:
//
//   - a value is found for the TTL after it was added (Add), whatever reads
//     it meanwhile: Get and Peek do not find an entry that has expired, and
//     Values does not list it. The entry itself stays, counted by Len and
//     listed by Keys, until the cache removes it, which it does within a
//     hundredth of the TTL (sweep), or until Add replaces its value;
//   - with more entries than the size, the least recently used one is
//     evicted: Add and Get use an entry, Peek, Keys and Values do not;
//   - onEvict is told of every entry that leaves the cache without being
//     replaced: evicted by the size, expired and removed, removed by Remove,
//     Purge or Close. It is not told of a value that Add replaces under its
//     key. It is called under the lock of the cache, so an entry is in the
//     cache or its eviction was told, never neither, and it must not call
//     the cache;
//   - Keys and Values go from the least to the most recently used entry.
//
// A size of zero or less does not limit the number, and a TTL of zero or less
// does not expire: then no goroutine is started. Otherwise the cache runs one
// goroutine, which Close stops. A closed cache holds nothing and keeps
// nothing: Add drops its value, without a call of onEvict.
//
// What it does not have of expirable.LRU: Values has no zero value in the
// place of an expired entry, and nothing changes the size. Two more things
// differ, and nothing relies on either: Purge and Close tell the evictions
// from the least to the most recently used entry, where expirable.LRU had no
// order, and a TTL of less than zero does not expire, where expirable.LRU
// kept such a value for ten years.
//
// It is safe for concurrent use.
type ttlCache[K comparable, V any] struct {
	// mu guards everything below it
	mu      sync.Mutex
	size    int
	ttl     time.Duration
	onEvict func(key K, value V)
	// now is the clock: time.Now, and another one in a test. It does not
	// change.
	now   func() time.Time
	items map[K]*cacheEntry[K, V]
	// root is the head of two rings of the entries: by use (next is the
	// least recently used entry, prev the most recently used one) and by
	// the time of their Add (later is the entry that expires first,
	// earlier the one that expires last)
	root   cacheEntry[K, V]
	closed bool

	// stop ends the goroutine that removes the expired entries, and done
	// is closed when it has ended; done is closed from the start when the
	// cache has none
	stop chan struct{}
	done chan struct{}
}

// cacheEntry is a value of a ttlCache with its links in the two rings
type cacheEntry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
	// prev and next are the neighbors by use
	prev, next *cacheEntry[K, V]
	// earlier and later are the neighbors by the time of Add
	earlier, later *cacheEntry[K, V]
}

// newTTLCache returns a cache of at most size values, each kept for the TTL,
// that tells onEvict, when it is not nil, of the entries that leave it.
// Close it to stop its goroutine.
func newTTLCache[K comparable, V any](size int, onEvict func(key K, value V), ttl time.Duration) *ttlCache[K, V] {
	var interval time.Duration
	if ttl > 0 {
		interval = max(ttl/cacheSweeps, minSweepInterval)
	}
	return newClockedCache(size, onEvict, ttl, time.Now, interval)
}

// newClockedCache is newTTLCache with the clock of the cache, which never
// goes back, and the time between two removals of its expired entries. With
// an interval of zero the cache starts no goroutine, and only sweep removes
// them: a test has both.
func newClockedCache[K comparable, V any](size int, onEvict func(key K, value V), ttl time.Duration, now func() time.Time, interval time.Duration) *ttlCache[K, V] {
	c := &ttlCache[K, V]{
		size:    max(size, 0),
		ttl:     max(ttl, 0),
		onEvict: onEvict,
		now:     now,
		items:   make(map[K]*cacheEntry[K, V]),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	c.root.prev, c.root.next = &c.root, &c.root
	c.root.earlier, c.root.later = &c.root, &c.root
	if c.ttl == 0 || interval <= 0 {
		close(c.done)
		return c
	}
	go c.run(interval)
	return c
}

// run removes the expired entries at every interval, until Close
func (c *ttlCache[K, V]) run(interval time.Duration) {
	defer close(c.done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			c.sweep()
		}
	}
}

// sweep removes the entries that have expired, and tells their eviction
func (c *ttlCache[K, V]) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ttl == 0 {
		return
	}
	now := c.now()
	// the entries expire in the order of the ring
	for e := c.root.later; e != &c.root && now.After(e.expires); e = c.root.later {
		c.evict(e)
	}
}

// Add keeps the value under the key for the TTL, as the most recently used
// entry. It replaces the value of the key without telling onEvict, and
// evicts the least recently used entry when the cache is over its size. A
// closed cache drops the value, and Add reports that: it returns whether the
// cache keeps the value, so a caller that adds beside Close knows who holds
// it.
func (c *ttlCache[K, V]) Add(key K, value V) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	var expires time.Time
	if c.ttl > 0 {
		expires = c.now().Add(c.ttl)
	}
	if e, ok := c.items[key]; ok {
		e.value = value
		e.expires = expires
		c.unlink(e)
		c.link(e)
		return true
	}
	e := &cacheEntry[K, V]{
		key:     key,
		value:   value,
		expires: expires,
	}
	c.items[key] = e
	c.link(e)
	if c.size > 0 && len(c.items) > c.size {
		c.evict(c.root.next)
	}
	return true
}

// Get returns the value of the key and makes its entry the most recently
// used one; an entry that has expired is not found
func (c *ttlCache[K, V]) Get(key K) (value V, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || c.expired(e) {
		return value, false
	}
	if e.next != &c.root {
		// to the end of the ring by use; its place by age stays. The entry
		// that was used last is there already: many readers of one key
		// write nothing.
		e.prev.next, e.next.prev = e.next, e.prev
		e.prev, e.next = c.root.prev, &c.root
		e.prev.next, c.root.prev = e, e
	}
	return e.value, true
}

// Peek returns the value of the key and does not use its entry; an entry
// that has expired is not found
func (c *ttlCache[K, V]) Peek(key K) (value V, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || c.expired(e) {
		return value, false
	}
	return e.value, true
}

// Remove removes the entry of the key, expired or not, tells its eviction
// and reports whether there was one
func (c *ttlCache[K, V]) Remove(key K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if ok {
		c.evict(e)
	}
	return ok
}

// Keys returns the keys of the entries, the expired ones that are not
// removed yet too, from the least to the most recently used one
func (c *ttlCache[K, V]) Keys() []K {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]K, 0, len(c.items))
	for e := c.root.next; e != &c.root; e = e.next {
		keys = append(keys, e.key)
	}
	return keys
}

// Values returns the values of the entries that have not expired, from the
// least to the most recently used one
func (c *ttlCache[K, V]) Values() []V {
	c.mu.Lock()
	defer c.mu.Unlock()
	values := make([]V, 0, len(c.items))
	var now time.Time
	if c.ttl > 0 {
		now = c.now()
	}
	for e := c.root.next; e != &c.root; e = e.next {
		if c.ttl > 0 && now.After(e.expires) {
			continue
		}
		values = append(values, e.value)
	}
	return values
}

// Len returns the number of entries, the expired ones that are not removed
// yet too
func (c *ttlCache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// Purge removes every entry and tells its eviction, from the least to the
// most recently used one
func (c *ttlCache[K, V]) Purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.purge()
}

// Close removes every entry, as Purge does, and stops the goroutine of the
// cache; it returns when the goroutine has ended, so onEvict is not called
// after it. The cache then keeps nothing. Later and concurrent calls wait
// for the first one.
func (c *ttlCache[K, V]) Close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.purge()
		close(c.stop)
	}
	c.mu.Unlock()
	// not under the lock: the goroutine takes it to end a removal
	<-c.done
}

// purge is Purge under the lock
func (c *ttlCache[K, V]) purge() {
	for e := c.root.next; e != &c.root; e = c.root.next {
		c.evict(e)
	}
}

// expired reports whether the entry is past its TTL; the caller holds the
// lock
func (c *ttlCache[K, V]) expired(e *cacheEntry[K, V]) bool {
	return c.ttl > 0 && c.now().After(e.expires)
}

// link adds the entry to the two rings as the most recently used one and
// the last to expire: the clock does not go back, so the entries expire in
// the order of their Add. The caller holds the lock.
func (c *ttlCache[K, V]) link(e *cacheEntry[K, V]) {
	e.prev, e.next = c.root.prev, &c.root
	e.prev.next, c.root.prev = e, e
	e.earlier, e.later = c.root.earlier, &c.root
	e.earlier.later, c.root.earlier = e, e
}

// unlink takes the entry out of the two rings; the caller holds the lock
func (c *ttlCache[K, V]) unlink(e *cacheEntry[K, V]) {
	e.prev.next, e.next.prev = e.next, e.prev
	e.earlier.later, e.later.earlier = e.later, e.earlier
	e.prev, e.next, e.earlier, e.later = nil, nil, nil, nil
}

// evict removes the entry and tells onEvict; the caller holds the lock
func (c *ttlCache[K, V]) evict(e *cacheEntry[K, V]) {
	c.unlink(e)
	delete(c.items, e.key)
	if c.onEvict != nil {
		c.onEvict(e.key, e.value)
	}
}
