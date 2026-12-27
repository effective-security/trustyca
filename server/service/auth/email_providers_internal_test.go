package auth

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_emailProviders covers the entries of the memory with a clock of the
// test: how long one is kept, which one goes when there is no room, and what a
// hit returns
func Test_emailProviders(t *testing.T) {
	t.Parallel()
	const (
		ttl   = time.Minute
		email = "a@x.test"
	)
	at := time.Now()
	p, err := newEmailProviders(2, ttl, func() time.Time { return at })
	require.NoError(t, err)
	first, second := new(oauth2client.Client), new(oauth2client.Client)
	has := func(email string) bool {
		cl, found := p.lookup(email)
		assert.Equal(t, found, cl != nil, email)
		return found
	}

	assert.False(t, has(email))
	p.add(email, first)
	cl, found := p.lookup(email)
	assert.True(t, found)
	assert.Same(t, first, cl)

	// a lookup does not extend the time of an entry
	at = at.Add(ttl - time.Second)
	assert.True(t, has(email))
	at = at.Add(time.Second)
	assert.False(t, has(email))
	assert.Zero(t, p.entries.Len())

	// a new selection replaces the entry and starts its time again
	p.add(email, first)
	at = at.Add(ttl - time.Second)
	p.add(email, second)
	at = at.Add(ttl - time.Second)
	cl, found = p.lookup(email)
	assert.True(t, found)
	assert.Same(t, second, cl)

	// at most 2 addresses: the one asked for least recently goes
	p.add("b@x.test", first)
	assert.True(t, has(email))
	p.add("c@x.test", first)
	assert.False(t, has("b@x.test"))
	assert.True(t, has(email))
	assert.True(t, has("c@x.test"))

	// an entry whose time is over goes with the next one that is kept, with
	// nothing that runs for it
	at = at.Add(time.Second)
	assert.Equal(t, 2, p.entries.Len())
	p.add("c@x.test", second)
	assert.Equal(t, []string{"c@x.test"}, p.entries.Keys())

	// or with the next lookup, of any address
	p.add("b@x.test", first)
	at = at.Add(ttl)
	assert.Equal(t, 2, p.entries.Len())
	assert.False(t, has("d@x.test"))
	assert.Zero(t, p.entries.Len())

	// a memory that holds nothing cannot be made
	_, err = newEmailProviders(0, ttl, time.Now)
	assert.Error(t, err)
}

// Test_emailProviders_Limits pins the size and the lifetime of the memory of
// an instance: 100 addresses, each for 5 minutes
func Test_emailProviders_Limits(t *testing.T) {
	t.Parallel()
	at := time.Now()
	p, err := newEmailProviders(maxEmailProviders, emailProviderTTL, func() time.Time { return at })
	require.NoError(t, err)
	client := new(oauth2client.Client)
	for i := range 101 {
		p.add(fmt.Sprintf("user%d@x.test", i), client)
	}
	assert.Equal(t, 100, p.entries.Len())
	_, found := p.lookup("user0@x.test")
	assert.False(t, found)

	at = at.Add(5*time.Minute - time.Nanosecond)
	_, found = p.lookup("user1@x.test")
	assert.True(t, found)
	at = at.Add(time.Nanosecond)
	_, found = p.lookup("user1@x.test")
	assert.False(t, found)
	assert.Zero(t, p.entries.Len())
}

// Test_emailProviders_Race uses the memory from many goroutines while its
// entries end and are pushed out, under the race detector
func Test_emailProviders_Race(t *testing.T) {
	t.Parallel()
	const (
		size    = 4
		workers = 8
		rounds  = 500
	)
	p, err := newEmailProviders(size, time.Microsecond, time.Now)
	require.NoError(t, err)
	client := new(oauth2client.Client)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range rounds {
				email := fmt.Sprintf("user%d@x.test", (w+i)%(2*size))
				if cl, found := p.lookup(email); found {
					assert.Same(t, client, cl)
				}
				p.add(email, client)
			}
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, p.entries.Len(), size)
}
