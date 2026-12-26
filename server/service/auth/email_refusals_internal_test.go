package auth

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_emailRefusals(t *testing.T) {
	t.Parallel()
	const ttl = time.Minute
	at := time.Now()
	r := newEmailRefusals(2, ttl, func() time.Time { return at })

	refused := func(email string) bool {
		found, _ := r.lookup(email)
		return found
	}
	// refuse is a login that asks the DB and is refused
	refuse := func(email string) {
		_, lookup := r.lookup(email)
		r.add(email, lookup)
	}

	const email = "a@x.test"
	assert.False(t, refused(email))

	// a refusal is kept under the address in lower case, for ttl
	refuse("A@x.test")
	assert.True(t, refused(email))
	assert.True(t, refused("A@X.TEST"))
	assert.False(t, refused("b@x.test"))
	at = at.Add(ttl - time.Nanosecond)
	assert.True(t, refused(email))
	at = at.Add(time.Nanosecond)
	assert.False(t, refused(email))
	assert.Zero(t, r.until.Len())

	// a refusal that is asked for does not last longer
	refuse(email)
	at = at.Add(ttl / 2)
	assert.True(t, refused(email))
	at = at.Add(ttl / 2)
	assert.False(t, refused(email))

	// the ttl starts when the login asks the DB, not when the DB answers
	_, lookup := r.lookup(email)
	at = at.Add(ttl / 2)
	r.add(email, lookup)
	assert.True(t, refused(email))
	at = at.Add(ttl / 2)
	assert.False(t, refused(email))
	// and an answer that comes after it is not kept at all
	_, lookup = r.lookup(email)
	at = at.Add(ttl)
	r.add(email, lookup)
	assert.False(t, refused(email))
	assert.Zero(t, r.until.Len())

	// an admitted address is forgotten, however it is written
	refuse(email)
	r.admit("A@X.test")
	assert.False(t, refused(email))
	// and an address nobody refused is admitted as well
	r.admit("c@x.test")

	// a login that asked the DB before an admission records no refusal,
	// the next one does
	_, lookup = r.lookup(email)
	r.admit(email)
	r.add(email, lookup)
	assert.False(t, refused(email))
	refuse(email)
	assert.True(t, refused(email))

	// at most 2 addresses: the one refused least recently goes
	refuse("b@x.test")
	refuse("c@x.test")
	assert.False(t, refused(email))
	assert.True(t, refused("b@x.test"))
	assert.True(t, refused("c@x.test"))
	assert.Equal(t, 2, r.until.Len())
}

// Test_emailRefusals_Reclaimed checks that a refusal nobody asks for again
// leaves the memory when it ends
func Test_emailRefusals_Reclaimed(t *testing.T) {
	t.Parallel()
	const ttl = 50 * time.Millisecond
	r := newEmailRefusals(maxRefusals, ttl, time.Now)
	for i := range 10 {
		email := fmt.Sprintf("user%d@x.test", i)
		_, lookup := r.lookup(email)
		r.add(email, lookup)
	}
	require.Equal(t, 10, r.until.Len())
	require.Eventually(t, func() bool {
		return r.until.Len() == 0
	}, 100*ttl, ttl/10)
}

// Test_emailRefusals_Race runs the logins by email of an address against
// its admission: whatever the order, no refusal that a login read before
// the admission is there after it.
func Test_emailRefusals_Race(t *testing.T) {
	t.Parallel()
	const (
		logins = 8
		rounds = 500
	)
	r := newEmailRefusals(maxRefusals, refusalTTL, time.Now)

	for round := range rounds {
		email := fmt.Sprintf("user%d@x.test", round)
		// invited is the DB: the invitation of the address
		var invited atomic.Bool

		var wg sync.WaitGroup
		for range logins {
			wg.Go(func() {
				refused, lookup := r.lookup(email)
				if !refused && !invited.Load() {
					r.add(email, lookup)
				}
			})
		}
		wg.Go(func() {
			invited.Store(true)
			r.admit(email)
		})
		wg.Wait()

		refused, _ := r.lookup(email)
		require.False(t, refused, "round %d", round)
	}
}
