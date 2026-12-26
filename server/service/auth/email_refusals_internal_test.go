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
	at := time.Unix(1_700_000_000, 0)
	r, err := newEmailRefusals(2, ttl, func() time.Time { return at })
	require.NoError(t, err)

	refused := func(email string) bool {
		found, _ := r.lookup(email)
		return found
	}
	// refuse is a login that asks the DB and is refused
	refuse := func(email string) {
		_, generation := r.lookup(email)
		r.add(email, generation)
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

	// an admitted address is forgotten, however it is written
	refuse(email)
	r.admit("A@X.test")
	assert.False(t, refused(email))
	// and an address nobody refused is admitted as well
	r.admit("c@x.test")

	// a login that asked the DB before an admission records no refusal,
	// the next one does
	_, generation := r.lookup(email)
	r.admit(email)
	r.add(email, generation)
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

	_, err = newEmailRefusals(0, ttl, time.Now)
	assert.EqualError(t, err, "unable to create the memory of refused emails: must provide a positive size")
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
	r, err := newEmailRefusals(maxRefusals, refusalTTL, time.Now)
	require.NoError(t, err)

	for round := range rounds {
		email := fmt.Sprintf("user%d@x.test", round)
		// invited is the DB: the invitation of the address
		var invited atomic.Bool

		var wg sync.WaitGroup
		for range logins {
			wg.Go(func() {
				refused, generation := r.lookup(email)
				if !refused && !invited.Load() {
					r.add(email, generation)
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
