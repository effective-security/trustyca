package auth

import (
	"fmt"
	"strings"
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
	r, err := newEmailRefusals(2, ttl, func() time.Time { return at })
	require.NoError(t, err)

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

	// a refusal is kept for ttl, under the address as it is given: the
	// service gives it in one form
	refuse(email)
	assert.True(t, refused(email))
	assert.False(t, refused("A@x.test"))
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

	// an admitted address is forgotten
	refuse(email)
	r.admit(email)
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

	// at most 2 addresses: the one asked for least recently goes
	refuse("b@x.test")
	assert.True(t, refused(email))
	refuse("c@x.test")
	assert.False(t, refused("b@x.test"))
	assert.True(t, refused(email))
	assert.True(t, refused("c@x.test"))
	assert.Equal(t, 2, r.until.Len())

	// a memory that holds nothing cannot be made
	_, err = newEmailRefusals(0, ttl, time.Now)
	assert.Error(t, err)
}

// Test_emailRefusals_Admit checks what an admission costs the memory: a
// login by email that the DB admits calls admit every time, for an address
// that was mostly never refused. It keeps nothing for such an address, and
// it still stops a refusal that was being read.
func Test_emailRefusals_Admit(t *testing.T) {
	t.Parallel()
	const (
		size     = 4
		admitted = 10 * size
		refused  = "refused@x.test"
		reading  = "reading@x.test"
	)
	at := time.Now()
	r, err := newEmailRefusals(size, time.Minute, func() time.Time { return at })
	require.NoError(t, err)

	_, lookup := r.lookup(refused)
	r.add(refused, lookup)
	require.Equal(t, []string{refused}, r.until.Keys())

	// a refusal of another address is being read
	_, lookup = r.lookup(reading)
	for i := range admitted {
		r.admit(fmt.Sprintf("user%d@x.test", i))
	}
	// more admissions than the memory has room for: nothing was added, and
	// the refusal of another address was not pushed out
	assert.Equal(t, []string{refused}, r.until.Keys())
	assert.Equal(t, uint64(admitted), r.generation)
	found, _ := r.lookup(refused)
	assert.True(t, found)

	// the refusal that was being read is not kept: an address was admitted
	// since, and the memory does not know which
	r.add(reading, lookup)
	found, lookup = r.lookup(reading)
	assert.False(t, found)
	// the next one is
	r.add(reading, lookup)
	found, _ = r.lookup(reading)
	assert.True(t, found)

	// the admission of the refused address itself removes its refusal
	r.admit(refused)
	found, _ = r.lookup(refused)
	assert.False(t, found)
	assert.Equal(t, []string{reading}, r.until.Keys())
}

// Test_emailRefusals_Reclaimed checks that the refusals nobody asks for
// again leave the memory, with nothing that runs for it: the next refusal
// that is kept drops those whose time is over.
func Test_emailRefusals_Reclaimed(t *testing.T) {
	t.Parallel()
	const (
		ttl     = time.Minute
		refused = 10
	)
	start := time.Now()
	at := start
	r, err := newEmailRefusals(maxRefusals, ttl, func() time.Time { return at })
	require.NoError(t, err)
	refuse := func(email string) {
		_, lookup := r.lookup(email)
		r.add(email, lookup)
	}
	user := func(i int) string {
		return fmt.Sprintf("user%d@x.test", i)
	}

	// one refusal a second
	for i := range refused {
		at = start.Add(time.Duration(i) * time.Second)
		refuse(user(i))
	}
	require.Equal(t, refused, r.until.Len())

	// the time of the first half is over: they stay until a refusal is
	// kept, which drops them and no other
	const ended = refused / 2
	at = start.Add(ttl + (ended-1)*time.Second)
	assert.Equal(t, refused, r.until.Len())
	refuse("next@x.test")
	exp := []string{"next@x.test"}
	for i := ended; i < refused; i++ {
		exp = append(exp, user(i))
	}
	assert.ElementsMatch(t, exp, r.until.Keys())

	// a refusal that is not kept drops nothing: its answer came too late
	_, lookup := r.lookup("late@x.test")
	at = at.Add(2 * ttl)
	r.add("late@x.test", lookup)
	assert.Len(t, r.until.Keys(), len(exp))

	// the one that is asked for is dropped then, and the next refusal
	// leaves nothing but itself
	found, _ := r.lookup(user(refused - 1))
	assert.False(t, found)
	assert.Len(t, r.until.Keys(), len(exp)-1)
	refuse("last@x.test")
	assert.Equal(t, []string{"last@x.test"}, r.until.Keys())
}

// Test_emailRefusals_Copy checks that the memory keeps the address and not
// the text it is a part of
func Test_emailRefusals_Copy(t *testing.T) {
	t.Parallel()
	r, err := newEmailRefusals(maxRefusals, refusalTTL, time.Now)
	require.NoError(t, err)

	const email = "a@x.test"
	text := strings.Repeat(" ", 1<<16) + email
	part := strings.TrimSpace(text)
	require.True(t, PartOf(part, text))

	_, lookup := r.lookup(part)
	r.add(part, lookup)
	found, _ := r.lookup(email)
	assert.True(t, found)
	keys := r.until.Keys()
	require.Equal(t, []string{email}, keys)
	assert.False(t, PartOf(keys[0], text))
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
