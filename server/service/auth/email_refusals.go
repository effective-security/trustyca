package auth

import (
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	// refusalTTL is how long an instance remembers that an address is not
	// admitted to the login by email. For that time a caller that repeats
	// the address does not reach the DB: an instance looks an address up
	// once in it. It is also the longest a refusal outlives its reason on an
	// instance that nobody tells about the admission (EmailAdmitted reaches
	// the instance that created the invitation or the user, not the others).
	// Half a minute is less than it takes to ask for an invitation, get it
	// and try again, and a tenth of the time the provider of an admitted
	// address is kept.
	refusalTTL = 30 * time.Second
	// maxRefusals is the number of refused addresses an instance remembers:
	// the least recently refused one goes first
	maxRefusals = 100
)

// emailRefusals remembers the addresses that are not admitted to the login
// by email, each for a limited time, so that an unauthenticated caller that
// repeats an address does not make the service ask the DB every time. It is
// the memory of one instance and is safe for concurrent use.
//
// A lookup of the DB can end after the address was admitted: it takes the
// generation before it reads (lookup) and records its refusal only while no
// address was admitted since (add), so no refusal read before an invitation
// is left behind after admit returns.
type emailRefusals struct {
	mu  sync.Mutex
	ttl time.Duration
	now func() time.Time
	// generation counts the admissions
	generation uint64
	// until is the time the refusal of an address ends, by address in lower
	// case
	until *simplelru.LRU[string, time.Time]
}

// newEmailRefusals returns a memory of at most size refusals, each kept for
// ttl of the clock now
func newEmailRefusals(size int, ttl time.Duration, now func() time.Time) (*emailRefusals, error) {
	until, err := simplelru.NewLRU[string, time.Time](size, nil)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to create the memory of refused emails")
	}
	return &emailRefusals{
		ttl:   ttl,
		now:   now,
		until: until,
	}, nil
}

// refusalKey is the form of an address its refusal is kept under: the DB
// compares the addresses of users and invitations in lower case
func refusalKey(email string) string {
	return strings.ToLower(email)
}

// lookup reports whether the address is remembered as refused, and the
// generation to pass to add when the caller asks the DB instead
func (r *emailRefusals) lookup(email string) (refused bool, generation uint64) {
	key := refusalKey(email)

	r.mu.Lock()
	defer r.mu.Unlock()
	until, found := r.until.Get(key)
	if found && !r.now().Before(until) {
		r.until.Remove(key)
		found = false
	}
	return found, r.generation
}

// add remembers that the DB has neither a user nor an invitation of the
// address. A refusal of an earlier generation is dropped: an address was
// admitted while the DB was read, maybe this one, and the next login asks
// again.
func (r *emailRefusals) add(email string, generation uint64) {
	key := refusalKey(email)

	r.mu.Lock()
	defer r.mu.Unlock()
	if generation == r.generation {
		r.until.Add(key, r.now().Add(r.ttl))
	}
}

// admit forgets the refusal of the address, and keeps the lookups that are
// reading the DB from recording one
func (r *emailRefusals) admit(email string) {
	key := refusalKey(email)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.generation++
	r.until.Remove(key)
}
