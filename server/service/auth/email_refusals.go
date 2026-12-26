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
	// admitted to the login by email, from the moment the login starts to
	// ask the DB. For that time a caller that repeats the address does not
	// reach the DB: an instance looks an address up once in it. It is also
	// the longest a refusal outlives its reason on an instance that nobody
	// tells about the admission (EmailAdmitted reaches the instances of the
	// process that created the invitation or the user, not the others, and
	// a remembered refusal keeps an instance from reading the admission).
	// Half a minute is less than it takes to ask for an invitation, get it
	// and try again.
	refusalTTL = 30 * time.Second
	// maxRefusals is the number of refused addresses an instance remembers:
	// the one asked for least recently goes first
	maxRefusals = 100
)

// emailRefusals remembers the addresses that are not admitted to the login
// by email, each for a limited time, so that an unauthenticated caller that
// repeats an address does not make the service ask the DB every time. It is
// the memory of one instance and is safe for concurrent use.
//
// A lookup of the DB can end after the address was admitted: it takes the
// generation and the end of its refusal before it reads (lookup), and
// records the refusal only while no address was admitted since and that
// time has not come (add). So no refusal read before an invitation is left
// behind after admit returns, and none lasts longer than ttl after the DB
// was asked, however late its answer is recorded.
//
// The instance learns of an admission in two ways, and both call admit:
// it is told (Service.EmailAdmitted), or one of its logins reads from the
// DB that the address is admitted (Service.isEmailAllowedLogin). Without
// the second, a login that read a refusal before an invitation made
// elsewhere would record it after another login of the instance had
// already answered with the admission, and the next one would be refused
// from memory. admit keeps nothing for the address it is given: it counts
// one generation and removes the refusal, if there is one, so the memory
// does not grow with the admitted addresses. Since the generation is one
// for all addresses, a refusal of any address that is being read when
// another one is admitted is not recorded either: its next login asks the
// DB again, which is the price of keeping nothing for an address.
//
// Nothing runs on its own for it. A refusal whose time is over is absent:
// lookup drops the one it is asked for, and add drops every one of them
// before it keeps another, so what an instance holds is what was refused
// within the last ttl, and at most the size it was made with.
type emailRefusals struct {
	mu  sync.Mutex
	ttl time.Duration
	now func() time.Time
	// generation counts the admissions the instance learned of: those it
	// was told and those its logins read from the DB
	generation uint64
	// until is the time the refusal of an address ends, by address as the
	// caller gives it: the one form of normalEmail
	until *simplelru.LRU[string, time.Time]
}

// refusalLookup is what a login takes before it asks the DB, and gives back
// with the refusal it found
type refusalLookup struct {
	// generation is the number of admissions before the DB was asked
	generation uint64
	// until is the time the refusal ends
	until time.Time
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

// lookup reports whether the address is remembered as refused, and what to
// pass to add when the caller asks the DB instead
func (r *emailRefusals) lookup(email string) (bool, refusalLookup) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	until, found := r.until.Get(email)
	if found && !now.Before(until) {
		r.until.Remove(email)
		found = false
	}
	return found, refusalLookup{
		generation: r.generation,
		until:      now.Add(r.ttl),
	}
}

// add remembers that the DB has neither a user nor an invitation of the
// address, until the time the lookup set. A refusal of an earlier
// generation is dropped: an address was admitted while the DB was read,
// maybe this one, and the next login asks again. So is one whose time has
// passed.
//
// It keeps a copy of the address, which can be a part of a much longer
// text of the request: kept as it is, it would keep that text in memory.
func (r *emailRefusals) add(email string, lookup refusalLookup) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if lookup.generation != r.generation || !now.Before(lookup.until) {
		return
	}
	r.dropEnded(now)
	r.until.Add(strings.Clone(email), lookup.until)
}

// dropEnded removes the refusals whose time is over. The caller holds the
// lock.
func (r *emailRefusals) dropEnded(now time.Time) {
	for _, email := range r.until.Keys() {
		until, found := r.until.Peek(email)
		if found && !now.Before(until) {
			r.until.Remove(email)
		}
	}
}

// admit forgets the refusal of the address, and keeps the lookups that are
// reading the DB from recording one. It is called for an address the
// instance is told about and for every one a login reads as admitted,
// refused before or not: a lock, a count and a removal, and no entry kept.
func (r *emailRefusals) admit(email string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.generation++
	r.until.Remove(email)
}
