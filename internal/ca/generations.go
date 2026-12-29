package ca

import (
	"sync"
	"sync/atomic"
)

// generations counts the invalidations of what a memory keeps of each org.
// A lookup takes the generation of its org before it reads what it will put
// into memory, and the owner of the memory adds it only while the generation
// is the same: no invalidation of that org ended meanwhile. The generation of
// an org is its own: the invalidations of another org do not change it.
//
// The owner makes an invalidation and the comparison with an addition exclude
// each other with a lock of its own, and raises the generation as the last
// step of an invalidation. The methods are safe for concurrent use.
//
// An org has an entry from its first invalidation on, and keeps it: the
// memory of the generations grows with the orgs that were changed while the
// process runs, by a few words for each.
type generations struct {
	mu sync.RWMutex
	// orgs has the invalidations of each org that had one
	orgs map[uint64]invalidations
	// every has the invalidations of all the orgs at once (raiseAll)
	every invalidations
	// seq numbers the invalidations in their order. It is raised under mu
	// and read without it (sequence).
	seq atomic.Uint64
}

// invalidations are the ones of an org: how many there were, and the number
// in generations.seq of the last one
type invalidations struct {
	count uint64
	last  uint64
}

// of returns the generation of the org
func (g *generations) of(orgID uint64) uint64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.orgs[orgID].count + g.every.count
}

// raise ends an invalidation of the org
func (g *generations) raise(orgID uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.orgs == nil {
		g.orgs = map[uint64]invalidations{}
	}
	o := g.orgs[orgID]
	o.count++
	o.last = g.seq.Add(1)
	g.orgs[orgID] = o
}

// raiseAll ends an invalidation of every org
func (g *generations) raiseAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.every.count++
	g.every.last = g.seq.Add(1)
}

// sequence returns the number of the last invalidation of any org, for a
// lookup that is about to read a row whose org it does not know yet: at
// tells, once the org is known, what the generation of that org was. It
// takes no lock.
func (g *generations) sequence() uint64 {
	return g.seq.Load()
}

// at returns the generation that the org had when sequence returned seq, and
// true; or false when an invalidation of the org ended since, with a number
// that the generation at that moment was not above
func (g *generations) at(seq, orgID uint64) (uint64, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	o := g.orgs[orgID]
	gen := o.count + g.every.count
	if max(o.last, g.every.last) <= seq {
		return gen, true
	}
	// at least one invalidation since
	return gen - 1, false
}
