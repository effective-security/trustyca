package ca

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestGenerations covers the generation of an org: its own invalidations and
// the ones of every org raise it, the ones of another org do not, and a
// lookup that learns its org late is told the generation of the moment it
// began, or that an invalidation of the org ended since
func TestGenerations(t *testing.T) {
	t.Parallel()
	var g generations
	assert.Zero(t, g.of(1))
	began := g.sequence()
	gen, same := g.at(began, 1)
	assert.True(t, same)
	assert.Zero(t, gen)

	g.raise(2)
	assert.Zero(t, g.of(1), "another org")
	assert.EqualValues(t, 1, g.of(2))
	gen, same = g.at(began, 1)
	assert.True(t, same, "the invalidation of another org")
	assert.Zero(t, gen)
	_, same = g.at(began, 2)
	assert.False(t, same)

	g.raise(1)
	assert.EqualValues(t, 1, g.of(1))
	gen, same = g.at(began, 1)
	assert.False(t, same)
	assert.Less(t, gen, g.of(1), "a generation that is not the current one")
	later := g.sequence()
	gen, same = g.at(later, 1)
	assert.True(t, same)
	assert.EqualValues(t, 1, gen)

	g.raiseAll()
	assert.EqualValues(t, 2, g.of(1))
	assert.EqualValues(t, 2, g.of(2))
	assert.EqualValues(t, 1, g.of(3), "an org with no invalidation of its own")
	for _, org := range []uint64{1, 2, 3} {
		gen, same = g.at(later, org)
		assert.False(t, same, "org %d", org)
		assert.Less(t, gen, g.of(org), "org %d", org)
		gen, same = g.at(g.sequence(), org)
		assert.True(t, same, "org %d", org)
		assert.Equal(t, g.of(org), gen, "org %d", org)
	}
}

// TestGenerations_Race raises and reads the generations at the same time:
// the generation of an org only grows, by its own invalidations and the ones
// of every org, and a lookup that began after the last invalidation is told
// the current generation
func TestGenerations_Race(t *testing.T) {
	t.Parallel()
	const (
		orgs   = 8
		rounds = 500
	)
	var g generations
	var wg sync.WaitGroup
	for org := uint64(1); org <= orgs; org++ {
		wg.Go(func() {
			for range rounds {
				g.raise(org)
			}
		})
		wg.Go(func() {
			last := uint64(0)
			for range rounds {
				began := g.sequence()
				gen := g.of(org)
				assert.GreaterOrEqual(t, gen, last)
				last = gen
				at, same := g.at(began, org)
				if same {
					assert.GreaterOrEqual(t, at, last)
				}
			}
		})
	}
	wg.Go(func() {
		for range rounds {
			g.raiseAll()
		}
	})
	wg.Wait()
	for org := uint64(1); org <= orgs; org++ {
		assert.EqualValues(t, 2*rounds, g.of(org))
		gen, same := g.at(g.sequence(), org)
		assert.True(t, same)
		assert.EqualValues(t, 2*rounds, gen)
	}
}
