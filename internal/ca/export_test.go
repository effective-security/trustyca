package ca

import "github.com/effective-security/xdb"

// Waiting returns the number of lookups that wait for the build of the
// issuer that is in progress, zero when none is: the tests of a burst end
// the build once every lookup waits for it
func (r *Registry) Waiting(id xdb.ID) int {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	if f, ok := r.flights[id.UInt64()]; ok {
		return f.waiting
	}
	return 0
}
