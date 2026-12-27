package ca

// OnBuildJoined makes the registry tell fn of every request that joins the
// build of an issuer, the one that builds and those that wait for it, with
// the ID of the row and the number of the requests of that build: the tests
// of the package ca_test wait for the requests of a build with it. fn runs
// under a lock of the registry and does not call it.
func (r *Registry) OnBuildJoined(fn func(id uint64, requests int)) {
	r.buildsMu.Lock()
	defer r.buildsMu.Unlock()
	r.joined = fn
}

// BuildRequests returns the number of the requests that build the issuer
// with the row ID or wait for its build; none when no build is on its way
func (r *Registry) BuildRequests(id uint64) int {
	r.buildsMu.Lock()
	defer r.buildsMu.Unlock()
	b, ok := r.builds[id]
	if !ok {
		return 0
	}
	return b.requests
}

// Builds returns the number of the issuers that requests build or wait for
func (r *Registry) Builds() int {
	r.buildsMu.Lock()
	defer r.buildsMu.Unlock()
	return len(r.builds)
}
