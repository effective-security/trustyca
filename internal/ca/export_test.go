package ca

import "time"

// PageRestarts is the number of times that the CRL publisher lists a page of
// issuers again from one issuer
const PageRestarts = pageRestarts

// OnListed makes the registry call fn whenever the CRL publisher asks it for
// the issuer of a row of a page and the registry found the generation of the
// page unchanged, before it builds the issuer from the row: what fn
// invalidates ends between the two. Set it before the publisher runs.
func (r *Registry) OnListed(fn func()) {
	r.listed = fn
}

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

// ClockIssuers gives the registry a memory of the built issuers with the TTL
// and a clock that only the test moves, with the function it returns, and no
// goroutine: an issuer in it has expired when the clock is past its TTL.
// Call it before the first lookup of the registry.
func (r *Registry) ClockIssuers(ttl time.Duration) (advance func(d time.Duration)) {
	clock := newTestClock()
	r.issuers.Close()
	r.issuers = newClockedCache[uint64, *issuerEntry](0, nil, ttl, clock.Now, 0)
	return clock.Advance
}

// JoinBuild joins the build of the issuer with the row ID as a request does
// that is about to wait for it, and returns what that request does once it
// has waited and found the issuer in memory: it takes the turn of the build
// and leaves it. Until then the build lives, whatever the other requests of
// the issuer do.
func (r *Registry) JoinBuild(id uint64) (leave func()) {
	b := r.joinBuild(id)
	return func() {
		b.turn <- struct{}{}
		r.leaveBuild(id, b, true)
	}
}

// BuildHolds reports whether the build of the issuer with the row ID holds an
// issuer for the requests that wait: one that it built and did not keep
func (r *Registry) BuildHolds(id uint64) bool {
	r.buildsMu.Lock()
	b, ok := r.builds[id]
	r.buildsMu.Unlock()
	if !ok {
		return false
	}
	b.turn <- struct{}{}
	defer func() { <-b.turn }()
	return b.last != nil
}

// ClockFailures gives the registry a memory of the builds that failed with a
// clock that only the test moves, with the function it returns, and no
// goroutine: a failure in it is over when the clock is past
// BuildFailureTTL. Call it before the first lookup of the registry.
func (r *Registry) ClockFailures() (advance func(d time.Duration)) {
	clock := newTestClock()
	r.failures.Close()
	r.failures = newClockedCache[uint64, *buildFailure](0, nil, buildFailureTTL, clock.Now, 0)
	return clock.Advance
}

// BuildFailureTTL is the time for which the registry remembers the failure
// of a build
const BuildFailureTTL = buildFailureTTL
