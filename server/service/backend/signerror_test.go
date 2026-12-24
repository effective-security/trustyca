package backend

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
)

// Test_isSignRequestError covers which signing errors are the client's: the
// identity of the error tells, not the words of its message
func Test_isSignRequestError(t *testing.T) {
	t.Parallel()
	_, parseErr := csr.ParsePEM([]byte("not a request"))
	_, _, keySpecErr := core.KeySpec(&pb.KeySpec{Algo: "DSA"})

	for _, tc := range []struct {
		name string
		err  error
		exp  bool
	}{
		{"refused by the authority", errors.WithMessage(csr.ErrInvalidRequest, "unable to sign"), true},
		{"does not parse", errors.WithMessage(parseErr, "unable to sign"), true},
		{"refused by the CA", errors.WithMessage(core.ErrInvalidIssuerRequest, "unable to sign"), true},
		{"key specification", keySpecErr, true},
		{"words of a request error", errors.New("invalid CSR: missing key, not allowed"), false},
		{"key provider that refuses", errors.Mark(csr.ErrInvalidRequest, core.ErrKeyUnavailable), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.exp, isSignRequestError(tc.err), "%v", tc.err)
		})
	}
}

// Test_signingError covers a signing error that is not the request's: it is
// Internal whatever words it has, and a request that ended is a timeout
func Test_signingError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
		exp  string
	}{
		{"stored profile", errors.New("invalid profile: no key usages"), "unexpected: failed to sign certificate"},
		{"not found", errors.New("the key was not found"), "unexpected: failed to sign certificate"},
		{"key provider", errors.Mark(context.DeadlineExceeded, core.ErrKeyUnavailable), "unexpected: failed to sign certificate"},
		{"deadline", errors.WithMessage(context.DeadlineExceeded, "unable to sign"), "timeout: failed to sign certificate"},
		{"canceled", errors.WithMessage(context.Canceled, "unable to sign"), "timeout: failed to sign certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.EqualError(t, signingError(t.Context(), tc.err, "failed to sign certificate"), tc.exp)
		})
	}
}
