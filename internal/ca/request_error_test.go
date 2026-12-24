package ca

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIssuerRequest_ErrorKind covers which errors of an issuer request are
// ErrInvalidIssuerRequest: those of what the request says. What the service
// itself has to set is not the caller's to fix.
func TestIssuerRequest_ErrorKind(t *testing.T) {
	t.Parallel()
	kp, err := NewKeyProvider("test", "", inmemcrypto.NewProvider(), nil, nil)
	require.NoError(t, err)
	request := func(change func(q *IssuerRequest)) *IssuerRequest {
		q := &IssuerRequest{
			OrgID:    xdb.NewID(1),
			Label:    "root",
			Type:     pb.AuthorityType_Root,
			Subject:  &csr.X509Subject{CommonName: "Root"},
			Provider: kp,
		}
		change(q)
		return q
	}
	caProfile := &authority.CertProfile{CAConstraint: authority.CAConstraint{IsCA: true}}
	leafProfile := &authority.CertProfile{}

	_, _, err = rootRequest(request(func(*IssuerRequest) {}), "ca", caProfile)
	require.NoError(t, err)

	for _, tc := range []struct {
		name    string
		req     *IssuerRequest
		leaf    bool
		err     string
		request bool
	}{
		{name: "label", req: request(func(q *IssuerRequest) { q.Label = "" }), err: "label is required", request: true},
		{name: "type", req: request(func(q *IssuerRequest) { q.Type = pb.AuthorityType_Unknown }), err: "type is required", request: true},
		{name: "subject", req: request(func(q *IssuerRequest) { q.Subject = nil }), err: "subject is required", request: true},
		{name: "not a root", req: request(func(q *IssuerRequest) { q.Type = pb.AuthorityType_Issuing }), err: "a self-signed issuer is of Root type, not Issuing", request: true},
		{name: "profile", req: request(func(*IssuerRequest) {}), leaf: true, err: `profile "ca" is not a CA profile`, request: true},
		{name: "key algorithm", req: request(func(q *IssuerRequest) { q.KeySpec = &pb.KeySpec{Algo: "DSA"} }), err: "unsupported key algorithm: DSA", request: true},
		{name: "key size", req: request(func(q *IssuerRequest) { q.KeySpec = &pb.KeySpec{Algo: "RSA", Size: 1024} }), err: "unsupported RSA key size: 1024", request: true},
		{name: "nil", err: "issuer request is required"},
		{name: "org", req: request(func(q *IssuerRequest) { q.OrgID = xdb.ID(0) }), err: "org is required"},
		{name: "key provider", req: request(func(q *IssuerRequest) { q.Provider = nil }), err: "key provider is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			profile := caProfile
			if tc.leaf {
				profile = leafProfile
			}
			_, _, err := rootRequest(tc.req, "ca", profile)
			require.EqualError(t, err, tc.err)
			if tc.request {
				assert.ErrorIs(t, err, ErrInvalidIssuerRequest)
			} else {
				assert.NotErrorIs(t, err, ErrInvalidIssuerRequest)
			}
		})
	}
}
