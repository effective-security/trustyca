package auth_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// dbFailures are failures of the DB whose text has the words of a status of
// the caller: a bad request, or something that is not found
var dbFailures = []string{
	"driver: bad connection",
	"dial tcp: lookup db.internal: server not found",
	"pq: could not read block 404 of relation base/16384/2611",
	"pq: invalid memory alloc request size",
	"pq: unexpected state: no rows in result set",
}

// requireServerFailure checks the answer for a failure of the DB: Internal,
// HTTP 500, with the text of the service and the failure as its cause
func requireServerFailure(t *testing.T, err error, msg string, cause error) {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus, "%v", cause)
	assert.Equal(t, httperror.CodeUnexpected, he.Code)
	assert.Equal(t, msg, he.Message)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.ErrorIs(t, he.Cause(), cause)
}

// failingDb is the DB of the service whose reads of the grants of a user and
// of a project fail
type failingDb struct {
	db.OrgsDb
	err error
}

func (d *failingDb) GetUserMemberships(context.Context, uint64) (model.MembershipInfoSlice, error) {
	return nil, d.err
}

func (d *failingDb) GetProject(context.Context, uint64) (*model.Project, error) {
	return nil, d.err
}

// failingUserDb is the DB of the service whose read of a user fails
type failingUserDb struct {
	db.OrgsDb
	err error
}

func (d *failingUserDb) GetUser(context.Context, uint64) (*model.User, error) {
	return nil, d.err
}

// Test_DbFailure checks that a failure of the DB is a failure of the server,
// whatever its text says: a user who selects an org and an API key of a
// project who signs in are not told that the request is bad, or that nothing
// is there
func Test_DbFailure(t *testing.T) {
	t.Parallel()
	shared := testServer.Service(auth.ServiceName).(*auth.Service)
	owner, org := newOwnerOrg(t)
	project := newProject(t, org.ID)
	key := registerAPIKey(t, org.ID, project.ID, time.Now().Add(time.Hour))
	ctx := tokenCtx(owner.ID.String(), "", map[string]any{
		"sub":   owner.ID.String(),
		"email": owner.Email,
	})
	authenticate := func(service *auth.Service) error {
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := service.AuthenticateAPIKey(apiKeyCtx(t,
			"authorization", apiKeyAuthorization(key.Key, key.Secret, now),
			"timestamp", now), &emptypb.Empty{})
		return err
	}

	for _, text := range dbFailures {
		failure := errors.New(text)
		service := shared.WithDb(&failingDb{OrgsDb: testDb, err: failure})

		_, err := service.SelectOrg(ctx, &pb.SelectOrgRequest{OrgID: org.ID.String()})
		requireServerFailure(t, err, "unable to get memberships", failure)
		requireServerFailure(t, authenticate(service), "failed to get project", failure)

		service = shared.WithDb(&failingUserDb{OrgsDb: testDb, err: failure})
		_, err = service.SelectOrg(ctx, &pb.SelectOrgRequest{OrgID: org.ID.String()})
		requireServerFailure(t, err, "unable to find user", failure)
	}

	// a user who does not exist is refused
	_, missing := testDb.GetUser(t.Context(), testDb.NextID().UInt64())
	require.True(t, db.IsNotFound(missing), "%v", missing)
	_, err := shared.WithDb(&failingUserDb{OrgsDb: testDb, err: missing}).SelectOrg(ctx, &pb.SelectOrgRequest{OrgID: org.ID.String()})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// a project that does not exist is not found
	_, missing = testDb.GetProject(t.Context(), testDb.NextID().UInt64())
	require.True(t, db.IsNotFound(missing), "%v", missing)
	err = authenticate(shared.WithDb(&failingDb{OrgsDb: testDb, err: missing}))
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// failingSigner is a signer of tokens whose key does not sign
type failingSigner struct {
	jwt.Signer
	err error
}

func (f *failingSigner) Sign(context.Context, jwt.MapClaims) (string, error) {
	return "", f.err
}

// Test_SignerFailure checks that a token that is not signed is a failure of the
// server: the client of a cloud KMS returns errors with a gRPC status, which is
// the answer of the KMS to the server and not the one of the request
func Test_SignerFailure(t *testing.T) {
	t.Parallel()
	const msg = "failed to sign JWT"
	service := *testServer.Service(auth.ServiceName).(*auth.Service)
	owner, org := newOwnerOrg(t)
	key := registerAPIKey(t, org.ID, xdb.ID(0), time.Now().Add(time.Hour))
	ctx := tokenCtx(owner.ID.String(), "", map[string]any{
		"sub":   owner.ID.String(),
		"email": owner.Email,
	})

	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.NotFound} {
		failure := status.Error(code, "the key of the server")
		service.JwtSigner = &failingSigner{Signer: service.JwtSigner, err: failure}

		_, err := service.SelectOrg(ctx, &pb.SelectOrgRequest{OrgID: org.ID.String()})
		requireServerFailure(t, err, msg, failure)

		now := time.Now().UTC().Format(time.RFC3339)
		_, err = service.AuthenticateAPIKey(apiKeyCtx(t,
			"authorization", apiKeyAuthorization(key.Key, key.Secret, now),
			"timestamp", now), &emptypb.Empty{})
		requireServerFailure(t, err, msg, failure)
	}
}
