package admin

import (
	"net/http"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

// TestService_DbFailure checks that a failure of the DB is a failure of the
// server, whatever its text says: a list, and the read of an issuer whose
// absence the service answers itself
func TestService_DbFailure(t *testing.T) {
	t.Parallel()

	for _, text := range dbFailures {
		ctrl := gomock.NewController(t)
		orgsdb := mocktrustycadb.NewMockOrgsDb(ctrl)
		cadb := mocktrustycadb.NewMockCaReadonlyDb(ctrl)
		svc := &Service{db: orgsdb, ca: cadb}
		failure := errors.New(text)

		orgsdb.EXPECT().ListProjects(gomock.Any(), &query.ListProjectsRequest{OrgID: 5, Limit: 10}).Return(nil, failure)
		_, err := svc.ListProjects(t.Context(), &privpb.ListProjectsRequest{OrgID: "5", Limit: 10})
		requireServerFailure(t, err, "failed to list projects", failure)

		cadb.EXPECT().GetIssuerBySKID(gomock.Any(), "ikid-1").Return(nil, failure)
		_, err = svc.ListCertificates(t.Context(), &privpb.ListAllCertificatesRequest{IKID: "ikid-1"})
		requireServerFailure(t, err, "unable to find issuer", failure)
	}
}

// TestService_ListProjects_InvalidOrgID checks that an org ID that does not
// parse is a bad request, also when it is a number that is too large
func TestService_ListProjects_InvalidOrgID(t *testing.T) {
	t.Parallel()

	svc := &Service{db: mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))}
	for _, id := range []string{"nope", "99999999999999999999999"} {
		_, err := svc.ListProjects(t.Context(), &privpb.ListProjectsRequest{OrgID: id})
		assert.EqualError(t, err, "bad_request: invalid org ID", id)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), id)
	}
}
