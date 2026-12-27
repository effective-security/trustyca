package orgs

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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

// notFoundErr is how the DB reports a row that does not exist
func notFoundErr(table string, id any) error {
	return xdb.CheckNotFoundError(sql.ErrNoRows, table, id)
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

// failingAuthorizer is an authorizer whose DB fails
type failingAuthorizer struct {
	*fakeAuthorizer
	err error
}

func (f *failingAuthorizer) Grants(context.Context, xdb.ID, xdb.ID) (*authctx.Grants, error) {
	return nil, f.err
}

func (f *failingAuthorizer) CheckRole(context.Context, xdb.ID, xdb.ID, xdb.ID, ...string) (pb.Role_Enum, *authctx.Grants, error) {
	return pb.Role_None, nil, f.err
}

func (f *failingAuthorizer) Project(context.Context, xdb.ID, xdb.ID) (*model.Project, error) {
	return nil, f.err
}

// TestService_DbFailure checks that a failure of the DB is a failure of the
// server, whatever its text says: a read of a row, a list, a write, and the
// grants the authorizer reads
func TestService_DbFailure(t *testing.T) {
	t.Parallel()

	tcases := []struct {
		name string
		msg  string
		call func(db *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error
	}{
		{
			name: "read",
			msg:  "failed to get org",
			call: func(db *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(nil, failure)
				_, err := svc.GetOrg(testCtx("42", "1"), &emptypb.Empty{})
				return err
			},
		},
		{
			name: "list",
			msg:  "failed to list projects",
			call: func(db *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				db.EXPECT().ListProjects(gomock.Any(), gomock.Cond(func(req *query.ListProjectsRequest) bool {
					return req.OrgID == 1
				})).Return(nil, failure)
				_, err := svc.ListProjects(testCtx("42", "1"), &pb.ListProjectsRequest{})
				return err
			},
		},
		{
			name: "write",
			msg:  "failed to update org",
			call: func(db *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				db.EXPECT().UpdateOrg(gomock.Any(), &query.UpdateOrgRequest{ID: 1, Name: "x"}).Return(nil, failure)
				_, err := svc.UpdateOrg(testCtx("42", "1"), &pb.UpdateOrgRequest{Name: "x"})
				return err
			},
		},
		{
			name: "grants",
			msg:  "failed to resolve access",
			call: func(_ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				svc.authorizer = &failingAuthorizer{err: failure}
				_, err := svc.ListProjects(testCtx("42", "1"), &pb.ListProjectsRequest{})
				return err
			},
		},
		{
			name: "project",
			msg:  "unable to find project",
			call: func(_ *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				svc.authorizer = &failingAuthorizer{err: failure}
				_, err := svc.GetProject(testCtx("42", "1"), &pb.GetProjectRequest{ProjectID: "201"})
				return err
			},
		},
		{
			name: "role",
			msg:  "failed to resolve access",
			call: func(db *mocktrustycadb.MockOrgsDb, svc *Service, failure error) error {
				svc.authorizer = &failingAuthorizer{err: failure}
				db.EXPECT().FindProject(gomock.Any(), uint64(1), "test").Return(testProject, nil)
				_, err := svc.GetProject(testCtx("42", "1"), &pb.GetProjectRequest{Alias: "test"})
				return err
			},
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, text := range dbFailures {
				db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
				svc := &Service{db: db, authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Owner))}
				failure := errors.New(text)
				requireServerFailure(t, tc.call(db, svc, failure), tc.msg, failure)
			}
		})
	}
}

// failingProtector is a data protection provider whose key fails after it
// protected a number of values
type failingProtector struct {
	dataprotection.Provider
	protects int
	err      error
}

func (f *failingProtector) Protect(_ context.Context, data []byte) ([]byte, error) {
	if f.protects == 0 {
		return nil, f.err
	}
	f.protects--
	return data, nil
}

// TestService_ProtectFailure checks that a key or a secret that is not
// protected is a failure of the server: the client of a cloud KMS returns
// errors with a gRPC status, which is the answer of the KMS to the server and
// not the one of the request
func TestService_ProtectFailure(t *testing.T) {
	t.Parallel()

	for protects, msg := range []string{"failed to protect key", "failed to protect secret"} {
		for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.NotFound} {
			db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
			db.EXPECT().NextID().Return(xdb.NewID(555))
			failure := status.Error(code, "the key of the server")
			svc := &Service{
				db:             db,
				authorizer:     newFakeAuthorizer(orgGrant(42, pb.Role_Admin)),
				dataprotection: &failingProtector{protects: protects, err: failure},
			}
			_, err := svc.CreateAPIKey(testCtx("42", "1"), &pb.CreateAPIKeyRequest{Label: "ci"})
			requireServerFailure(t, err, msg, failure)
		}
	}
}

// TestService_DbFailure_Logged checks that a failure of the DB is in the log,
// once and with its cause, and that the client is told nothing of it. It
// replaces the log formatter of the process: not parallel.
func TestService_DbFailure_Logged(t *testing.T) {
	var out bytes.Buffer
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out))
	t.Cleanup(func() { xlog.SetFormatter(prev) })

	db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
	svc := &Service{db: db, authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Owner))}
	get := func(res *model.Org, err error) *httptest.ResponseRecorder {
		out.Reset()
		db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(res, err)
		r := httptest.NewRequestWithContext(testCtx("42", "1"), http.MethodPost, pb.Orgs_GetOrg_FullMethodName, strings.NewReader("{}"))
		w := httptest.NewRecorder()
		svc.OrgsHTTPHandler()(w, r, nil)
		return w
	}

	for _, text := range dbFailures {
		w := get(nil, errors.WithMessage(errors.New(text), "unable to read org"))
		assert.Equal(t, http.StatusInternalServerError, w.Code, text)
		assert.Contains(t, w.Body.String(), `"message":"failed to get org"`)
		assert.NotContains(t, w.Body.String(), text)
		assert.Contains(t, out.String(), text)
		assert.Equal(t, 1, strings.Count(out.String(), "level=E"), "the failure is logged once: %s", out.String())
	}

	// an org that does not exist is no failure of the server
	w := get(nil, notFoundErr("org", 1))
	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Contains(t, w.Body.String(), `"message":"failed to get org"`)
}
