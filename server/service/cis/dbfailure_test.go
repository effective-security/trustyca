package cis_test

import (
	"database/sql"
	stderrors "errors"
	"net/http"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql"
	"github.com/effective-security/trustyca/server/service/cis"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
// server, whatever its text says: a client of the CIS would take not found as
// an answer about its certificate
func TestService_DbFailure(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)

	for _, text := range dbFailures {
		failure := errors.New(text)
		e.store.setFail(failure)

		_, err := e.svc.GetRoots(t.Context(), &pb.GetRootsRequest{OrgID: "1"})
		requireServerFailure(t, err, "failed to list roots", failure)
		_, err = e.svc.GetIssuer(t.Context(), &pb.GetIssuerInfoRequest{IKID: e.issuer.Skid})
		requireServerFailure(t, err, "unable to find issuer", failure)
		_, err = e.svc.GetCRL(t.Context(), &pb.GetCrlRequest{IKID: e.issuer.Skid})
		requireServerFailure(t, err, "unable to find CRL", failure)
		_, err = e.svc.GetCertificateStatus(t.Context(), &pb.GetCertificateInfoRequest{ID: e.leaf.ID.String()})
		requireServerFailure(t, err, "unable to find certificate", failure)

		var res map[string]any
		w := e.postJSON(t, pb.CIS_GetCertificateStatus_FullMethodName, &pb.GetCertificateInfoRequest{ID: e.leaf.ID.String()}, &res)
		assert.Equal(t, http.StatusInternalServerError, w.Code, text)
		assert.NotContains(t, w.Body.String(), text)
	}

	// a row that does not exist is not found
	e.store.setFail(notFoundErr("certificate", 1))
	_, err := e.svc.GetCertificateStatus(t.Context(), &pb.GetCertificateInfoRequest{ID: e.leaf.ID.String()})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// TestService_ProviderFailure checks the answers of the service over the
// provider of the DB itself, whose reads of one row decide what a row that is
// not there is: the mock of the other tests returns its error to the service
// as it is, and never runs them. A statement that fails is a failure of the
// server, also with the words, or with the type and the text, of the error of
// database/sql for a statement that returned no row.
func TestService_ProviderFailure(t *testing.T) {
	t.Parallel()

	const (
		missingID    = "123"
		missingKey   = "missing"
		noIssuer     = "unable to find issuer"
		noCrl        = "unable to find CRL"
		noCert       = "unable to find certificate"
		noRootsFound = "failed to list roots"
	)
	failures := []error{stderrors.New(sql.ErrNoRows.Error())}
	for _, text := range dbFailures {
		failures = append(failures, errors.New(text))
	}

	for _, failure := range failures {
		prov, err := xdb.New("postgres", testutils.FailingDB(t, failure), nil)
		require.NoError(t, err)
		caDb, err := pgsql.New(prov)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = caDb.Close()
		})
		svc, err := cis.New(caDb)
		require.NoError(t, err)

		_, err = svc.GetIssuer(t.Context(), &pb.GetIssuerInfoRequest{IKID: missingKey})
		requireServerFailure(t, err, noIssuer, failure)
		_, err = svc.GetCRL(t.Context(), &pb.GetCrlRequest{IKID: missingKey})
		requireServerFailure(t, err, noCrl, failure)
		_, err = svc.GetRoots(t.Context(), &pb.GetRootsRequest{OrgID: "1"})
		requireServerFailure(t, err, noRootsFound, failure)

		// by ID, by thumbprint, by SKID, and by issuer and serial number
		for _, req := range []*pb.GetCertificateInfoRequest{
			{ID: missingID},
			{Sha256: missingKey},
			{SKID: missingKey},
			{IssuerSerial: &pb.IssuerSerial{IKID: missingKey, SerialNumber: missingID}},
		} {
			_, err = svc.GetCertificate(t.Context(), req)
			requireServerFailure(t, err, noCert, failure)
			_, err = svc.GetCertificateStatus(t.Context(), req)
			requireServerFailure(t, err, noCert, failure)
		}
	}
}
