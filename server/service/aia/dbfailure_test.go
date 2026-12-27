package aia_test

import (
	"bytes"
	"crypto"
	"net/http"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc/codes"
)

// TestService_SignOCSP_FailureLogged checks that the log has the cause of an
// OCSP request that the backend of the process could not answer: the client
// gets an OCSP error, which says nothing, and the backend answers with a fixed
// text. It replaces the log formatter of the process: not parallel.
func TestService_SignOCSP_FailureLogged(t *testing.T) {
	var out bytes.Buffer
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out))
	t.Cleanup(func() { xlog.SetFormatter(prev) })

	const failure = "driver: bad connection"
	e := newTestEnv(t)
	e.ca.setFail(httperror.Unexpected("unable to get certificate").WithCause(errors.New(failure)))
	w := e.post(t, pb.PathForOCSP, e.ocspRequest(t, e.leafCrt, crypto.SHA256))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, ocsp.InternalErrorErrorResponse, w.Body.Bytes())
	assert.Equal(t, 1, strings.Count(out.String(), "reason=sign_ocsp"), out.String())
	assert.Contains(t, out.String(), "unable to get certificate")
	assert.Equal(t, 1, strings.Count(out.String(), failure), out.String())
	assert.Contains(t, out.String(), "level=E")

	// a failure of the backend is an error, and what it refuses a warning
	for _, tc := range []struct {
		err   error
		level string
	}{
		{httperror.Unexpected("failed"), "level=E"},
		{errors.New("plain failure"), "level=E"},
		{httperror.NewGrpc(codes.Unavailable, "down"), "level=E"},
		{httperror.NotFound("unknown issuer"), "level=W"},
		{httperror.InvalidRequest("malformed"), "level=W"},
		{httperror.Timeout("ended"), "level=W"},
	} {
		out.Reset()
		e.ca.setFail(tc.err)
		e.post(t, pb.PathForOCSP, e.ocspRequest(t, e.leafCrt, crypto.SHA256))
		var line string
		for l := range strings.Lines(out.String()) {
			if strings.Contains(l, "reason=sign_ocsp") {
				line = l
			}
		}
		assert.Contains(t, line, tc.level, "%v", tc.err)
	}
}
