package backend

import (
	"context"
	"time"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"google.golang.org/grpc/codes"
)

// EventSource is the source of the audit events the CA records
const EventSource = "ca"

// preconditionFailed returns the error of a request that the current state
// of the org refuses, and that the caller can make pass by changing that
// state: HTTP 409 Conflict with code "conflict", and gRPC FailedPrecondition.
// A Go client gets both back (httperror.NewFromPb), so the CA service that
// forwards to a remote backend answers the same. An error of
// NewGrpcFromCtx(codes.FailedPrecondition) would be HTTP 400.
func preconditionFailed(ctx context.Context, msgFormat string, vals ...any) *httperror.Error {
	return httperror.FailedPrecondition(msgFormat, vals...).WithContext(ctx)
}

// parseID parses a required ID of a request
func parseID(ctx context.Context, val, what string) (xdb.ID, error) {
	if val == "" {
		return xdb.ID(0), httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing %s", what)
	}
	id, err := xdb.ParseID(val)
	if err != nil {
		return xdb.ID(0), httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid %s", what)
	}
	return id, nil
}

// maxListKeys is the number of identifiers a list filter accepts (IDs,
// IKIDs, labels): the issuers or profiles of a page of certificates
const maxListKeys = xdb.DefaultPageSize

// listKeys returns the identifiers of a list filter: an empty list is no
// filter, more than maxListKeys is InvalidArgument
func listKeys(ctx context.Context, vals []string, what string) ([]string, error) {
	if len(vals) > maxListKeys {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "too many %s: at most %d", what, maxListKeys)
	}
	if len(vals) == 0 {
		return nil, nil
	}
	return vals, nil
}

// parseIDs parses the IDs of a list filter: an empty list is no filter,
// more than maxListKeys or an ID that does not parse is InvalidArgument
func parseIDs(ctx context.Context, vals []string, what string) ([]uint64, error) {
	vals, err := listKeys(ctx, vals, what)
	if err != nil || vals == nil {
		return nil, err
	}
	ids := make([]uint64, 0, len(vals))
	for _, val := range vals {
		id, err := xdb.ParseID(val)
		if err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid %s: %s", what, val)
		}
		ids = append(ids, id.UInt64())
	}
	return ids, nil
}

// issuerPb converts an issuer row to its API message, with the addresses of
// its settings that the deployment does not list and those that a new issuer
// with its label does not take
func (s *Service) issuerPb(ctx context.Context, row *model.Issuer) (*pb.Issuer, error) {
	res, err := row.Pb()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid issuer config")
	}
	s.setUnlistedURLs(res)
	return res, nil
}

// parseTime parses an optional RFC3339 time of a request; empty is the zero
// time
func parseTime(ctx context.Context, val, what string) (time.Time, error) {
	if val == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, val)
	if err != nil {
		return time.Time{}, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid %s: RFC3339 time expected", what)
	}
	return t.UTC(), nil
}
