package admin

import (
	"context"
	"time"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
)

// ListIssuers lists the issuers of the org the request names, or of every
// org, newest first, for support staff. Private key material is never part of
// the rows' API view. The rows are read here, so the list works while the
// signing plane does not; the addresses the deployment lists are asked of it
// (listedURLs), and URLsUnchecked says that it did not answer in time.
func (s *Service) ListIssuers(ctx context.Context, req *privpb.ListAllIssuersRequest) (*pb.IssuersResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	scope, err := parseListScope(ctx, req.OrgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	cursor, err := query.ListCursor(ctx, req.Cursor, query.ParseCursor)
	if err != nil {
		return nil, err
	}
	ids, err := parseIDs(ctx, req.IDs, "issuer IDs")
	if err != nil {
		return nil, err
	}
	res, err := s.ca.ListIssuers(ctx, &query.ListIssuersRequest{
		OrgID:     scope.orgID,
		AllOrgs:   scope.allOrgs,
		ProjectID: scope.projectID,
		Label:     req.Label,
		Status:    req.Status,
		Type:      req.Type,
		IDs:       ids,
		IKIDs:     req.IKIDs,
		Limit:     query.Limit(req.Limit),
		Cursor:    cursor,
	})
	if err != nil {
		return nil, shared.CallError(ctx, err, "failed to list issuers")
	}
	list, err := res.Pb()
	if err != nil {
		// the stored settings of a row do not parse: the server's, not the
		// caller's
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "issuer_config",
			"err", err.Error())
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to read issuers")
	}
	// rules of the settings and of the key of each row, which need no
	// signing plane
	pbconv.SetUninheritedURLs(list.Issuers...)
	pbconv.SetKeySpecUnsupported(list.Issuers...)
	s.setUnlistedURLs(ctx, list)
	return list, nil
}

// metadataTimeout bounds the request for the metadata of the signing plane,
// with the dial of its first use: the page is there already
const metadataTimeout = 2 * time.Second

// listedURLs asks the signing plane for the addresses it lists. It takes at
// most half of the time the caller has left, so that the page is sent also
// when the signing plane does not answer.
func (s *Service) listedURLs(ctx context.Context) (*pb.IssuerURLs, error) {
	timeout := metadataTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline)/2)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// the dial does not end with the context: do not wait for it below
	_, err := s.backend.BackendContext(ctx)
	if err != nil {
		return nil, err
	}
	res, err := s.GetServerMetadata(ctx, &privpb.GetServerMetadataRequest{})
	if err != nil {
		return nil, err
	}
	return res.IssuerURLs, nil
}

// setUnlistedURLs reports the addresses of the issuers of a page that the
// signing plane does not list
func (s *Service) setUnlistedURLs(ctx context.Context, list *pb.IssuersResponse) {
	if len(list.Issuers) == 0 {
		return
	}
	urls, err := s.listedURLs(ctx)
	if err != nil {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "issuer_urls_unchecked",
			"err", err.Error())
		list.URLsUnchecked = true
		return
	}
	pbconv.SetUnlistedURLs(urls, list.Issuers...)
}
