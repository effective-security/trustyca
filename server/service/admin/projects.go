package admin

import (
	"context"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"google.golang.org/grpc/codes"
)

// ListProjects lists the projects of an org, or of every org, by name,
// paged by cursor
func (s *Service) ListProjects(ctx context.Context, req *privpb.ListProjectsRequest) (*pb.ProjectsResponse, error) {
	cursor, err := query.ListCursor(ctx, req.Cursor, query.ParseNameCursor)
	if err != nil {
		return nil, err
	}
	lreq := &query.ListProjectsRequest{
		Status: req.Status,
		Limit:  query.Limit(req.Limit),
		Cursor: cursor,
	}
	if req.OrgID != "" {
		orgID, err := xdb.ParseID(req.OrgID)
		if err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid org ID")
		}
		lreq.OrgID = orgID.UInt64()
	}

	projects, err := s.db.ListProjects(ctx, lreq)
	if err != nil {
		return nil, shared.CallError(ctx, err, "failed to list projects")
	}
	return projects.Pb(), nil
}
