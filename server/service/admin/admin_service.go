package admin

import (
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/privpb/httppb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc"
)

// ServiceName provides the Service Name for this package
const ServiceName = "admin"

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/service", ServiceName)

// Service serves support views and forwards operator CA requests. It
// reads the CA tables through db.CaReadonlyDb and holds no issuer keys.
type Service struct {
	server  gserver.GServer
	backend *shared.BackendLocator
	db      db.OrgsDb
	ca      db.CaReadonlyDb
}

// Factory returns a factory of the service
func Factory(server gserver.GServer) any {
	if server == nil {
		logger.Panic("admin.Factory: invalid parameter")
	}

	return func(orgsDb db.OrgsDb, caDb db.CaReadonlyDb, clients client.Factory) {
		svc := &Service{
			server:  server,
			backend: shared.NewBackendLocator(server.Discovery, clients, client.ClientNameAdmin, config.BackendServerName),
			db:      orgsDb,
			ca:      caDb,
		}

		server.AddService(svc)
	}
}

// Name returns the service name
func (s *Service) Name() string {
	return ServiceName
}

// IsReady indicates that the service is ready to serve its end-points
func (s *Service) IsReady() bool {
	return true
}

// Close the subservices and its resources
func (s *Service) Close() {
	if s.backend != nil {
		if err := s.backend.Close(); err != nil {
			logger.KV(xlog.ERROR, "reason", "close_backend", "err", err.Error())
		}
	}
	logger.KV(xlog.INFO, "closed", ServiceName)
}

// RegisterGRPC registers gRPC handler
func (s *Service) RegisterGRPC(r *grpc.Server) {
	privpb.RegisterAdminServer(r, s)
}

// AdminHTTPHandler serves the read-only support lists.
func (s *Service) AdminHTTPHandler() restserver.Handle {
	return httppb.GetAdminHTTPHandler(s, nil)
}

// RegisterRoute adds the Admin API endpoints to the URL router
func (s *Service) RegisterRoute(r restserver.Router) {
	handler := s.AdminHTTPHandler()
	r.POST(privpb.Admin_ListOrgs_FullMethodName, handler)
	r.POST(privpb.Admin_ListProjects_FullMethodName, handler)
	r.POST(privpb.Admin_ListIssuers_FullMethodName, handler)
	r.POST(privpb.Admin_ListCertificates_FullMethodName, handler)
}
