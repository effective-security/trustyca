package orgs

import (
	"context"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/api/pb/httppb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/dataprotection"
	"google.golang.org/grpc"
)

// ServiceName provides the Service Name for this package
const ServiceName = "orgs"

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/service", ServiceName)

// Service defines the Orgs service
type Service struct {
	server         gserver.GServer
	authorizer     authctx.Authorizer
	cfg            *config.Configuration
	db             db.OrgsDb
	dataprotection dataprotection.Provider
}

// LoginAdmission is what the orgs service asks of the auth services of its
// process, which remember for a short time the addresses they refused a
// login by email. The orgs service finds them by this interface in the
// discovery of the server, and does not import their package.
type LoginAdmission interface {
	// EmailAdmitted says that the address may now start a login by email
	EmailAdmitted(email string)
}

// Factory returns a factory of the service
func Factory(server gserver.GServer) any {
	if server == nil {
		logger.Panic("trustyca.Factory: invalid parameter")
	}

	return func(cfg *config.Configuration,
		trustycaDb db.OrgsDb,
		dataprotection dataprotection.Provider,
		authorizer authctx.Authorizer) {
		svc := &Service{
			server:         server,
			authorizer:     authorizer,
			cfg:            cfg,
			db:             trustycaDb,
			dataprotection: dataprotection,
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
	logger.KV(xlog.INFO, "closed", ServiceName)
}

// emailAdmitted tells the auth services of the process (LoginAdmission)
// that the address may start a login by email: it has an invitation, or it
// is the address of the user who got a grant. They forget a refusal of the
// address. A process without one, and the other instances, are not told:
// there a refusal ends on its own shortly.
func (s *Service) emailAdmitted(ctx context.Context, email string) {
	var admission LoginAdmission
	err := s.server.Discovery().ForEach(&admission, func(string) error {
		admission.EmailAdmitted(email)
		return nil
	})
	if err != nil {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "email_admitted",
			"err", err.Error())
	}
}

func (s *Service) checkRoleForAction(ctx context.Context, req any, action string) error {
	return authctx.CheckAccess(ctx, s.authorizer, req, action)
}

func (s *Service) OrgsHTTPHandler() restserver.Handle {
	return httppb.GetOrgsHTTPHandler(s, s.checkRoleForAction)
}

// RegisterRoute adds the Status API endpoints to the overall URL router
func (s *Service) RegisterRoute(r restserver.Router) {
	r.POST("/pb.Orgs/:action", s.OrgsHTTPHandler())
}

// RegisterGRPC registers gRPC handler
func (s *Service) RegisterGRPC(r *grpc.Server) {
	pb.RegisterOrgsServer(r, s)
}
