package admin

import (
	"context"
	"net"
	"testing"

	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/privpb/proxypb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// TestForward exercises both gRPC hops. The operator selected org 7 at
// login and explicitly manages org 42. The backend sees the person who
// approved a ceremony, including when Admin runs in a separate process.
func TestForward(t *testing.T) {
	operator := identity.NewIdentity(authctx.AdminRoleName, "23", "7", nil, "", "", identity.MethodDPoP)
	proxy := identity.NewIdentity(authctx.AdminProxyRoleName, "admin-proxy", "", nil, "", "", identity.MethodCertificate)
	listen := func(id identity.Identity, auth grpc.UnaryServerInterceptor, register func(*grpc.Server)) *grpc.ClientConn {
		t.Helper()
		lis := bufconn.Listen(1 << 20)
		srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			ctx = identity.AddToContext(ctx, identity.NewRequestContext(id, info.FullMethod))
			return auth(ctx, req, info, handler)
		}))
		register(srv)
		go func() { _ = srv.Serve(lis) }()
		t.Cleanup(srv.Stop)
		conn, err := grpc.NewClient("passthrough:///bufnet",
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		return conn
	}
	be := listen(proxy, authctx.NewAuthUnaryBackendInterceptor(nil), func(s *grpc.Server) {
		privpb.RegisterBackendServer(s, &operatorBackend{})
	})
	svc := &Service{backend: shared.NewStaticBackendLocator(proxypb.NewBackendClient(be, nil))}
	t.Cleanup(svc.Close)
	conn := listen(operator, authctx.NewAuthUnaryInterceptor(nil, nil), svc.RegisterGRPC)
	req := &privpb.ApproveCeremonyRequest{
		OrgID: "42",
		ID:    "123",
	}
	res, err := privpb.NewAdminClient(conn).ApproveCeremony(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, req.OrgID, res.OrgID)
	assert.Equal(t, req.ID, res.ID)
	require.Len(t, res.Approvals, 1)
	assert.Equal(t, "user:23", res.Approvals[0].Principal)
	verify := privpb.NewBackendClient(be)
	_, err = verify.ApproveCeremony(t.Context(), req)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	user := identity.NewIdentity("user", "23", "7", nil, "", "", identity.MethodDPoP)
	ctx := authctx.NewTrustyCtx(t.Context(), identity.NewRequestContext(user, privpb.Admin_ApproveCeremony_FullMethodName))
	_, err = verify.ApproveCeremony(ctx, req)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	ctx = authctx.NewTrustyCtx(t.Context(), identity.NewRequestContext(operator, privpb.Admin_ListIssuers_FullMethodName))
	_, err = verify.ListIssuers(ctx, &privpb.ListIssuersRequest{OrgID: "42"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

type operatorBackend struct {
	privpb.UnimplementedBackendServer
}

func (*operatorBackend) ApproveCeremony(ctx context.Context, req *privpb.ApproveCeremonyRequest) (*pb.Ceremony, error) {
	return &pb.Ceremony{
		OrgID:     req.OrgID,
		ID:        req.ID,
		Approvals: []*pb.CeremonyApproval{{Principal: "user:" + authctx.FromContext(ctx).UserID().String()}},
	}, nil
}

// Only support lists have their own request types. Every operation forwarded
// to the signing plane uses the exact Backend contract.
func TestAdminMethods(t *testing.T) {
	admin := privpb.File_admin_proto.Services().ByName("Admin").Methods()
	backend := privpb.File_backend_proto.Services().ByName("Backend").Methods()
	for _, name := range []protoreflect.Name{"SignCertificate", "SignOCSP", "UpdateCertificateLabel", "ListRevokedCertificates"} {
		assert.Nil(t, admin.ByName(name))
	}
	aliases := privpb.GetMethodAliases()
	for i := range admin.Len() {
		method := admin.Get(i)
		path := "/" + privpb.Admin_ServiceDesc.ServiceName + "/" + string(method.Name())
		info := privpb.GetMethodInfo(path)
		require.NotNil(t, info, path)
		assert.Equal(t, path, aliases[info.CliCmd], "missing or duplicate cli_cmd for %s", path)

		switch method.Name() {
		case "ListOrgs", "ListProjects", "ListCertificates", "ListIssuers":
			continue
		}
		counterpart := backend.ByName(method.Name())
		require.NotNil(t, counterpart, string(method.Name()))
		assert.Same(t, counterpart.Input(), method.Input())
		assert.Same(t, counterpart.Output(), method.Output())
	}
}
