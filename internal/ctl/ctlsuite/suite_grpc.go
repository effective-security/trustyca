package ctlsuite

import (
	"context"
	"net"
	"os"
	"path"
	"sync"

	"github.com/alecthomas/kong"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/api/pb/mockpb"
	"github.com/effective-security/trustyca/api/version"
	"github.com/effective-security/trustyca/internal/ctl"
	"github.com/effective-security/trustyca/privpb"
	privmockpb "github.com/effective-security/trustyca/privpb/mockpb"
	xctl "github.com/effective-security/x/ctl"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// TestSuiteGrpc provider test suite for RPC
type TestSuiteGrpc struct {
	TestSuite
	MockAuth    mockpb.MockAuthServer
	MockStatus  mockpb.MockStatusServer
	MockOrgs    mockpb.MockOrgsServer
	MockBackend privmockpb.MockBackendServer
	MockAdmin   privmockpb.MockAdminServer
	RPCServer   *grpc.Server

	lock     sync.Mutex
	requests []proto.Message
}

// LastRequest returns the request of the last call the mock services
// received, or nil: what a command sent
func (s *TestSuiteGrpc) LastRequest() proto.Message {
	s.lock.Lock()
	defer s.lock.Unlock()
	if len(s.requests) == 0 {
		return nil
	}
	return s.requests[len(s.requests)-1]
}

// record keeps the request of every call the mock services receive
func (s *TestSuiteGrpc) record(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if m, ok := req.(proto.Message); ok {
		s.lock.Lock()
		s.requests = append(s.requests, m)
		s.lock.Unlock()
	}
	return handler(ctx, req)
}

// SetupSuite called once to setup
func (s *TestSuiteGrpc) SetupSuite() {
	pb.RegisterPrintOnce()
	s.setGoldenFile()

	s.Folder = path.Join(os.TempDir(), "test", "trustyca-grpcclient")

	s.Ctl = &ctl.Cli{
		Version: xctl.VersionFlag(version.Current().String()),
		Storage: s.Folder,
	}

	s.Ctl.WithErrWriter(&s.Out).
		WithWriter(&s.Out)

	parser, err := kong.New(s.Ctl,
		kong.Name("trustycactl-test"),
		kong.Description("trustycactl test client"),
		kong.Writers(&s.Out, &s.Out),
		xctl.BoolPtrMapper,
		//kong.Exit(exit),
		kong.ConfigureHelp(kong.HelpOptions{
			Compact: true,
		}),
		kong.Vars{})
	if err != nil {
		s.FailNow("unexpected error constructing Kong: %+v", err)
	}

	s.RPCServer = s.SetupMockGRPC()

	_, err = parser.Parse([]string{"-s", s.Ctl.Server, "--storage", s.Folder})
	if err != nil {
		s.FailNow("unexpected error parsing: %+v", err)
	}
}

// TearDownSuite called once to destroy
func (s *TestSuiteGrpc) TearDownSuite() {
	s.RPCServer.Stop()

	s.TestSuite.TearDownSuite()
}

// SetupTest called before each test
func (s *TestSuiteGrpc) SetupTest() {
	s.Out.Reset()
	s.Ctl.O = ""
}

// TearDownTest called after each test
func (s *TestSuiteGrpc) TearDownTest() {
}

// SetupMockGRPC for testing
func (s *TestSuiteGrpc) SetupMockGRPC() *grpc.Server {
	serv := grpc.NewServer(grpc.UnaryInterceptor(s.record))
	pb.RegisterAuthServer(serv, &s.MockAuth)
	pb.RegisterStatusServer(serv, &s.MockStatus)
	pb.RegisterOrgsServer(serv, &s.MockOrgs)
	privpb.RegisterBackendServer(serv, &s.MockBackend)
	privpb.RegisterAdminServer(serv, &s.MockAdmin)

	var lis net.Listener
	var err error

	for i := 0; i < 5; i++ {
		addr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort("localhost", "0"))
		if err != nil {
			continue
		}
		s.T().Logf("%s: starting on %s", s.T().Name(), addr)

		lis, err = net.ListenTCP("tcp", addr)
		if err == nil {
			break
		}
		s.T().Logf("ERROR: %s: starting on %s, err=%v", s.T().Name(), addr, err)
	}
	s.Require().NoError(err)

	s.Ctl.Server = lis.Addr().String()

	go func() {
		_ = serv.Serve(lis)
	}()

	// allow to start
	//time.Sleep(1 * time.Second)
	return serv
}
