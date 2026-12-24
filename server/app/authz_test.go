package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	tcredentials "github.com/effective-security/porto/gserver/credentials"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/restserver/authz"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// Check service, operator and unprivileged identities on both listeners.
var backendRoles = []string{authctx.AdminProxyRoleName, "trustyca-ra", "trustyca-aia", "trustyca-admin", "trustyca-peer", "trustyca-client", "user", identity.GuestRoleName}

const operatorRole = authctx.AdminRoleName
const adminURI = "spiffe://trustyca/admin"

// aiaMethods are the only methods of the backend the AIA identity may call:
// it forwards OCSP requests
var aiaMethods = map[string]bool{
	privpb.Backend_SignOCSP_FullMethodName: true,
}

// Test_Authz_CAMethods checks every RPC against the listener role matrix.
func Test_Authz_CAMethods(t *testing.T) {
	cfg := devConfig(t)
	backend := cfg.HTTPServers[config.BackendServerName]
	require.NotNil(t, backend)
	wfe := cfg.HTTPServers[config.WFEServerName]
	require.NotNil(t, wfe)
	aia := cfg.HTTPServers[config.AIAServerName]
	require.NotNil(t, aia)

	caMethods := serviceMethods(&pb.CA_ServiceDesc)
	backendMethods := serviceMethods(&privpb.Backend_ServiceDesc)
	adminMethods := serviceMethods(&privpb.Admin_ServiceDesc)
	cisMethods := serviceMethods(&pb.CIS_ServiceDesc)
	require.NotEmpty(t, caMethods)
	require.NotEmpty(t, backendMethods)
	require.NotEmpty(t, adminMethods)
	require.NotEmpty(t, cisMethods)

	allowed := allowedFor

	// the backend authenticates service identities over mTLS
	// (Test_Identity_Backend)
	assert.ElementsMatch(t, []string{"status", "backend"}, backend.Services)
	require.NotNil(t, backend.IdentityMap)
	assert.True(t, backend.IdentityMap.TLS.Enabled)
	require.NotNil(t, backend.ServerTLS)
	assert.False(t, backend.ServerTLS.GetClientCertAuth(), "allow anonymous probes")
	// the public CA takes the org of a token, which a service identity has
	// not: the backend does not serve it, and has no rule for it
	for _, method := range caMethods {
		for _, role := range backendRoles {
			assert.False(t, allowed(t, backend.Authz, role, method), "backend %s for %s", method, role)
		}
	}
	for _, method := range backendMethods {
		for _, role := range backendRoles {
			want := role == "trustyca-peer" || role == "trustyca-ra" || role == authctx.AdminProxyRoleName ||
				(role == "trustyca-aia" && aiaMethods[method])
			assert.Equal(t, want, allowed(t, backend.Authz, role, method), "backend %s for %s", method, role)
		}
	}
	for _, method := range adminMethods {
		for _, role := range backendRoles {
			assert.False(t, allowed(t, backend.Authz, role, method), "backend %s for %s", method, role)
			assert.Equal(t, role == "trustyca-admin", allowed(t, wfe.Authz, role, method), "wfe %s for %s", method, role)
		}
	}
	// the backend denies by default: a service it does not serve, and the
	// routes of the wfe, have no rule
	for _, path := range []string{pb.Orgs_GetOrg_FullMethodName, pb.Auth_Caller_FullMethodName, pb.CIS_GetCertificateStatus_FullMethodName, pb.PathForAuthorize, "/"} {
		for _, role := range backendRoles {
			assert.False(t, allowed(t, backend.Authz, role, path), "backend %s for %s", path, role)
		}
	}
	for _, path := range []string{pb.PathForStatusVersion, pb.Status_Version_FullMethodName, "/healthz", "/metrics"} {
		assert.True(t, allowed(t, backend.Authz, identity.GuestRoleName, path), "backend %s", path)
	}

	// the wfe accepts users, API keys and the mapped administrator. It
	// serves the CA, which forwards every call to the backend, and the CIS to
	// authenticated callers of any role
	require.NotNil(t, wfe.IdentityMap)
	assert.True(t, wfe.IdentityMap.TLS.Enabled)
	assert.Equal(t, "user", wfe.IdentityMap.TLS.DefaultAuthenticatedRole)
	assert.Equal(t, map[string][]string{operatorRole: {adminURI}}, wfe.IdentityMap.TLS.Roles)
	require.NotNil(t, wfe.ServerTLS)
	assert.False(t, wfe.ServerTLS.GetClientCertAuth(), "browsers connect without a client certificate")
	assert.Contains(t, wfe.Services, "ca")
	assert.Contains(t, wfe.Services, "cis")
	assert.NotContains(t, wfe.Services, "backend")
	assert.Contains(t, wfe.Services, "admin")
	assert.NotContains(t, wfe.Services, "aia")
	for _, method := range append(slices.Clone(cisMethods), caMethods...) {
		assert.False(t, allowed(t, wfe.Authz, identity.GuestRoleName, method), "wfe %s for a guest", method)
		assert.True(t, allowed(t, wfe.Authz, "user", method), "wfe %s for a user", method)
		assert.True(t, allowed(t, wfe.Authz, "trustyca-admin", method), "wfe %s for the admin", method)
		assert.NotContains(t, wfe.IdentityMap.SkipAuthPaths, method, "the CIS and CA methods are authenticated")
	}

	// the aia listener is public and plain HTTP: no identity mapping, the
	// AIA and status routes open to a guest, every other path refused
	assert.Nil(t, aia.IdentityMap)
	assert.Nil(t, aia.ServerTLS)
	assert.Equal(t, []string{"status", "aia"}, aia.Services)
	for _, path := range []string{
		pb.PathForOCSP,
		"/v1/ocsp/MEowSDBGMEQwQjAJBgUrDgMCGgUA",
		"/v1/ocspi/0a1b2c",
		"/v1/ocspi/0a1b2c/MEowSDBGMEQwQjAJBgUrDgMCGgUA",
		"/v1/cert/0a1b2c",
		"/v1/crl/0a1b2c",
		pb.PathForStatusNode,
		pb.PathForStatusVersion,
		pb.Status_Version_FullMethodName,
		"/healthz",
	} {
		assert.True(t, allowed(t, aia.Authz, identity.GuestRoleName, path), "aia %s", path)
	}
	for _, path := range []string{"/", "/v1", "/v1/auth/providers", pb.PathForAuthorize, pb.Orgs_GetOrg_FullMethodName, pb.CA_SignOCSP_FullMethodName, privpb.Backend_SignOCSP_FullMethodName, privpb.Admin_ListOrgs_FullMethodName} {
		for _, role := range backendRoles {
			assert.False(t, allowed(t, aia.Authz, role, path), "aia %s for %s", path, role)
		}
	}
	for _, path := range cisMethods {
		assert.False(t, allowed(t, aia.Authz, "user", path), "aia %s: the JSON API is the wfe's", path)
	}
}

// Test_Authz_WFEPublicPaths checks what the wfe serves without a session: the
// pages of the UI, each at its own path, the login and the status. The wfe
// denies by default, so a path without a rule is refused to every identity.
func Test_Authz_WFEPublicPaths(t *testing.T) {
	wfe := devConfig(t).HTTPServers[config.WFEServerName]
	require.NotNil(t, wfe)
	public := append([]string{
		"/",
		pb.PathForLoginPage,
		pb.PathForAuthenticatedPage,
		"/favicon.ico",
		"/healthz",
		"/metrics",
		pb.PathForAuthProviders,
		pb.PathForAuthCallback,
		pb.PathForAuthorize,
		pb.PathForAuthOrg,
		pb.PathForAuthUserinfo,
		pb.PathForAuthUserToken,
		pb.PathForStatusCaller,
		pb.PathForRemoveCookie,
		pb.PathForStatusVersion,
		pb.PathForStatusServer,
		pb.PathForStatusNode,
	}, serviceMethods(&pb.Auth_ServiceDesc)...)
	public = append(public, serviceMethods(&pb.Status_ServiceDesc)...)
	for _, path := range public {
		assert.True(t, allowedFor(t, wfe.Authz, identity.GuestRoleName, path), path)
	}
	// every other service has its rule
	for _, method := range serviceMethods(&pb.Orgs_ServiceDesc) {
		assert.False(t, allowedFor(t, wfe.Authz, identity.GuestRoleName, method), "%s for a guest", method)
		assert.True(t, allowedFor(t, wfe.Authz, "user", method), "%s for a user", method)
	}
	for _, path := range []string{
		"/unlisted",
		pb.PathForLoginPage + "/unlisted",
		pb.PathForAuthenticatedPage + "/unlisted",
		"/v1",
		"/v1/unlisted",
		"/pb.Unlisted/Get",
		privpb.Backend_ListRoots_FullMethodName,
	} {
		for _, role := range backendRoles {
			assert.False(t, allowedFor(t, wfe.Authz, role, path), "%s for %s", path, role)
		}
	}
}

// Test_Identity_Backend checks that only the WFE maps operator tokens.
func Test_Identity_Backend(t *testing.T) {
	cfg := devConfig(t)
	backend := cfg.HTTPServers[config.BackendServerName]
	require.NotNil(t, backend)
	wfe := cfg.HTTPServers[config.WFEServerName]
	require.NotNil(t, wfe)
	require.NotNil(t, backend.IdentityMap)
	assert.False(t, backend.IdentityMap.DPoP.Enabled)
	assert.False(t, backend.IdentityMap.JWT.Enabled)
	assert.NotContains(t, backend.IdentityMap.TLS.Roles, operatorRole)
	idm := wfe.IdentityMap
	require.NotNil(t, idm)
	assert.True(t, idm.DPoP.Enabled)
	admins := idm.DPoP.Roles[operatorRole]
	require.NotEmpty(t, admins)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := dpop.NewSigner(key)
	require.NoError(t, err)
	claims := func(email string) jwt.MapClaims {
		return jwt.MapClaims{
			"iss":   idm.DPoP.Issuer,
			"aud":   idm.DPoP.Audience,
			"sub":   "7",
			"email": email,
			"org":   "42",
			"cnf":   map[string]any{"jkt": signer.JWKThumbprint()},
		}
	}
	bearer := claims(admins[0])
	delete(bearer, "cnf")
	prov, err := roles.New(idm, tokenParser{
		"bearer":   bearer,
		"operator": claims(admins[0]),
		"user":     claims("user1@trustyca.io"),
	})
	require.NoError(t, err)

	method := privpb.Admin_ListRoots_FullMethodName
	call := func(t *testing.T, authorization string) identity.Identity {
		t.Helper()
		_, token, _ := strings.Cut(authorization, " ")
		proof, err := signer.Sign(context.Background(), http.MethodPost, &url.URL{Scheme: "https", Host: "localhost:8880", Path: method},
			map[string]any{dpop.ClaimAccessTokenHash: dpop.AccessTokenHash(token)})
		require.NoError(t, err)
		md := metadata.Pairs(
			tcredentials.TokenFieldNameGRPC, authorization,
			header.DPoP, proof,
			header.Authority, "localhost:8880",
		)
		id, err := prov.IdentityFromContext(metadata.NewIncomingContext(context.Background(), md), method)
		require.NoError(t, err)
		return id
	}
	operator := call(t, header.DPoP+" operator")
	assert.Equal(t, operatorRole, operator.Role())
	assert.Equal(t, "42", operator.Tenant(), "the org of the login, which is not the scope of the operator")
	assert.True(t, allowedFor(t, wfe.Authz, operator.Role(), method))
	user := call(t, header.DPoP+" user")
	assert.Equal(t, idm.DPoP.DefaultAuthenticatedRole, user.Role())
	assert.False(t, allowedFor(t, wfe.Authz, user.Role(), method))
	assert.Equal(t, "user", call(t, "Bearer bearer").Role())
	prov, err = roles.New(backend.IdentityMap, tokenParser{})
	require.NoError(t, err)
	method = privpb.Backend_ListRoots_FullMethodName

	certificate := func(t *testing.T, uri string) identity.Identity {
		t.Helper()
		id, err := prov.IdentityFromContext(certificateContext(t, uri), method)
		require.NoError(t, err)
		return id
	}
	assert.Equal(t, authctx.AdminProxyRoleName, certificate(t, "spiffe://trustyca/admin-proxy").Role())
	admin := certificate(t, adminURI)
	assert.Equal(t, backend.IdentityMap.TLS.DefaultAuthenticatedRole, admin.Role())
	assert.False(t, allowedFor(t, backend.Authz, admin.Role(), method))
	assert.Equal(t, "trustyca-ra", certificate(t, "spiffe://trustyca/ra").Role())
	assert.Equal(t, authctx.PeerRoleName, certificate(t, "spiffe://trustyca/peer").Role())
}

func certificateContext(t *testing.T, spiffe string) context.Context {
	t.Helper()
	u, err := url.Parse(spiffe)
	require.NoError(t, err)
	crt := &x509.Certificate{URIs: []*url.URL{u}, Subject: pkix.Name{CommonName: "test"}}
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{crt}}},
	})
}

func Test_Identity_WFE(t *testing.T) {
	wfe := devConfig(t).HTTPServers[config.WFEServerName]
	require.NotNil(t, wfe)
	prov, err := roles.New(wfe.IdentityMap, tokenParser{})
	require.NoError(t, err)
	for _, test := range []struct {
		name string
		ctx  context.Context
		role string
	}{
		{"admin", certificateContext(t, adminURI), operatorRole},
		{"unrelated", certificateContext(t, "spiffe://trustyca/ra"), "user"},
		{"browser", context.Background(), identity.GuestRoleName},
	} {
		t.Run(test.name, func(t *testing.T) {
			id, err := prov.IdentityFromContext(test.ctx, pb.CA_ListRoots_FullMethodName)
			require.NoError(t, err)
			assert.Equal(t, test.role, id.Role())
		})
	}
}

// tokenParser returns the claims of a token by its value, as a jwt.Parser
// does for a token it verified; it checks the issuer and audience the
// listener expects
type tokenParser map[string]jwt.MapClaims

// ParseToken returns the claims of the token
func (p tokenParser) ParseToken(_ context.Context, token string, cfg *jwt.VerifyConfig) (jwt.MapClaims, error) {
	claims, ok := p[token]
	if !ok {
		return nil, errors.New("invalid token")
	}
	if cfg.ExpectedIssuer != claims.String("iss") || !slices.Contains(cfg.ExpectedAudience, claims.String("aud")) {
		return nil, errors.New("invalid issuer or audience")
	}
	return claims, nil
}

// GetRevocation returns no revocation checker
func (tokenParser) GetRevocation() jwt.Revocation { return nil }

// SetRevocation ignores the checker
func (tokenParser) SetRevocation(jwt.Revocation) {}

// Listener rules do not depend on the test machine's network interfaces.
type listenerNode struct{}

func (listenerNode) HostName() string { return "authz-test" }
func (listenerNode) NodeName() string { return "authz-test" }
func (listenerNode) LocalIP() string  { return "127.0.0.1" }

// devConfig loads etc/dev/trustyca-config.yaml
func devConfig(t *testing.T) *config.Configuration {
	t.Helper()
	cfgPath, err := filepath.Abs(projFolder + "etc/dev/" + config.ConfigFileName)
	require.NoError(t, err)
	cfg := new(config.Configuration)
	factory, err := configloader.NewFactory(listenerNode{}, nil, "TRUSTYCA_")
	require.NoError(t, err)
	_, err = factory.LoadForHostName(cfgPath, listenerNode{}.HostName(), cfg)
	require.NoError(t, err)
	return cfg
}

// allowedFor returns true when the authz interceptor of the listener admits
// the role to the method
func allowedFor(t *testing.T, cfg *authz.Config, role, method string) bool {
	t.Helper()
	prov, err := authz.New(cfg)
	require.NoError(t, err)
	prov.SetGRPCRoleMapper(func(context.Context) identity.Identity {
		return identity.NewIdentity(role, role, "", nil, "", "", identity.MethodCertificate)
	})
	called := false
	_, err = prov.NewUnaryInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: method},
		func(context.Context, any) (any, error) {
			called = true
			return nil, nil
		})
	return err == nil && called
}

// serviceMethods returns the full names of the methods of a gRPC service
func serviceMethods(desc *grpc.ServiceDesc) []string {
	res := make([]string, 0, len(desc.Methods))
	for _, m := range desc.Methods {
		res = append(res, "/"+desc.ServiceName+"/"+m.MethodName)
	}
	return res
}
