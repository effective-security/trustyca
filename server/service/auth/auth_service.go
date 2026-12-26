package auth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/marshal"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/api/pb/httppb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ServiceName provides the Service Name for this package
const ServiceName = "auth"

const (
	// maxEmailProviders is the number of addresses whose provider an
	// instance remembers
	maxEmailProviders = 100
	// emailProviderTTL is how long an instance remembers the provider it
	// selected for an address: the longest a change of the mail exchangers
	// of a domain takes to select another provider. It bounds nothing about
	// who is admitted, which is asked for every login.
	emailProviderTTL = 5 * time.Minute

	// reasonRequestEnded is the log reason of a login that is unavailable
	// because its request ended before the DB answered
	reasonRequestEnded = "request_ended"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/service", ServiceName)

// Service defines the Auth service
type Service struct {
	// allow to change in unittest
	BaseURL   *url.URL
	JwtSigner jwt.Signer
	JwtParser jwt.Parser
	//Emailer   emailer.Provider

	//	clientFactory      backendclient.Factory
	authorizer     authctx.Authorizer
	server         gserver.GServer
	cfg            *config.Configuration
	dataprotection dataprotection.Provider
	db             db.OrgsDb
	cache          cache.Provider
	// dpopReplay records the accepted DPoP proofs of the logins, a limited
	// number at a time, in the store that the listeners of every instance
	// record theirs in
	dpopReplay    dpop.ReplayCache
	oauthProvider *oauth2client.Provider

	// emailProviders keeps the provider selected for an address of a login
	// by email, refusedEmails the addresses that are not admitted: the
	// memory of this instance. Nothing keeps that an address was admitted:
	// an entry of emailProviders is read only after the admission of its
	// address was asked again (providerForEmail), so it may outlive the
	// invitation or the user of the address.
	emailProviders *expirable.LRU[string, *oauth2client.Client]
	refusedEmails  *emailRefusals

	// lookupMX resolves the mail exchangers of the domain of a login by
	// email that no provider is configured for; nil is the resolver of the
	// host. The tests replace it.
	lookupMX mxLookup
}

// Factory returns a factory of the service
func Factory(server gserver.GServer) any {
	if server == nil {
		logger.Panic("auth.Factory: invalid parameter")
	}

	return func(cfg *config.Configuration,
		oauthProvider *oauth2client.Provider,
		jwtParser jwt.Parser,
		jwtSigner jwt.Signer,
		dp dataprotection.Provider,
		trustycaDb db.OrgsDb,
		cache cache.Provider,
		authorizer authctx.Authorizer,
		//clientFactory backendclient.Factory,
		//emailer emailer.Provider,
	) error {
		replay, err := newLoginReplay(cache, maxLoginProofs)
		if err != nil {
			return err
		}
		refused, err := newEmailRefusals(maxRefusals, refusalTTL, time.Now)
		if err != nil {
			return err
		}
		svc := &Service{
			server:         server,
			cfg:            cfg,
			oauthProvider:  oauthProvider,
			JwtParser:      jwtParser,
			JwtSigner:      jwtSigner,
			dataprotection: dp,
			db:             trustycaDb,
			cache:          cache,
			dpopReplay:     replay,
			authorizer:     authorizer,

			emailProviders: expirable.NewLRU[string, *oauth2client.Client](maxEmailProviders, nil, emailProviderTTL),
			refusedEmails:  refused,
			lookupMX:       resolveMX,
		}

		server.AddService(svc)
		return nil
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

// OnStarted is called when the server started and
// is ready to serve requests
func (s *Service) OnStarted() error {
	return nil
}

// Close the subservices and its resources
func (s *Service) Close() {
	logger.KV(xlog.INFO, "closed", ServiceName)
}

func (s *Service) checkRoleForAction(ctx context.Context, req any, action string) error {
	return authctx.CheckAccess(ctx, s.authorizer, req, action)
}

func (s *Service) AuthHTTPHandler() restserver.Handle {
	return httppb.GetAuthHTTPHandler(s, s.checkRoleForAction)
}

// RegisterRoute adds the Status API endpoints to the overall URL router
func (s *Service) RegisterRoute(r restserver.Router) {
	// add HTTP proxy
	r.POST(pb.PathForAuth, s.AuthHTTPHandler())

	r.GET(pb.PathForAuthProviders, s.AuthProvidersHandler())
	r.POST(pb.PathForAuthProviders, s.AuthProvidersHandler())

	// the org switch of a cookie session, which also replaces the cookie
	r.POST(pb.PathForAuthOrg, s.AuthOrgHandler())

	r.GET(pb.PathForAuthCallback, s.CallbackHandler())
	r.POST(pb.PathForAuthCallback, s.CallbackHandler())

	r.GET(pb.PathForAuthorize, s.AuthorizeHandler())
	// //r.POST(pb.PathForToken, s.TokenHandler())

	r.GET(pb.PathForAuthUserinfo, s.UserinfoHandler())
	r.GET(pb.PathForAuthUserToken, s.UserTokenHandler())

	r.GET(pb.PathForStatusCaller, s.callerStatus())

	// DELETE only: a cookie session passes the CSRF check on unsafe methods
	// only, so a GET would let any page that embeds the URL sign the user out
	r.DELETE(pb.Auth_RevokeToken_FullMethodName, s.RevokeTokenHandler())

	// GET reads the API key headers; POST goes through the HTTP proxy
	r.GET(pb.Auth_AuthenticateAPIKey_FullMethodName, s.AuthenticateAPIKeyHandler())

	r.DELETE(pb.PathForRemoveCookie, s.RemoveCookieHandler())
}

// RegisterGRPC registers gRPC handler
func (s *Service) RegisterGRPC(r *grpc.Server) {
	pb.RegisterAuthServer(r, s)
}

// Protect returns encrypted value in base64url encoded format
func (s *Service) Protect(ctx context.Context, v any) (string, error) {
	return dataprotection.ProtectObject(ctx, s.dataprotection, v)
}

// Unprotect decrypts and unmarshals protected string to a struct
func (s *Service) Unprotect(ctx context.Context, protected string, v any) error {
	return dataprotection.UnprotectObject(ctx, s.dataprotection, protected, v)
}

// Db returns OrgsDb for unit tests
func (s *Service) Db() db.OrgsDb {
	return s.db
}

// OAuthProvider returns the OAuth2 client registry.
// Config returns a copy, so tests that retarget a provider register a new client.
func (s *Service) OAuthProvider() *oauth2client.Provider {
	return s.oauthProvider
}

// OAuthConfig returns oauth2client.Config,
// to be used in tests
func (s *Service) AuthProvider(ctx context.Context, provider pb.IDP_Enum) (*oauth2client.Client, error) {
	p := s.oauthProvider.ClientForProvider(strings.ToLower(provider.String()))
	if p != nil {
		return p, nil
	}
	return nil, httperror.InvalidRequest("unsupported provider: %s", provider)
}

// SetAuthProvider sets the OAuth2 client for the provider,
// override the existing client if it exists.
// to be used in tests
func (s *Service) SetAuthProvider(ctx context.Context, cfg *oauth2client.ClientConfig) error {
	return s.oauthProvider.RegisterClient(cfg, true)
}

// AuthProviderForEmail checks if the email is allowed to login,
// and returns oauth2client.Client for the provider.
// On a local instance (config.Service.IsLocal) an address with the
// localEmailPrefix signs in through the `local` provider. The callback still enforces
// RequireInvitations. Elsewhere it is an ordinary address.
//
// The provider of an admitted address (isEmailAllowedLogin) is the one whose
// configuration lists the address or its domain, else the one that receives
// the mail of the domain (clientForMX), when it is configured for every
// domain.
//
// The admission is asked on every call and is never remembered: an address
// whose invitation or user is gone is refused by the next call, on every
// instance, whatever removed it. What the instance remembers is the
// provider it selected for an address, for emailProviderTTL, so that the
// DNS is not asked for every login, and the refusal of an address that is
// not admitted, for refusalTTL or until EmailAdmitted. An admitted address
// with no provider is resolved again by the next call, so a failure of the
// DNS does not deny it. Neither does a failure of the DB, which is
// errLoginUnavailable and not a refusal.
//
// The address is taken to its one form first (normalEmail), however the
// caller writes it, and that form is what is admitted, selects the provider
// and is remembered. One longer than the API takes is InvalidArgument
// (validLoginEmail).
func (s *Service) AuthProviderForEmail(ctx context.Context, email string) (*oauth2client.Client, error) {
	email = normalEmail(email)
	err := validLoginEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	return s.providerForEmail(ctx, email)
}

// normalEmail returns the one form of an address of a login by email:
// without the white space around it and in lower case, which is how the DB
// compares the addresses of users and invitations. The routes and
// AuthProviderForEmail take an address to it before anything else, and
// EmailAdmitted does the same, so that the admission, the selection of the
// provider and what the instance remembers never see two spellings of one
// address.
func normalEmail(email string) string {
	return config.NormalEmail(email)
}

// validLoginEmail checks an address in the form of normalEmail against the
// limit of the API (pb.AuthProvidersRequest.Email, which the gRPC server
// checks for the address as it is sent, before it calls the service). A
// longer one is InvalidArgument on every route, before it is looked up,
// remembered or logged.
func validLoginEmail(ctx context.Context, email string) error {
	return (&pb.AuthProvidersRequest{Email: email}).Validate(ctx)
}

// providerForEmail is AuthProviderForEmail for an address that is in the
// form of normalEmail and passed validLoginEmail.
//
// It asks whether the address is admitted before it reads the provider it
// remembers for it: the invitation or the user of the address can be gone
// since the provider was selected, deleted by this instance or by another
// one, or the invitation past its time, and nobody tells the service. So a
// lookup that read the DB before a deletion and answers after it leaves
// nothing that admits the address.
func (s *Service) providerForEmail(ctx context.Context, email string) (*oauth2client.Client, error) {
	if strings.HasPrefix(email, localEmailPrefix) && s.isLocal() {
		return s.AuthProvider(ctx, pb.IDP_Local)
	}

	refused, lookup := s.refusedEmails.lookup(email)
	if refused {
		return nil, errRestrictedUsers
	}

	err := s.isEmailAllowedLogin(ctx, email)
	if err != nil {
		if errors.Is(err, errRestrictedUsers) {
			s.refusedEmails.add(email, lookup)
		}
		return nil, err
	}
	if cl, found := s.emailProviders.Get(email); found {
		return cl, nil
	}
	cl := s.oauthProvider.ClientForEmail(email)
	if cl == nil {
		// no provider lists the address or its domain
		cl = s.clientForMX(ctx, email)
	}
	if cl == nil {
		return nil, httperror.Forbidden("no provider for email: %s", email)
	}
	// a copy, as emailRefusals keeps one: the address can be a part of a much
	// longer text of the request, which the cache would keep in memory
	s.emailProviders.Add(strings.Clone(email), cl)
	return cl, nil
}

// EmailAdmitted tells the service that the address may now start a login by
// email: it was invited, or it is a user. The service forgets that it
// refused the address; the instances that are not told keep their refusal
// for refusalTTL at most, or until one of their logins reads the admission
// from the DB (isEmailAllowedLogin), which a remembered refusal keeps from
// asking. The address can be written in any way: it is taken to its one
// form (normalEmail).
func (s *Service) EmailAdmitted(email string) {
	s.refusedEmails.admit(normalEmail(email))
}

// loginAdmission is an auth service of the process, as far as another one
// tells it about an admitted address
type loginAdmission interface {
	EmailAdmitted(email string)
}

// emailAdmitted tells this service and the other auth services of the
// process, those of the other listeners, that the address may now start a
// login by email. It finds them in the discovery of the server, as the
// orgs service does for an invitation.
func (s *Service) emailAdmitted(ctx context.Context, email string) {
	s.EmailAdmitted(email)

	var other loginAdmission
	err := s.server.Discovery().ForEach(&other, func(string) error {
		if other != loginAdmission(s) {
			other.EmailAdmitted(email)
		}
		return nil
	})
	if err != nil {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "email_admitted",
			"err", err.Error())
	}
}

// isAllowedRedirect compares the host of the redirect URL of a login, whole and
// without its port, with the entries of auth.allowed_redirect_domains. The host
// is the one the parser finds: a name before an @ or in the path is none. Only
// the case of its ASCII letters makes no difference (config.LowerHost): a host
// with another character that lower case or an IDN mapping would take to an
// ASCII letter is not the entry it looks like, and neither is a name with a dot
// at its end. A URL without a host matches no entry. The entries are host names
// or addresses in the form that config.CheckRedirectDomains accepts, or the app
// does not start; a Service built without the app has them as they are.
func (s *Service) isAllowedRedirect(redirect string) error {
	if len(s.cfg.Auth.AllowedRedirectDomains) == 0 {
		return nil
	}

	u, err := url.Parse(redirect)
	if err != nil {
		return httperror.Forbidden("invalid redirect_url")
	}

	host := config.LowerHost(u.Hostname())
	if host == "" || !slices.Contains(s.cfg.Auth.AllowedRedirectDomains, host) {
		return httperror.Forbidden("redirect_url not_allowed")
	}
	return nil
}

// isEmailAllowedLogin admits an address to the login by email before any
// identity provider is involved: an address of auth.allowed_domains, an
// operator of the listener (the `trustyca-admin` email mapping of either
// login method, since the method is not known yet), a user, or an invitee.
// Any other address is errRestrictedUsers. A DB that cannot say whether the
// address is a user or an invitee is errLoginUnavailable
// (admissionUnavailable): it is not a refusal. It decides who is sent to an identity
// provider, not who gets a token: the callback checks
// auth.require_invitations for the verified address and the method of the
// login.
//
// A user or an invitation that admits the address is read every time: an
// invitation counts until it is deleted or its time passes, by the time of
// the DB, a user until it is deleted, and a user without a grant is still a
// user. It is one read that returns one boolean (db.IsEmailAdmitted), by
// the indexes of the addresses of the users and of the invitations, however
// many invitations the address has. One statement sees one state of the DB:
// the first login of an invitee writes the user (LoginUser) before it
// deletes the invitation it accepts (AcceptInvites), so an address that is
// admitted all along is never read as neither.
//
// An admission that is read from the DB ends the refusal of the address in
// the memory of the instance, as EmailAdmitted does: a login that read the
// DB before the admission and answers after this one does not remember its
// refusal (emailRefusals.admit). It keeps nothing for the address, and it
// skips no read: the next call asks the DB again. An address that the
// configuration admits is never refused, so nothing is done for it.
//
// The address is in the form of normalEmail, and every source is asked in
// that form: the allowed domains are compared in it, however they are
// written in the configuration, the DB compares in lower case, and the
// mapping of the operators is compared as it is written, which is how the
// listener gives the role to the address of a token. The app does not start
// with an operator that is written in another form (config.CheckRoles).
func (s *Service) isEmailAllowedLogin(ctx context.Context, email string) error {
	parts := strings.Split(email, "@")
	domain := parts[len(parts)-1]
	allowed := slices.ContainsFunc(s.cfg.Auth.AllowedDomains, func(configured string) bool {
		return normalEmail(configured) == domain
	})
	if allowed {
		return nil
	}

	identities := s.server.Configuration().IdentityMap
	if loginAdmin(identities, email, false) || loginAdmin(identities, email, true) {
		return nil
	}

	// PostgreSQL holds no text with a NUL or with bytes that are not UTF-8,
	// and fails the query that has one: no user and no invitee has such an
	// address, and it is not a failure for a caller to repeat
	if !utf8.ValidString(email) || strings.ContainsRune(email, 0) {
		return errRestrictedUsers
	}

	admitted, err := s.db.IsEmailAdmitted(ctx, email)
	if err != nil {
		return admissionUnavailable(ctx, errors.WithMessage(err, "unable to read the admission of a login by email"))
	}
	if admitted {
		// a user, or invited: the instance has seen the admission, as when
		// it is told of one (EmailAdmitted). A login that asked the DB
		// before the invitation or the user was there may still be on its
		// way to remember a refusal, which the next login would be answered
		// with.
		s.refusedEmails.admit(email)
		return nil
	}

	logger.ContextKV(ctx, xlog.DEBUG, "reason", "isEmailAllowedLogin", "email", email)
	return errRestrictedUsers
}

// admissionUnavailable returns the answer of a login by email whose address
// the DB could not check: errLoginUnavailable, HTTP 503, which says nothing
// about the address or the failure. The cause is for the log, and it is
// logged once, by what answers the request: marshal.WriteJSON, the log
// interceptor of the gRPC server, writeOauthError.
//
// A read also fails when the request has ended: its client left, or its
// deadline passed. That is no failure of the DB, and any caller can cause
// it: the gRPC code is the one of the context (Canceled, DeadlineExceeded),
// which the gRPC server logs below ERROR or not at all, and the REST
// handlers log it with writeLoginError and writeOauthError (requestEnded).
func admissionUnavailable(ctx context.Context, cause error) error {
	res := httperror.NewGrpcFromCtx(ctx, codes.Unavailable, loginUnavailable).WithCause(cause)
	if err := ctx.Err(); err != nil {
		res.RPCStatus = status.FromContextError(err).Code()
	}
	return res
}

// requestEnded reports whether the login is unavailable to a request that
// has ended, which is not a failure of the server to log as one
func requestEnded(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, errLoginUnavailable)
}

// writeLoginError answers a REST request with the error of a login by
// email. marshal.WriteJSON logs a 503 as a failure of the server, with its
// cause; the one of a request that has ended (requestEnded) is written
// without it and logged here, below ERROR.
func writeLoginError(w http.ResponseWriter, r *http.Request, err error) {
	ctx := r.Context()
	var res *httperror.Error
	if !requestEnded(ctx, err) || !errors.As(err, &res) {
		marshal.WriteJSON(w, r, err)
		return
	}
	logger.ContextKV(ctx, xlog.INFO,
		"reason", reasonRequestEnded,
		"err", res.Cause().Error())
	res.WriteHTTPResponse(w, r)
}

// isLocal reports whether the instance offers the `local` identity provider
func (s *Service) isLocal() bool {
	return s.cfg != nil && s.cfg.Service.IsLocal()
}
