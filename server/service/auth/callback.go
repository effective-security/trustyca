package auth

import (
	"cmp"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/marshal"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/x/urlutil"
	"github.com/effective-security/x/values"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"golang.org/x/oauth2"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"google.golang.org/grpc/codes"
)

const (
	invitationRequired = "you are not invited to any org"
	// invalidOTC is the answer to a one-time code that is not there
	invalidOTC = "invalid otc"
	// otcUnread is the message of an exchange whose code the cache did not
	// return
	otcUnread = "unable to read otc"
	// otcKeyAuth and otcKeyKind are the parts of the cache key of a one-time
	// code before the code (otcKey), and otcKeyPrefix what the key starts with
	otcKeyAuth   = "auth"
	otcKeyKind   = "otc"
	otcKeyPrefix = otcKeyAuth + "/" + otcKeyKind + "/"
	// otcLength and otcAlphabet are the form of a one-time code: newOTC makes
	// it and isOTC checks it. The alphabet is the one of
	// certutil.RandomString, which does not export it.
	otcLength   = 32
	otcAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

	DefaultTokenTTL   = 48 * time.Hour
	DefaultOTCSeconds = 30

	// claimProvider is the claim of a token that names the identity
	// provider of the login, by the name of its pb.IDP_Enum value
	claimProvider = "provider"
)

// GetProviders returns the list of supported providers
func (s *Service) GetProviders(ctx context.Context, req *pb.AuthProvidersRequest) (*pb.AuthProvidersResponse, error) {
	res := &pb.AuthProvidersResponse{
		AuthURL: s.cfg.Auth.AuthURL,
	}

	email := normalEmail(req.Email)
	if email == "" {
		res.ProviderNames = s.oauthProvider.ClientNames()
	} else {
		cl, err := s.AuthProviderForEmail(ctx, email)
		if err != nil {
			return nil, err
		}
		res.ProviderNames = []string{cl.Config().ProviderID}
	}
	res.Providers = pb.IDPFromSlice(res.ProviderNames)

	// if res.AuthURL == "" {
	// 	// TODO: for proto
	// 	//res.AuthURL = urlutil.GetPublicEndpointURL(r, v1auth.PathForAuthorize).String()
	// }
	return res, nil
}

// AuthProvidersHandler handles pb.PathForAuthProviders endpoint
func (s *Service) AuthProvidersHandler() restserver.Handle {
	return func(w http.ResponseWriter, r *http.Request, _ restserver.Params) {
		var email string
		if r.Method == http.MethodPost {
			var req pb.AuthProvidersRequest
			err := marshal.DecodeBody(w, r, &req)
			if err != nil {
				return
			}
			email = normalEmail(req.Email)
		}
		ctx := r.Context()

		res := &pb.AuthProvidersResponse{
			AuthURL: s.cfg.Auth.AuthURL,
		}
		if email == "" {
			res.ProviderNames = s.oauthProvider.ClientNames()
		} else {
			cl, err := s.AuthProviderForEmail(ctx, email)
			if err != nil {
				writeLoginError(w, r, err)
				return
			}
			res.ProviderNames = []string{cl.Config().ProviderID}
		}
		res.Providers = pb.IDPFromSlice(res.ProviderNames)

		if res.AuthURL == "" {
			res.AuthURL = urlutil.GetPublicEndpointURL(r, pb.PathForAuthorize).String()
		}

		marshal.WriteJSON(w, r, res)
	}
}

// CallbackHandler handles pb.PathForAuthCallback
func (s *Service) CallbackHandler() restserver.Handle {
	return func(w http.ResponseWriter, r *http.Request, _ restserver.Params) {
		var (
			code     string
			state    string
			idToken  string
			errCode  string
			errDescr string
		)

		ctx := r.Context()

		//logger.ContextKV(ctx, xlog.DEBUG, "method", r.Method, "url", r.URL, "remote", r.RemoteAddr /*, "header", r.Header*/)

		wh := w.Header()
		wh.Set("Cache-Control", "no-store")
		wh.Set("Pragma", "no-cache")

		if r.Method == http.MethodPost {
			err := r.ParseForm()
			if err != nil {
				marshal.WriteJSON(w, r, httperror.InvalidRequest("unable to parse response body").WithCause(err))
				return
			}

			code = r.Form.Get("code")
			state = r.Form.Get("state")
			errCode = r.Form.Get(pb.OAuthParamError)
			errDescr = r.Form.Get(pb.OAuthParamErrorDescription)
		} else {
			vals := r.URL.Query()
			code = urlutil.GetValue(vals, "code")
			state = urlutil.GetValue(vals, "state")
			errCode = urlutil.GetValue(vals, pb.OAuthParamError)
			errDescr = urlutil.GetValue(vals, pb.OAuthParamErrorDescription)
		}

		var (
			st    State
			stErr error
		)
		if state == "" {
			stErr = httperror.InvalidRequest("missing state parameter")
		} else if err := s.Unprotect(ctx, state, &st); err != nil {
			stErr = httperror.InvalidRequest("failed to decrypt state").WithCause(err)
		}

		if errCode != "" {
			idpErr := idpRefusal(errCode, errDescr)
			if stErr != nil {
				// without the state the redirect URI of the client is unknown
				marshal.WriteJSON(w, r, idpErr)
				return
			}
			writeOauthError(w, r, &st, idpErr)
			return
		}
		if stErr != nil {
			marshal.WriteJSON(w, r, stErr)
			return
		}

		// the state is decoded: every failure from here on is answered on
		// the redirect URI of the client
		if time.Since(time.Unix(st.IssuedAt, 0)) > 5*time.Minute {
			writeOauthError(w, r, &st, httperror.InvalidRequest("invalid state"))
			return
		}

		logger.ContextKV(ctx, xlog.DEBUG,
			"provider", st.Provider,
			"redirect", st.RedirectURL,
		)

		if st.ResponseType != pb.OAuthResponseTypeToken &&
			st.ResponseType != pb.OAuthResponseTypeCode &&
			st.ResponseType != pb.OAuthResponseTypeCookie {
			writeOauthError(w, r, &st, httperror.FromOAuth(pb.OAuthErrorUnsupportedResponseType,
				fmt.Sprintf("unsupported response_type: '%s'", st.ResponseType)))
			return
		}

		if code == "" {
			writeOauthError(w, r, &st, httperror.InvalidRequest("missing code parameter"))
			return
		}

		s.handleToken(w, r, code, idToken, &st)
	}
}

// loginAdmin uses the email mapping of the token being issued. An operator's
// DPoP mapping does not apply to a bearer or cookie login.
func loginAdmin(m *roles.IdentityMap, email string, bound bool) bool {
	if m == nil {
		return false
	}
	cfg := &m.JWT
	if bound {
		cfg = &m.DPoP
	}
	return config.MapsEmails(cfg) && slices.Contains(cfg.Roles[authctx.AdminRoleName], email)
}

// checkInvitation runs before LoginUser so a rejected address leaves no account.
// A pending invite must still produce a grant before the token is issued.
func (s *Service) checkInvitation(ctx context.Context, email string) error {
	invites, err := s.db.GetUserInvites(ctx, email)
	if err != nil {
		return httperror.Unexpected("failed to read invitations").WithCause(err)
	}
	if len(invites) > 0 {
		return nil
	}
	user, err := s.db.GetUserByEmail(ctx, email)
	if err != nil {
		if db.IsNotFound(err) {
			return httperror.Forbidden(invitationRequired)
		}
		return httperror.Unexpected("failed to read user").WithCause(err)
	}
	sel, err := s.initialOrg(ctx, user)
	if err != nil {
		return err
	}
	if sel == nil {
		return httperror.Forbidden(invitationRequired)
	}
	return nil
}

func (s *Service) handleToken(w http.ResponseWriter, r *http.Request, code, idToken string, st *State) {
	ctx := r.Context()
	prov, _ := s.AuthProvider(ctx, st.Provider)
	if prov == nil && st.Email != "" {
		var err error
		prov, err = s.AuthProviderForEmail(ctx, st.Email)
		if errors.Is(err, errLoginUnavailable) {
			writeOauthError(w, r, st, err)
			return
		}
	}
	if prov == nil {
		writeOauthError(w, r, st, httperror.InvalidRequest("unsupported provider: %s", st.Provider))
		return
	}

	var (
		conf  *oauth2.Config
		token *oauth2.Token
		err   error
	)

	if st.Provider == pb.IDP_Local {
		if !s.isLocal() {
			writeOauthError(w, r, st, httperror.InvalidRequest("unsupported provider: %s", st.Provider))
			return
		}
		token = &oauth2.Token{
			Expiry: time.Now().Add(DefaultTokenTTL),
		}
	} else {
		o := prov.Config()
		conf = &oauth2.Config{
			ClientID:     o.ClientID,
			ClientSecret: o.ClientSecret,
			RedirectURL:  urlutil.GetPublicEndpointURL(r, pb.PathForAuthCallback).String(),
			Scopes:       o.Scopes, // TODO: scopes from the state?
			// with the auth style of the provider, when its configuration
			// names one: an exchange that fails is sent once then
			Endpoint: prov.Endpoint(),
		}

		// only an answer of the provider refuses the login: one that does
		// not answer is not a refusal (exchangeFailure). The failure is
		// logged once, by writeOauthError.
		token, err = exchangeCode(ctx, s.idpClient(), conf, code)
		if err != nil {
			writeOauthError(w, r, st, err)
			return
		}

		logger.KV(xlog.DEBUG,
			"redirect_url", conf.RedirectURL,
			"provider", st.Provider,
			//"token", *token,
		)
	}

	ui, idpClaims, err := s.GetUserInfo(ctx, st.Provider, prov.Config(), conf, token)
	if err != nil {
		writeOauthError(w, r, st, err)
		return
	}
	if st.Provider == pb.IDP_Local && st.Email != "" {
		// the local provider signs in the address the flow started with
		ui = localUserInfo(st.Email)
	}

	if st.Email != "" && !strings.EqualFold(ui.Email, st.Email) {
		writeOauthError(w, r, st, httperror.Forbidden("email mismatch: provider: %s", st.Provider))
		return
	}

	claims := jwt.MapClaims{
		"jti":         s.db.NextID().String(),
		claimProvider: st.Provider.String(),
		"iss":         s.JwtSigner.Issuer(),
	}

	if idpClaims != nil && idpClaims.String("login") != "" {
		claims["idp_login"] = idpClaims.String("login")
	}

	validFor := values.NumbersCoalesce(s.JwtSigner.TokenExpiry(), DefaultTokenTTL)
	if st.DPoPJwk != "" {
		// With DPoP make the token valid for 7 days
		validFor = 7 * 24 * time.Hour
	}

	if !token.Expiry.IsZero() {
		claims["idp_exp"] = token.Expiry.Unix()
	}

	// in this flow the token is login to the server
	audience := s.getAudience(st.DPoPJwk != "")

	logger.KV(xlog.NOTICE,
		"provider", st.Provider,
		"email", ui.Email,
		"audience", audience,
		"token_idp_expiry", token.Expiry,
		"token_valid_for", validFor.String())

	claimsFromUserInfo(claims, ui)
	jwt.SetClaimsExpiration(claims, validFor)
	if audience != "" {
		claims["aud"] = audience
	}
	if st.Nonce != "" {
		claims["nonce"] = st.Nonce
	}
	// if st.DPoPJwk is not empty, the DPoP is already verified
	// at Authorize call
	if st.DPoPJwk != "" {
		dpop.SetCnfClaim(claims, st.DPoPJwk)
	}

	restricted := s.cfg.Auth.RequireInvitations && !loginAdmin(s.server.Configuration().IdentityMap, ui.Email, st.DPoPJwk != "")
	if restricted {
		if err := s.checkInvitation(ctx, ui.Email); err != nil {
			writeOauthError(w, r, st, err)
			return
		}
	}

	var at, rt string
	login, u, err := s.db.LoginUser(ctx, &model.Login{
		Email:        ui.Email,
		Name:         ui.Name,
		ExternalID:   ui.ID,
		Provider:     st.Provider,
		AccessToken:  at,
		RefreshToken: rt,
	})
	if err != nil {
		writeOauthError(w, r, st, httperror.Unexpected("failed to login").WithCause(err).WithContext(ctx))
		return
	}

	// the address is a user now, which admits it to the login by email on
	// every listener of the process
	s.emailAdmitted(ctx, u.Email)

	metricskey.LoginCount.IncrCounter(1, ui.Email)

	claims["sub"] = u.ID.String()

	// LoginUser inserts the login and the user under one new ID, and on
	// a conflict each row keeps its own: only the first login of a new
	// user returns both with the same ID. The first login of an existing
	// user with another provider is not a sign-up.
	if login.Count == 1 && login.ID.UInt64() == u.ID.UInt64() {
		events.New(ctx, ServiceName, pb.EventType_UserSignup, "User signed up").
			Reference(u.ID).
			Email(u.Email).
			Description("%s signed up with %s", u.Email, st.Provider.String()).
			Emit(s.db)
	}

	// Retry pending invites on later logins, including for returning users.
	if accepted, err := s.db.AcceptInvites(ctx, u); err != nil {
		if restricted {
			writeOauthError(w, r, st, httperror.Unexpected("failed to accept invitations").WithCause(err))
			return
		}
		logger.ContextKV(ctx, xlog.ERROR, "reason", "AcceptInvites", "err", err.Error())
	} else if len(accepted) > 0 {
		s.authorizer.InvalidateUser(ctx, u.ID.String())
		logger.ContextKV(ctx, xlog.INFO, "reason", "AcceptInvites", "count", len(accepted))
		for _, m := range accepted {
			events.New(ctx, ServiceName,
				values.Select(m.ProjectID.UInt64() == 0, pb.EventType_OrgMemberAccepted, pb.EventType_ProjectMemberAccepted),
				"Member accepted invitation").
				Org(m.OrgID).
				Project(m.ProjectID).
				Reference(u.ID).
				Email(u.Email).
				Description("%s accepted the invitation as %s", u.Email, m.Role.DisplayName()).
				Emit(s.db)
		}
	}

	// select the initial org for the session; the token carries the org and
	// the resolved role, permissions are resolved from grants at request time
	sel, err := s.initialOrg(ctx, u)
	if err != nil {
		writeOauthError(w, r, st, err)
		return
	}
	if restricted && sel == nil {
		writeOauthError(w, r, st, httperror.Forbidden(invitationRequired))
		return
	}
	sel.setOrgClaims(claims)

	tokenStr, err := s.JwtSigner.Sign(ctx, claims)
	if err != nil {
		writeOauthError(w, r, st, httperror.Unexpected("failed to protect Access Token").WithCause(err))
		return
	}

	var vals url.Values

	switch st.ResponseType {
	case pb.OAuthResponseTypeCookie:
		// do not return access token in response, set Cookie instead
		vals = url.Values{
			"expires_in": []string{fmt.Sprintf("%d", int(validFor.Seconds()))},
			"cookie_set": []string{"true"},
		}
		ccfg := s.server.Configuration().IdentityMap.GetCookiesConfig()
		if csrf := ccfg.CSRF; csrf != "" {
			vals["csrf"] = []string{csrf}
		}
		setAuthCookie(w, ccfg, tokenStr, values.Select(st.RememberMe, validFor, 0))
	case pb.OAuthResponseTypeCode:
		otc := newOTC()
		protectedToken := OTCState{
			Token:               tokenStr,
			ExpiresIn:           uint32(validFor.Seconds()),
			CodeChallenge:       st.CodeChallenge,
			CodeChallengeMethod: st.CodeChallengeMethod,
		}
		data, err := dataprotection.ProtectObject(ctx, s.dataprotection, &protectedToken)
		if err != nil {
			writeOauthError(w, r, st, httperror.Unexpected("failed to protect Access Token").WithCause(err))
			return
		}
		key, err := otcKey(otc)
		if err == nil {
			err = s.cache.Set(ctx, key, data, DefaultOTCSeconds*time.Second)
		}
		if err != nil {
			writeOauthError(w, r, st, httperror.Unexpected("failed to set otc").WithCause(otcCacheError(err)))
			return
		}

		vals = url.Values{
			pb.OAuthResponseTypeCode: []string{otc},
			"expires_in":             []string{fmt.Sprintf("%d", DefaultOTCSeconds)},
		}
	default:
		vals = url.Values{
			pb.OAuthResponseTypeToken: []string{tokenStr},
			"expires_in":              []string{fmt.Sprintf("%d", int(validFor.Seconds()))},
		}

		if idToken != "" {
			vals["id_token"] = []string{idToken}
		}
	}

	// the session starts in the selected org, when the user has one
	signedIn := events.New(ctx, ServiceName, pb.EventType_UserSignedIn, "User signed in").
		Reference(u.ID).
		Email(u.Email)
	if sel != nil {
		signedIn.Org(sel.OrgID).
			Description("%s signed in with %s as %s", u.Email, st.Provider.String(), sel.Role.DisplayName())
	} else {
		signedIn.Description("%s signed in with %s without an org", u.Email, st.Provider.String())
	}
	signedIn.Emit(s.db)

	writeOauthResponse(w, r, st, vals)
}

// oauthErrorCodes are the error codes of an authorization response
// (RFC 6749 section 4.1.2.1)
var oauthErrorCodes = []string{
	pb.OAuthErrorInvalidRequest,
	pb.OAuthErrorUnauthorizedClient,
	pb.OAuthErrorAccessDenied,
	pb.OAuthErrorUnsupportedResponseType,
	pb.OAuthErrorInvalidScope,
	pb.OAuthErrorServerError,
	pb.OAuthErrorTemporarilyUnavailable,
}

// idpRefused describes, to the client, a login that the identity provider
// refused on the callback; the code follows it when it is one of
// oauthErrorCodes
const idpRefused = "the identity provider refused the login"

// idpRefusal returns the error of a login whose callback has an error code:
// the identity provider refused it. The code and the description are text
// of the request of the callback, which the browser of the user sends and
// the service cannot check, so neither is passed on or logged as it came.
// The client gets the code when it is one of oauthErrorCodes, else
// invalid_request, with a description of this service (idpRefused); the log
// gets that code and the sizes of what came, in the cause.
func idpRefusal(code, descr string) *httperror.Error {
	if !slices.Contains(oauthErrorCodes, code) {
		return httperror.FromOAuth(pb.OAuthErrorInvalidRequest, idpRefused).
			WithCause(errors.Errorf("a code of %d bytes that is no OAuth error code, description of %d bytes", len(code), len(descr)))
	}
	return httperror.FromOAuth(code, idpRefused+": "+code).
		WithCause(errors.Errorf("description of %d bytes", len(descr)))
}

// oauthErrorCode returns the OAuth error code of a failed login: the code of
// an error that already is one (an IdP error, an invalid request), else the
// code of its HTTP status. A login that the service or its identity provider
// cannot serve for now (503), or whose request ended (408), is
// temporarily_unavailable: the code that stands for a status that a redirect
// cannot carry.
func oauthErrorCode(e *httperror.Error) string {
	switch {
	case slices.Contains(oauthErrorCodes, e.Code):
		return e.Code
	case e.HTTPStatus == http.StatusServiceUnavailable, e.HTTPStatus == http.StatusRequestTimeout:
		return pb.OAuthErrorTemporarilyUnavailable
	case e.HTTPStatus >= http.StatusInternalServerError:
		return pb.OAuthErrorServerError
	case e.HTTPStatus == http.StatusUnauthorized, e.HTTPStatus == http.StatusForbidden:
		return pb.OAuthErrorAccessDenied
	default:
		return pb.OAuthErrorInvalidRequest
	}
}

// writeOauthError answers a login that fails after its state is decoded on
// the redirect URI of the client, in the response mode of the state, with
// the OAuth error code and description (RFC 6749 section 4.1.2.1): the
// console, the CLI listener and the authenticated page show the failure.
// The authorize request checked the redirect URI, and the state protects
// it. The cause stays in the server log; a server-side failure is described
// by its HTTP status text only, as marshal.WriteJSON does.
func writeOauthError(w http.ResponseWriter, r *http.Request, st *State, err error) {
	e := httperror.NewFromPb(err)
	code := oauthErrorCode(e)
	descr := e.Message
	sev := xlog.WARNING
	if e.HTTPStatus >= http.StatusInternalServerError {
		descr = http.StatusText(e.HTTPStatus)
		sev = xlog.ERROR
	}
	if requestEnded(r.Context(), err) || (e.HTTPStatus == http.StatusRequestTimeout && r.Context().Err() != nil) {
		// the client left or its deadline passed: no failure of the server
		// or of its identity provider
		sev = xlog.INFO
	}
	msg := e.Error()
	if cause := e.Cause(); cause != nil {
		msg += ": " + cause.Error()
	}
	logger.ContextKV(r.Context(), sev,
		"reason", "login_failed",
		"provider", st.Provider,
		"code", code,
		"err", msg)

	writeOauthResponse(w, r, st, url.Values{
		pb.OAuthParamError:            []string{code},
		pb.OAuthParamErrorDescription: []string{descr},
	})
}

// writeOauthResponse answers the client on its redirect URI in the response
// mode of the state: the parameters are merged into the query the redirect
// URI may already have, replace its fragment, or are posted to it
func writeOauthResponse(w http.ResponseWriter, r *http.Request, st *State, vals url.Values) {
	switch st.ResponseMode {
	case "", "query":
		u, err := url.Parse(st.RedirectURL)
		if err != nil {
			marshal.WriteJSON(w, r, httperror.InvalidRequest("invalid redirect_uri").WithCause(err))
			return
		}
		q := u.Query()
		maps.Copy(q, vals)
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	case "fragment":
		base, _, _ := strings.Cut(st.RedirectURL, "#")
		http.Redirect(w, r, base+"#"+vals.Encode(), http.StatusSeeOther)
	default:
		// form_post
		w.Header().Add("Content-Type", "text/html;charset=UTF-8")
		writeAuthorizeFormPostResponse(w, st.RedirectURL, vals, formPostDefaultTemplate)
	}
}

var formPostDefaultTemplate = template.Must(template.New("form_post").Parse(`<html>
   <head>
      <title>Submit This Form</title>
   </head>
   <body onload="javascript:document.forms[0].submit()">
      <form method="post" action="{{ .RedirURL }}">
         {{ range $key,$value := .Parameters }}
            {{ range $parameter:= $value}}
		      <input type="hidden" name="{{$key}}" value="{{$parameter}}"/>
            {{end}}
         {{ end }}
      </form>
   </body>
</html>`))

func writeAuthorizeFormPostResponse(w io.Writer, redirectURL string, parameters url.Values, template *template.Template) {
	_ = template.Execute(w, struct {
		RedirURL   string
		Parameters url.Values
	}{
		RedirURL:   redirectURL,
		Parameters: parameters,
	})
}

// tokenProvider returns the identity provider of the login a token comes
// from. The claim holds the name of the provider; IDPFromString also reads
// the number of the enum value, which older tokens carry.
func tokenProvider(claims jwt.MapClaims) pb.IDP_Enum {
	return pb.IDPFromString(claims.String(claimProvider))
}

func claimsFromUserInfo(claims jwt.MapClaims, ui *pb.UserInfo) {
	if ui.ID != "" {
		claims["sub"] = ui.ID
	}
	if ui.Name != "" {
		claims["name"] = ui.Name
	}
	if ui.Email != "" {
		claims["email"] = ui.Email
	}
	if ui.EmailVerified {
		claims["email_verified"] = true
	}
}

// localUser is the user the `local` provider signs in without an address
var localUser = &pb.UserInfo{
	ID:    "testuser",
	Email: "test@trustyca.io",
	Name:  "Trusty Test",
}

// localUserInfo returns the user the `local` provider signs in for email,
// already without the localEmailPrefix. The email is the external ID, so
// every local user has a login of its own.
func localUserInfo(email string) *pb.UserInfo {
	name, _, _ := strings.Cut(email, "@")
	return &pb.UserInfo{
		ID:            email,
		Email:         email,
		EmailVerified: true,
		Name:          name,
	}
}

// githubNoReplyDomain is the domain GitHub issues to users who keep their
// address private. Mail to it is discarded, so it is not usable for an account.
const githubNoReplyDomain = "@users.noreply.github.com"

// idpAPITimeout bounds every call of the callback to an IdP (the code
// exchange, the user info and the GitHub emails), so a slow IdP cannot hang
// a login
const idpAPITimeout = 10 * time.Second

// idpClient returns the HTTP client of the calls to an IdP, which ends a call
// after idpAPITimeout, or after the idpTimeout of the service when that is
// set, over the transport of the service (newIdpTransport)
func (s *Service) idpClient() *http.Client {
	transport := s.idpTransport
	if transport == nil {
		// a service that no Factory built
		transport = newIdpTransport()
	}
	return &http.Client{
		Timeout:   cmp.Or(s.idpTimeout, idpAPITimeout),
		Transport: transport,
	}
}

// newIdpTransport returns the transport of the calls to an IdP: a copy of the
// default transport of the process, with its proxy, its TLS configuration and
// its time limits, that keeps no connection after an answer. On a connection
// that it keeps, net/http writes what a provider sends after the end of an
// answer (a body that is longer than its Content-Length) to the standard
// logger of the process, as it came; a connection that is closed with the
// answer reads nothing more. The cost is a connection for each call of a
// login. A default transport that the process replaced with another type is
// used as it is: its settings are not known here.
func newIdpTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	transport := base.Clone()
	transport.DisableKeepAlives = true
	return transport
}

// githubEmailsURL is where GitHub returns the addresses of the user of a token
const githubEmailsURL = "https://api.github.com/user/emails"

// getGithubEmail returns the user's primary verified email from GitHub.
// It prefers the primary address, and falls back to any other verified one.
// An empty string with no error is returned when GitHub answered and the
// account has no usable address. An error says that GitHub did not return the
// addresses, which says nothing of the account: it is the answer of the
// login, Unavailable or HTTP 408 (askIdp), and its cause has no part of the
// answer of GitHub.
func (s *Service) getGithubEmail(ctx context.Context, token *oauth2.Token) (string, error) {
	emailsURL := githubEmailsURL
	if s.BaseURL != nil {
		u, err := url.Parse(emailsURL)
		if err != nil {
			return "", idpUnavailable(ctx, endpointInvalid(callUserEmail, err), emailsUnavailable)
		}
		u.Scheme = s.BaseURL.Scheme
		u.Host = s.BaseURL.Host
		emailsURL = u.String()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, emailsURL, nil)
	if err != nil {
		return "", idpUnavailable(ctx, endpointInvalid(callUserEmail, err), emailsUnavailable)
	}
	req.Header.Add(header.Authorization, "Bearer "+token.AccessToken)

	body, answer, err := s.askIdp(ctx, callUserEmail, req, emailsUnavailable, emailsUnavailable)
	if err != nil {
		return "", err
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	err = json.Unmarshal(body, &emails)
	if err != nil {
		return "", idpUnavailable(ctx, answer.failure(answerNotJSON, err), emailsUnavailable)
	}

	// primary is remembered whether or not it is usable, so a login that fails
	// here still names an address support can reach.
	fallback, primary := "", ""
	for _, e := range emails {
		addr := strings.ToLower(e.Email)
		if e.Primary {
			primary = addr
		}
		// An unverified address is not proven to be theirs, and mail to the
		// noreply one is discarded, so neither can own an organization.
		if !e.Verified || strings.HasSuffix(addr, githubNoReplyDomain) {
			continue
		}
		if e.Primary {
			return addr, nil
		}
		if fallback == "" {
			fallback = addr
		}
	}

	if fallback == "" {
		// The account has no address we can write to: either none is verified,
		// or the only verified one is the private noreply address. The primary
		// address is logged so support can reach whoever could not sign in,
		// even though we would not send to it ourselves: when it is an
		// address in the form of a login, and as otherText when it is any
		// other text of the provider.
		if primary != "" && loginAddressClass(ctx, primary) != "" {
			primary = otherText
		}
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "no_usable_github_email",
			"answer", answer.String()+": "+answerNoAddress,
			"primary", primary,
			"count", len(emails))
	}
	return fallback, nil
}

// GetUserInfo returns the user the IdP signed in with the token. A user the
// service cannot sign in is PermissionDenied: one without a verified email or
// a name, and one whose address, ID or name the service does not take
// (loginAddressClass, userValueClass: the limits of model.Login, no control
// character and no other character that is not taken, as the one that a
// decoder writes for bytes that are no UTF-8, and an address in the form of
// the address of a login by email, without white space and with characters
// that are shown only), which is checked here, before anything uses the
// values. A failed call to the IdP, for the user or for the addresses of a
// GitHub account, is Unavailable, and HTTP 408 when it failed because the
// request ended (askIdp). An answer that is longer than maxIdpAnswer, or
// that is no UTF-8, is no answer.
// The cause, for the server log, says which endpoint answered and how (the
// status, the media type, the size, the class of the failure), or which
// value of the user is not taken and why, and the log of an answer that is
// taken says no more: no error and no line has a part of what the IdP sent
// for the user.
func (s *Service) GetUserInfo(ctx context.Context, idpType pb.IDP_Enum, cl *oauth2client.ClientConfig, _ *oauth2.Config, token *oauth2.Token) (*pb.UserInfo, jwt.MapClaims, error) {
	if idpType == pb.IDP_Local {
		return localUser, nil, nil
	}

	userInfoURL := cl.UserinfoURL
	if s.BaseURL != nil {
		u, err := url.Parse(userInfoURL)
		if err != nil {
			return nil, nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "invalid user info URL").
				WithCause(endpointInvalid(callUserInfo, err))
		}
		u.Scheme = s.BaseURL.Scheme
		u.Host = s.BaseURL.Host
		userInfoURL = u.String()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "invalid user info URL").
			WithCause(endpointInvalid(callUserInfo, err))
	}
	req.Header.Add(header.Authorization, "Bearer "+token.AccessToken)

	body, answer, err := s.askIdp(ctx, callUserInfo, req, userInfoUnavailable, userInfoUnread)
	if err != nil {
		return nil, nil, err
	}

	var res jwt.MapClaims
	err = json.Unmarshal(body, &res)
	if err != nil {
		return nil, nil, idpUnavailable(ctx, answer.failure(answerNotJSON, err), userInfoUnread)
	}

	logger.ContextKV(ctx, xlog.DEBUG,
		"reason", "userinfo",
		"answer", answer.String(),
		"claims", len(res))

	u := &pb.UserInfo{
		Email:         strings.ToLower(res.String("email")),
		EmailVerified: res.Bool("email_verified"),
		ID:            cmp.Or(res.String("login"), res.String("sub"), res.String("id")),
		Name:          cmp.Or(res.String("name"), res.String("given_name"), res.String("login")),
	}

	if idpType == pb.IDP_Github && u.Email == "" {
		// GitHub's /user returns a null email when the profile address is
		// private, and never returns email_verified at all. So /user/emails is
		// called on every GitHub login, not only when the profile address is
		// missing: it is the only source that says which address is verified,
		// and a profile address we cannot vouch for should not win over one we
		// can.
		email, err := s.getGithubEmail(ctx, token)
		if err != nil {
			// GitHub did not say which addresses the account has: that is
			// not an account without a verified one
			return nil, nil, err
		}
		if email != "" {
			u.Email = email
			u.EmailVerified = true
		}
	}

	if u.Email == "" {
		if idpType == pb.IDP_Github {
			return nil, nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied,
				"no verified email address: verify an email address in your GitHub account settings, then sign in again")
		}
		return nil, nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "email is required")
	}
	// the values are checked before anything uses them: the address before
	// a name is made of it
	if class := loginAddressClass(ctx, u.Email); class != "" {
		return nil, nil, userRefused(ctx, fieldEmail, class, len(u.Email))
	}
	if class := userValueClass(u.ID, xdb.MaxLenForName); class != "" {
		return nil, nil, userRefused(ctx, fieldID, class, len(u.ID))
	}

	if u.Name == "" {
		parts := strings.Split(u.Email, "@")
		if len(parts) > 1 {
			titler := cases.Title(language.English)
			names := strings.Split(parts[0], ".")
			if len(names) > 1 {
				for i, name := range names {
					names[i] = titler.String(name)
				}
				u.Name = strings.Join(names, " ")
			} else {
				u.Name = titler.String(names[0])
			}
		} else {
			u.Name = u.Email
		}
	}

	if u.Name == "" {
		return nil, nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "name is required")
	}
	if class := userValueClass(u.Name, xdb.MaxLenForName); class != "" {
		return nil, nil, userRefused(ctx, fieldName, class, len(u.Name))
	}

	return u, res, nil
}

// otcError is a failure of the cache of the one-time codes without the code:
// the cache names the key in its errors, and the key ends with the code, which
// no log may have. It has no Unwrap, since a log writes the texts of what an
// error wraps; errors.Is and errors.As find what the failure is.
type otcError struct {
	err  error
	text string
}

// otcCacheError returns the failure of the cache for the log. Its text is the
// one of the first error in the chain that does not name the key.
func otcCacheError(err error) error {
	res := &otcError{
		err:  err,
		text: fmt.Sprintf("%T", errors.UnwrapAll(err)),
	}
	for cause := err; cause != nil; cause = errors.UnwrapOnce(cause) {
		text := cause.Error()
		if !strings.Contains(text, otcKeyPrefix) {
			res.text = text
			break
		}
	}
	return errors.WithStack(res)
}

// Error returns the text of the failure, without the code
func (e *otcError) Error() string {
	return "cache of the one-time codes: " + e.text
}

// Is reports whether the failure is the target, for errors.Is
func (e *otcError) Is(target error) bool {
	return stderrors.Is(e.err, target)
}

// As finds an error of the type of the target in the failure, for errors.As
func (e *otcError) As(target any) bool {
	return errors.As(e.err, target)
}

// otcKey returns the key of a one-time code in the cache. A code that is empty,
// or that would name another entry with a "/" or as "..", has none: the error
// does not have the code.
func otcKey(code string) (string, error) {
	return cache.JoinKey(otcKeyAuth, otcKeyKind, code)
}

// newOTC returns a new one-time code
func newOTC() string {
	return certutil.RandomString(otcLength)
}

// isOTC reports whether the code has the form of the codes that newOTC makes
func isOTC(code string) bool {
	return len(code) == otcLength && strings.Trim(code, otcAlphabet) == ""
}

// ExchangeCode returns the token of a login for its one-time code and the
// verifier of its challenge. The form of the code is checked before the cache
// is read: a code of another form is answered as one that is not there
// (unknown, used, past its time), which is PermissionDenied. A cache that does
// not answer refuses nothing: the error is the one of failedCheck, and no
// token is returned. The cache returns a code and removes it in one operation
// (cache.Provider.GetAndDelete), before the verifier is checked: of the
// exchanges of a code, also on two processes at the same time, one gets it. A
// code that the cache did not remove is there for another try until its time
// ends; when only the answer of the cache was lost, it is gone and the login
// starts again.
func (s *Service) ExchangeCode(ctx context.Context, req *pb.ExchangeCodeRequest) (*pb.Token, error) {
	if !isOTC(req.Code) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidOTC)
	}
	if req.Verifier == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "invalid code or verifier")
	}
	key, err := otcKey(req.Code)
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidOTC)
	}

	// read as the string it was stored as: the memory cache of a
	// deployment without Redis encodes a value by its type, and a string
	// does not come back as bytes
	var data string
	err = s.cache.GetAndDelete(ctx, key, &data)
	// errors.Is of the standard library compares by identity: the one of
	// cockroachdb also takes another error of the same type and text
	missing := stderrors.Is(err, cache.ErrNotFound)
	if err != nil && !missing {
		return nil, failedCheck(ctx, otcCacheError(err), otcUnread)
	}
	if missing || data == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidOTC)
	}

	var protectedToken OTCState
	err = dataprotection.UnprotectObject(ctx, s.dataprotection, data, &protectedToken)
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidOTC)
	}
	challenge := req.Verifier
	if protectedToken.CodeChallengeMethod == "S256" {
		challenge = certutil.SHA256Base64([]byte(challenge))
	}
	if protectedToken.CodeChallenge != challenge {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "invalid code verifier")
	}

	res := &pb.Token{
		AccessToken: protectedToken.Token,
		ExpiresIn:   protectedToken.ExpiresIn,
	}

	return res, nil
}
