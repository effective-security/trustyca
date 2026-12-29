package auth

import (
	"cmp"
	"net/http"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/marshal"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/x/slices"
	"github.com/effective-security/x/urlutil"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
)

const (
	allowedClientID = "trustyca"

	// localEmailPrefix marks an address that signs in through the `local`
	// provider on a local instance (config.Service.IsLocal):
	// local+user1@trustyca.io signs in as user1@trustyca.io
	localEmailPrefix = "local+"
	// localAuthCode is the authorization code of the `local` provider,
	// which has no IdP to issue one; the callback ignores its value
	localAuthCode = "local"

	// unsupportedIDP is the answer to an authorize request that selects no
	// provider and has no address that could: it names none, names an
	// unknown one or the local one on an instance that is not local
	unsupportedIDP = "unsupported IDP"

	// loginRefused is the answer to a login by email whose address is
	// refused, on every route and whatever refuses it: nobody admitted the
	// address, or it has no provider. It says nothing of the address; the
	// reason is in the log (reasonLoginRefused).
	loginRefused = "login is not available for this address: ask the administrator of your org"
	// reasonLoginRefused is the reason of the log line of such a refusal,
	// whose status is one of statusNotAdmitted and statusNoProvider
	reasonLoginRefused = "login_refused"
	statusNotAdmitted  = "not_admitted"
	statusNoProvider   = "no_provider"

	// loginUnavailable is the message of a login that the service cannot
	// serve for now, whatever failed
	loginUnavailable = "login is temporarily unavailable"
)

var (
	// errLoginRefused is the refusal of an address of a login by email
	// (loginRefused)
	errLoginRefused = httperror.Forbidden(loginRefused)
	// errRestrictedUsers and errNoProvider are why an address is refused,
	// for the log and for what the instance remembers: nobody admitted it,
	// or no provider serves it. A caller gets errLoginRefused for both.
	errRestrictedUsers = errors.New("the address is not admitted")
	errNoProvider      = errors.New("no provider for the address")
	// errLoginUnavailable is, for errors.Is, the answer of a login by email
	// when the DB cannot say whether the address is admitted
	errLoginUnavailable = httperror.NewGrpc(codes.Unavailable, loginUnavailable)
)

// AuthorizeHandler handles pb.PathForAuthorize.
//
// The provider of the login is the one the request names, else the one of the
// address in idpuser.email, which is looked up once. An address is answered
// as GetProviders answers it: one that is refused with loginRefused, one that
// is longer than the API takes as invalid, and one that the DB or the DNS
// cannot check as unavailable. A request that selects no provider and has no
// address is answered unsupportedIDP.
func (s *Service) AuthorizeHandler() restserver.Handle {
	return func(w http.ResponseWriter, r *http.Request, _ restserver.Params) {
		ctx := r.Context()
		//logger.ContextKV(ctx, xlog.DEBUG, "method", r.Method, "url", r.URL, "remote", r.RemoteAddr /*, "header", r.Header*/)

		wh := w.Header()
		wh.Set("Cache-Control", "no-store")
		wh.Set("Pragma", "no-cache")
		ccfg := s.server.Configuration().IdentityMap.GetCookiesConfig()
		resetAuthCookie(w, ccfg)

		qs := r.URL.Query()
		clientID := cmp.Or(urlutil.GetValue(qs, "client_id"), allowedClientID)
		// TODO: config
		if clientID != allowedClientID {
			marshal.WriteJSON(w, r, httperror.InvalidRequest("unsupported client ID: %s", clientID))
			return
		}

		idpuserEmail := normalEmail(urlutil.GetValue(qs, "idpuser.email"))
		loginHint := cmp.Or(urlutil.GetValue(qs, "login_hint"), idpuserEmail)

		provFromParams := cmp.Or(urlutil.GetValue(qs, "provider"), urlutil.GetValue(qs, "idp"))
		req := &Request{
			ClientID:     clientID,
			DeviceID:     urlutil.GetValue(qs, "device_id"),
			ResponseMode: cmp.Or(urlutil.GetValue(qs, "response_mode"), "query"),
			ResponseType: cmp.Or(urlutil.GetValue(qs, "response_type"), pb.OAuthResponseTypeCode), // Default, otc
			Scope:        cmp.Or(urlutil.GetValue(qs, "scope"), "openid email profile"),
			RedirectURI:  urlutil.GetValue(qs, "redirect_uri"),
			Provider:     pb.IDPFromString(provFromParams),
			Nonce:        urlutil.GetValue(qs, "nonce"),
		}

		if req.Provider == pb.IDP_Undefined && idpuserEmail != "" {
			err := validLoginEmail(ctx, idpuserEmail)
			if err != nil {
				// not an address the API takes: the answer of every route
				marshal.WriteJSON(w, r, err)
				return
			}
			emailProv, err := s.providerForEmail(ctx, idpuserEmail)
			if err != nil {
				// refused or unavailable: the answer of GetProviders
				writeLoginError(w, r, err)
				return
			}
			req.Provider = pb.IDPFromString(emailProv.Config().ProviderID)
		}

		switch req.Provider {
		case pb.IDP_Undefined:
			marshal.WriteJSON(w, r, httperror.InvalidRequest(unsupportedIDP))
			return
		case pb.IDP_Local:
			if !s.isLocal() {
				marshal.WriteJSON(w, r, httperror.InvalidRequest(unsupportedIDP))
				return
			}
			// the local provider signs in the address without the prefix
			idpuserEmail = strings.TrimPrefix(idpuserEmail, localEmailPrefix)
		}

		if req.ResponseType == pb.OAuthResponseTypeCookie && ccfg.Auth == "" {
			marshal.WriteJSON(w, r, httperror.InvalidRequest("cookie response_type is not supported"))
			return
		}

		var (
			codecall       string
			codecallMethod string
		)

		if req.ResponseType == pb.OAuthResponseTypeCode {
			codecall = urlutil.GetValue(qs, "code_challenge")
			codecallMethod = cmp.Or(urlutil.GetValue(qs, "code_challenge_method"), "S256")
			if codecall != "" && codecallMethod != "S256" {
				marshal.WriteJSON(w, r, httperror.InvalidRequest("unsupported code_challenge_method: %s", codecallMethod))
				return
			}
		}

		err := req.Validate()
		if err != nil {
			marshal.WriteJSON(w, r, err)
			return
		}
		err = s.isAllowedRedirect(req.RedirectURI)
		if err != nil {
			marshal.WriteJSON(w, r, err)
			return
		}

		prov, err := s.AuthProvider(ctx, req.Provider)
		if err != nil {
			marshal.WriteJSON(w, r, err)
			return
		}

		scopes := strings.Split(req.Scope, " ")
		dpopScope := slices.ContainsString(scopes, "dpop")

		var dpopThumbprint string
		if dpopScope {
			res, err := dpop.VerifyRequestClaims(s.dpopVerifyConfig(), r)
			if errors.Is(err, errLoginReplayUnavailable) {
				marshal.WriteJSON(w, r, httperror.NewGrpcFromCtx(ctx, codes.Unavailable, loginUnavailable).WithCause(err))
				return
			}
			if err != nil {
				// the client gets the generic message, the log the reason
				marshal.WriteJSON(w, r, httperror.InvalidRequest("invalid DPoP proof").WithCause(err))
				return
			}
			dpopThumbprint = res.Thumbprint
			if dpopThumbprint == "" {
				marshal.WriteJSON(w, r, httperror.InvalidRequest("missing dpop for requested scope"))
				return
			}
		}

		provConfig := prov.Config()

		aud := cmp.Or(
			urlutil.GetValue(qs, "audience"),
			s.getAudience(dpopScope),
		)
		if aud != "" {
			req.Audience = []string{aud}
		}

		state, err := s.Protect(r.Context(), &State{
			DeviceID:            req.DeviceID,
			RedirectURL:         req.RedirectURI,
			Provider:            pb.IDPFromString(provConfig.ProviderID),
			Email:               idpuserEmail,
			IssuedAt:            time.Now().Unix(),
			ClientID:            req.ClientID,
			Scope:               req.Scope,
			Nonce:               req.Nonce,
			ResponseType:        req.ResponseType,
			ResponseMode:        req.ResponseMode,
			DPoPJwk:             dpopThumbprint,
			Audience:            req.Audience,
			CodeChallenge:       codecall,
			CodeChallengeMethod: codecallMethod,
			RememberMe:          urlutil.GetValue(qs, "remember_me") == "true",
		})
		if err != nil {
			marshal.WriteJSON(w, r, httperror.Unexpected("failed to encrypt state").WithCause(err))
			return
		}
		conf := &oauth2.Config{
			ClientID:     provConfig.ClientID,
			ClientSecret: provConfig.ClientSecret,
			RedirectURL:  urlutil.GetPublicEndpointURL(r, pb.PathForAuthCallback).String(),
			Scopes:       provConfig.Scopes, // TODO: map from request
			Endpoint: oauth2.Endpoint{
				AuthURL: provConfig.AuthURL,
			},
		}
		if req.Provider == pb.IDP_Local {
			// the local provider has no IdP: the callback on the host this
			// flow started on answers the authorization request, so the
			// cookies of a cookie session are set for that host
			conf.Endpoint.AuthURL = conf.RedirectURL + "?code=" + localAuthCode
		}

		opts := []oauth2.AuthCodeOption{
			// if id_token is used, then Google will ignore `query`
			// and return as #frame which is not acceptable for the server,
			// so we have to use form_post
			oauth2.SetAuthURLParam("response_mode", "form_post"),
			oauth2.SetAuthURLParam("response_type", "code"),
			oauth2.SetAuthURLParam("nonce", req.Nonce),
		}

		if loginHint != "" {
			opts = append(opts, oauth2.SetAuthURLParam("login_hint", loginHint))
		}
		if provConfig.IDPParam != nil {
			val := provConfig.IDPParam.Value
			switch val {
			case "email":
				val = idpuserEmail
			case "domain":
				idpuserEmailParts := strings.Split(idpuserEmail, "@")
				val = idpuserEmailParts[len(idpuserEmailParts)-1]
			}
			opts = append(opts, oauth2.SetAuthURLParam(provConfig.IDPParam.Name, val))
		}

		// Redirect user to consent page to ask for permission
		// for the scopes specified above.
		authURL := conf.AuthCodeURL(state, opts...)
		// logger.KV(xlog.DEBUG,
		// 	"request_redirect_url", req.RedirectURI,
		// 	"provider", prov,
		// 	"audience", req.Audience,
		// 	"config_redirect_url", conf.RedirectURL,
		// 	"dpop_thumbprint", dpopThumbprint,
		// 	"auth_url", authURL)

		http.Redirect(w, r, authURL, http.StatusSeeOther)
	}
}

// dpopVerifyConfig returns the checks of the DPoP proof of a login: the
// browser sends it in the query, it names the external URL of the listener,
// when it has one, and it is accepted once
func (s *Service) dpopVerifyConfig() dpop.VerifyConfig {
	cfg := dpop.VerifyConfig{
		EnableQuery: true,
		ReplayCache: s.dpopReplay,
	}
	if idm := s.server.Configuration().IdentityMap; idm != nil {
		cfg.ExternalURL = idm.DPoP.ExternalURL
	}
	return cfg
}

func (s *Service) getAudience(dpop bool) string {
	audience := ""
	idmapCfg := s.server.Configuration().IdentityMap
	if idmapCfg != nil {
		if dpop {
			audience = idmapCfg.DPoP.Audience
		} else {
			audience = idmapCfg.JWT.Audience
		}
	}
	return audience
}

// Request specifies Authorization request
type Request struct {
	ClientID     string
	DeviceID     string
	ResponseMode string
	ResponseType string
	Scope        string
	RedirectURI  string
	Provider     pb.IDP_Enum
	Nonce        string
	Audience     []string
}

// Validate interface to check the data before saving
func (c *Request) Validate() error {
	if c.ResponseType != pb.OAuthResponseTypeToken && c.ResponseType != pb.OAuthResponseTypeCode && c.ResponseType != pb.OAuthResponseTypeCookie {
		return httperror.InvalidRequest("unsupported response_type: '%s'", c.ResponseType)
	}
	if c.RedirectURI == "" {
		return httperror.InvalidRequest("missing parameter: redirect_uri")
	}
	if c.Scope == "" {
		return httperror.InvalidRequest("missing parameter: scope")
	}
	return nil
}

// State is OAuth state provided by an authenticating client
type State struct {
	RedirectURL string      `json:"rurl,omitempty"`
	Provider    pb.IDP_Enum `json:"idp,omitempty"`
	Email       string      `json:"email,omitempty"`
	IssuedAt    int64       `json:"isa,omitempty"`
	ClientID    string      `json:"cid,omitempty"`
	DeviceID    string      `json:"did,omitempty"`
	Scope       string      `json:"scope,omitempty"`
	Nonce       string      `json:"nonce,omitempty"`
	// ResponseType specifies response type: code|token
	ResponseType        string   `json:"rt,omitempty"`
	ResponseMode        string   `json:"rm,omitempty"`
	DPoPJwk             string   `json:"dpop,omitempty"`
	Audience            []string `json:"aud,omitempty"`
	CodeChallenge       string   `json:"cc,omitempty"`
	CodeChallengeMethod string   `json:"ccm,omitempty"`
	RememberMe          bool     `json:"remember_me,omitempty"`
}

type OTCState struct {
	Token               string `json:"token,omitempty"`
	ExpiresIn           uint32 `json:"expires_in,omitempty"`
	CodeChallenge       string `json:"code_challenge,omitempty"`
	CodeChallengeMethod string `json:"code_challenge_method,omitempty"`
}
