package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/restserver"
	"github.com/effective-security/porto/xhttp/correlation"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/marshal"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/effective-security/xpki/v2/jwt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	// apiKeyUnavailable is the message of a login with an API key that the
	// service could not check, whatever failed
	apiKeyUnavailable = "failed to read API key"
	// apiKeyRefused is the one answer to every API key that is refused
	apiKeyRefused = "failed to authenticate API key"
	// invalidAPIKey is the cause of the refusal of a text that names no key
	invalidAPIKey = "invalid key"
	// expiredAPIKey is the cause of the refusal of a key that has expired
	expiredAPIKey = "key expired"
)

// AuthenticateAPIKeyHandler is the handler for the AuthenticateAPIKey endpoint
// It is used to authenticate API keys.
// It expects the following headers:
// Date: <timestamp>
// Authorization: APIKey <key_id>:<signature>
func (s *Service) AuthenticateAPIKeyHandler() restserver.Handle {
	return func(w http.ResponseWriter, r *http.Request, _ restserver.Params) {
		authzHeader := r.Header.Get(header.Authorization)
		dateHeader := r.Header.Get("date")
		if authzHeader == "" {
			marshal.WriteJSON(w, r, httperror.Unauthorized("missing authorization header"))
			return
		}
		if dateHeader == "" {
			marshal.WriteJSON(w, r, httperror.Unauthorized("missing date header"))
			return
		}

		res, err := s.authenticateAPIKey(r.Context(), authzHeader, dateHeader)
		if err != nil {
			marshal.WriteJSON(w, r, err)
			return
		}

		marshal.WriteJSON(w, r, &res)
	}
}

// AuthenticateAPIKey authenticates an API key and returns a user token response.
// Every key that is refused gets one answer, PermissionDenied, which does not
// say why. A key that could not be checked, because the DB does not answer, is
// a failure of the server (Internal, HTTP 500) that the client can retry, and
// HTTP 408 when the request ended.
//
// The use of a key (used_count, used_at) is counted for a login that is
// accepted and for no other: the key is read without a count, and the count is
// the last call before the token is returned (useAPIKey). A refused key costs
// one read of the DB, whatever refuses it.
func (s *Service) AuthenticateAPIKey(ctx context.Context, req *emptypb.Empty) (*pb.UserTokenResponse, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing metadata")
	}

	authHeaders := md.Get("authorization")
	if len(authHeaders) == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing authorization header")
	}

	timestamp := md.Get("timestamp")
	if len(timestamp) == 0 {
		timestamp = md.Get("date")
	}
	if len(timestamp) == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing timestamp")
	}

	// Extract API Key ID and Signature
	var authHeader string
	for _, h := range authHeaders {
		if strings.HasPrefix(h, "APIKey ") {
			authHeader = h
		}
	}
	if authHeader == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid authorization format")
	}

	return s.authenticateAPIKey(ctx, authHeader, timestamp[0])
}

func (s *Service) authenticateAPIKey(ctx context.Context, authHeader, timestamp string) (*pb.UserTokenResponse, error) {
	ctx = correlation.WithID(ctx)
	key, err := s.validateHMAC(ctx, pb.Auth_AuthenticateAPIKey_FullMethodName, authHeader, timestamp)
	if err != nil {
		if answer := uncheckedAnswer(err); answer != nil {
			return nil, answer
		}
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, apiKeyRefused).WithCause(err)
	}

	// TODO: add a config option for the email domain
	email := fmt.Sprintf("%s+apikey@trustyca.com", key.ID)
	// the token identifies the key, its org and optional project; the
	// authorizer checks the key scopes against the method scopes
	claims := jwt.MapClaims{
		authctx.ClaimOrg:     key.OrgID,
		authctx.ClaimOrgRole: pb.Role_APIKey.String(),
		authctx.ClaimScope:   key.Scopes,
		"sub":                key.ID,
		"email":              email,
		claimProvider:        "apikey",
		"iss":                s.JwtSigner.Issuer(),
		"aud":                s.getAudience(false),
		"nonce":              certutil.RandomString(8),
	}
	if key.ProjectID != "" {
		projectID, err := xdb.ParseID(key.ProjectID)
		if err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "invalid project ID of the key")
		}
		project, err := s.db.GetProject(ctx, projectID.UInt64())
		if err != nil {
			return nil, shared.CallError(ctx, err, "failed to get project")
		}
		if project.OrgID.String() != key.OrgID || project.Status != pb.ItemStatus_Active {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "project is not available")
		}
		claims[authctx.ClaimProject] = key.ProjectID
	}

	// give only one hour
	jwt.SetClaimsExpiration(claims, time.Hour)

	tokenStr, err := s.JwtSigner.Sign(ctx, claims)
	if err != nil {
		return nil, shared.ServerError(ctx, err, "failed to sign JWT")
	}

	// the IDs come from the key row, so they parse; an empty project is zero
	orgID, keyID := xdb.TryParseID(key.OrgID), xdb.TryParseID(key.ID)

	// the login is accepted: its use is counted before the token is returned
	err = s.useAPIKey(ctx, orgID, keyID)
	if err != nil {
		return nil, err
	}

	events.New(ctx, ServiceName, pb.EventType_APIKeyLogin, "API key signed in").
		Org(orgID).
		Project(xdb.TryParseID(key.ProjectID)).
		Reference(keyID).
		Email(email).
		Description("API key %q signed in", key.Label).
		Emit(s.db)

	res := &pb.UserTokenResponse{
		Token: &pb.Token{
			TokenType:   "Bearer",
			AccessToken: tokenStr,
			ExpiresAt:   claims.TimeVal("exp").Format(time.RFC3339),
			IssuedAt:    claims.TimeVal("iat").Format(time.RFC3339),
			Issuer:      claims.String("iss"),
			Audience:    claims.String("aud"),
			// an API key signs in without an identity provider
			Provider: pb.IDP_Undefined,
		},
		UserInfo: &pb.UserInfo{
			ID:            key.ID,
			Name:          key.Label,
			Email:         email,
			OrgID:         key.OrgID,
			OrgRole:       pb.Role_APIKey.String(),
			OrgRoleSource: authctx.RoleSourceDirect,
			Role:          "user", // App role, not Org role
		},
	}
	return res, nil
}

// useAPIKey counts the use of the API key of a login that is accepted: the key
// was read, it is active, it has not expired, its signature is the one of its
// secret, its project is available and the token is signed. The statement
// counts only for a key that is still active and not expired once it holds
// the row, so a key that was deleted since it was read, or that expired while
// the statement waited for the row, is refused as any other, and nothing is
// counted for it.
//
// The statement decides by the clock of the DB. The row it returns is checked
// again by the clock of the service, as findAPIKey checked the one it read:
// both must find the key good, so clocks that differ refuse a key sooner and
// never later. A key that only the service finds expired is refused with its
// use counted, which is a use that the DB accepted.
//
// A refusal here is the one of every key that is refused, and it is not
// logged above DEBUG, as no refusal of a key is.
//
// A count that fails fails the login, as a read that fails does (failedCheck):
// no token is returned for a use that is not recorded, since used_at and
// used_count are what tells the owner of a key that it is in use. The client
// can try again.
func (s *Service) useAPIKey(ctx context.Context, orgID, keyID xdb.ID) error {
	used, err := s.db.UseAPIKey(ctx, orgID.UInt64(), keyID.UInt64())
	var cause *httperror.Error
	// reason is what the log says of the refusal
	var reason string
	switch {
	case err == nil:
		if used == nil || !used.IsExpired(time.Now()) {
			return nil
		}
		reason = expiredAPIKey
		cause = httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, expiredAPIKey)
	case db.IsNotFound(err):
		reason = err.Error()
		cause = httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidAPIKey).WithCause(err)
	default:
		return failedCheck(ctx,
			errors.WithMessagef(err, "unable to count the use of API key %s of org %s", keyID, orgID),
			apiKeyUnavailable)
	}
	logger.ContextKV(ctx, xlog.DEBUG,
		"reason", "UseAPIKey",
		"org_id", orgID.String(),
		"key_id", keyID.String(),
		"err", reason)
	return httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, apiKeyRefused).WithCause(cause)
}

// validateHMAC returns the API key of the Authorization header when the
// signature of the method and the timestamp is the one of its secret. It
// counts nothing: the DB is read once. The error is a refusal, or the one of
// a key that could not be checked (uncheckedAnswer).
func (s *Service) validateHMAC(ctx context.Context, method, authHeader, timestamp string) (*pb.APIKey, error) {
	// Prevent replay attacks (5 min tolerance)
	reqTime, err := time.Parse(time.RFC3339, timestamp)
	if err != nil || time.Since(reqTime) > 5*time.Minute {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid or expired timestamp")
	}
	if time.Until(reqTime) > 5*time.Minute {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "timestamp is in the future")
	}

	authParts := strings.SplitN(authHeader, " ", 2)
	if len(authParts) != 2 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid authorization header")
	}

	if !strings.EqualFold(authParts[0], "APIKey") {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid authorization scheme")
	}

	credentials := strings.SplitN(authParts[1], ":", 2)
	if len(credentials) != 2 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid authorization credentials")
	}
	keyStr, receivedSignature := strings.TrimSpace(credentials[0]), strings.TrimSpace(credentials[1])

	key, err := s.findAPIKey(ctx, keyStr)
	if err != nil {
		if uncheckedAnswer(err) != nil {
			return nil, err
		}
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "invalid API key").WithCause(err)
	}

	// Recompute expected signature
	expectedSignature := generateHMACSignature(method, timestamp, key.Secret)

	// Compare signatures
	if !hmac.Equal([]byte(receivedSignature), []byte(expectedSignature)) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "invalid HMAC signature")
	}

	return key, nil
}

// parseKeyID returns the ID of a row that the text of an API key names. The DB
// holds an ID as a bigint: a larger number is the ID of no row, and the DB is
// not asked for it.
func parseKeyID(text string) (xdb.ID, error) {
	id, err := xdb.ParseID(text)
	if err != nil {
		return 0, err
	}
	if id.UInt64() > math.MaxInt64 {
		return 0, errors.New("invalid ID: out of range")
	}
	return id, nil
}

// findAPIKey returns the API key of the text the client sent, with its secret.
// It reads the key (GetAPIKey) and does not count its use, which is not known
// to be one before the signature is checked. A text that is not a key, a key
// that does not exist, one of another org, one that is not active and one that
// has expired are refused. A DB that does not answer refuses nothing, nor does
// a stored secret that cannot be read: the error has the answer of
// failedCheck (uncheckedAnswer). What answers the request logs its cause,
// which has the IDs of the key and of its org.
func (s *Service) findAPIKey(ctx context.Context, keyStr string) (*pb.APIKey, error) {
	// sk_<OrgID>_<encryptedKeyID>
	parts := strings.SplitN(keyStr, "_", 3)
	if len(parts) != 3 || parts[0] != "sk" {
		logger.ContextKV(ctx, xlog.DEBUG,
			"reason", "invalid_key_format",
			"parts", len(parts),
		)
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, invalidAPIKey)
	}

	orgID, err := parseKeyID(parts[1])
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, invalidAPIKey)
	}

	var decryptedKeyID string
	err = dataprotection.UnprotectObject(ctx, s.dataprotection, parts[2], &decryptedKeyID)
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidAPIKey).WithCause(err)
	}

	keyID, err := parseKeyID(decryptedKeyID)
	if err != nil {
		logger.ContextKV(ctx, xlog.DEBUG,
			"reason", "unable_to_parse_api_key_id",
			"org_id", orgID.String(),
		)
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, invalidAPIKey)
	}

	m, err := s.db.GetAPIKey(ctx, orgID.UInt64(), keyID.UInt64())
	if err != nil {
		if db.IsNotFound(err) {
			logger.ContextKV(ctx, xlog.DEBUG,
				"reason", "GetAPIKey",
				"org_id", orgID.String(),
				"key_id", keyID.String(),
				"err", err.Error())
			return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidAPIKey).WithCause(err)
		}
		return nil, uncheckedKey(failedCheck(ctx,
			errors.WithMessagef(err, "unable to read API key %s of org %s", keyID, orgID),
			apiKeyUnavailable))
	}

	if m == nil || m.OrgID.UInt64() != orgID.UInt64() {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "org_id_mismatch",
			"org_id", orgID.String(),
			"key_id", keyID.String(),
		)
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, invalidAPIKey)
	}

	if m.Status != pb.ItemStatus_Active {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "key not active")
	}

	if !m.ExpiresAt.IsZero() && m.ExpiresAt.UTC().Before(time.Now()) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, expiredAPIKey)
	}

	res := m.Pb()

	// return the secret
	err = dataprotection.UnprotectObject(ctx, s.dataprotection, m.Secret, &res.Secret)
	if err != nil {
		return nil, uncheckedKey(failedCheck(ctx,
			errors.WithMessagef(err, "unable to read the secret of API key %s of org %s", keyID, orgID),
			apiKeyUnavailable))
	}

	return res, nil
}

// signature = HMAC-SHA256(secret, method + url + timestamp + body_hash)
func generateHMACSignature(method, timestamp, secret string) string {
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(method))
	h.Write([]byte(timestamp))
	return base64.URLEncoding.EncodeToString(h.Sum(nil))
}
