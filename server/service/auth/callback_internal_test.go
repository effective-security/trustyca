package auth

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
)

func TestLoginAdmin(t *testing.T) {
	const email = "operator@example.com"
	m := &roles.IdentityMap{}
	m.DPoP.Enabled = true
	m.DPoP.Roles = map[string][]string{"trustyca-admin": {email}}
	assert.True(t, loginAdmin(m, email, true))
	assert.False(t, loginAdmin(m, email, false))
	assert.False(t, loginAdmin(m, "other@example.com", true))
	m.JWT = m.DPoP
	assert.True(t, loginAdmin(m, email, false))
	m.JWT.RoleClaim = "sub"
	assert.False(t, loginAdmin(m, email, false))
	assert.False(t, loginAdmin(nil, email, true))
}

// Test_isOTC checks that the form of a code is the one that newOTC makes: its
// length, and every letter that a code can have and no other
func Test_isOTC(t *testing.T) {
	t.Parallel()
	used := map[byte]bool{}
	for range 1000 {
		code := newOTC()
		require.True(t, isOTC(code), code)
		for i := range len(code) {
			used[code[i]] = true
		}
	}
	// a letter that no code of so many has is not of the alphabet
	rest := newOTC()[1:]
	for c := range 256 {
		letter := string([]byte{byte(c)})
		assert.Equal(t, used[byte(c)], isOTC(letter+rest), "%q first", letter)
		assert.Equal(t, used[byte(c)], isOTC(rest+letter), "%q last", letter)
	}
	assert.False(t, isOTC(rest))
	assert.False(t, isOTC(rest+"ab"))
	assert.False(t, isOTC(""))
}

func Test_oauthErrorCode(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		name string
		err  *httperror.Error
		exp  string
	}{
		{"oauth_code", httperror.FromOAuth(pb.OAuthErrorInvalidScope, "x"), pb.OAuthErrorInvalidScope},
		{"invalid_request", httperror.InvalidRequest("x"), pb.OAuthErrorInvalidRequest},
		{"bad_request", httperror.NewGrpcFromCtx(t.Context(), codes.InvalidArgument, "x"), pb.OAuthErrorInvalidRequest},
		{"forbidden", httperror.Forbidden("x"), pb.OAuthErrorAccessDenied},
		{"permission_denied", httperror.NewGrpcFromCtx(t.Context(), codes.PermissionDenied, "x"), pb.OAuthErrorAccessDenied},
		{"unauthorized", httperror.Unauthorized("x"), pb.OAuthErrorAccessDenied},
		{"unexpected", httperror.Unexpected("x"), pb.OAuthErrorServerError},
		{"unavailable", httperror.NewGrpcFromCtx(t.Context(), codes.Unavailable, "x"), pb.OAuthErrorTemporarilyUnavailable},
		// a request that ended is not an invalid one
		{"request_ended", httperror.Timeout("x"), pb.OAuthErrorTemporarilyUnavailable},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.exp, oauthErrorCode(tc.err))
		})
	}
}

func Test_writeOauthResponse(t *testing.T) {
	t.Parallel()
	vals := url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorAccessDenied},
		pb.OAuthParamErrorDescription: {"no access"},
	}
	tcs := []struct {
		name     string
		redirect string
		mode     string
		exp      string
	}{
		{"query", "https://client/cb", "", "https://client/cb?error=access_denied&error_description=no+access"},
		// the parameters are merged into the query of the redirect URI
		{"query_of_client", "https://client/cb?tenant=1", "query", "https://client/cb?error=access_denied&error_description=no+access&tenant=1"},
		{"fragment", "https://client/cb?tenant=1", "fragment", "https://client/cb?tenant=1#error=access_denied&error_description=no+access"},
		// the fragment of the redirect URI is replaced
		{"fragment_of_client", "https://client/cb#old", "fragment", "https://client/cb#error=access_denied&error_description=no+access"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, pb.PathForAuthCallback, nil)
			writeOauthResponse(w, r, &State{RedirectURL: tc.redirect, ResponseMode: tc.mode}, vals)
			require.Equal(t, http.StatusSeeOther, w.Code)
			assert.Equal(t, tc.exp, w.Header().Get(header.Location))
		})
	}

	// form_post posts the parameters to the redirect URI as it is
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, pb.PathForAuthCallback, nil)
	writeOauthResponse(w, r, &State{RedirectURL: "https://client/cb?tenant=1", ResponseMode: "form_post"}, vals)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `action="https://client/cb?tenant=1"`)
	assert.Contains(t, w.Body.String(), `name="error" value="access_denied"`)
}

func Test_writeOauthError(t *testing.T) {
	t.Parallel()
	const redirect = "https://localhost:38989/landing"
	st := &State{
		RedirectURL:  redirect,
		ResponseMode: "query",
		Provider:     pb.IDP_Github,
	}

	location := func(t *testing.T, err error) url.Values {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, pb.PathForAuthCallback, nil)
		writeOauthError(w, r, st, err)
		require.Equal(t, http.StatusSeeOther, w.Code)
		loc, perr := url.Parse(w.Header().Get(header.Location))
		require.NoError(t, perr)
		assert.Equal(t, redirect, loc.Scheme+"://"+loc.Host+loc.Path)
		return loc.Query()
	}

	// a refusal keeps its message
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorAccessDenied},
		pb.OAuthParamErrorDescription: {"email mismatch: provider: Github"},
	}, location(t, httperror.Forbidden("email mismatch: provider: %s", st.Provider)))

	// a server-side failure is described by its status only, never by its
	// message or cause
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorServerError},
		pb.OAuthParamErrorDescription: {http.StatusText(http.StatusInternalServerError)},
	}, location(t, httperror.Unexpected("failed to login").WithCause(errors.New("pq: connection refused"))))
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorTemporarilyUnavailable},
		pb.OAuthParamErrorDescription: {http.StatusText(http.StatusServiceUnavailable)},
	}, location(t, httperror.NewGrpcFromCtx(t.Context(), codes.Unavailable, "unable to get user info")))

	// a request that ended keeps the message of the service
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorTemporarilyUnavailable},
		pb.OAuthParamErrorDescription: {exchangeUnavailable},
	}, location(t, httperror.Timeout("%s", exchangeUnavailable).WithCause(errors.New("context canceled"))))

	// an error of another kind is a server-side failure
	assert.Equal(t, url.Values{
		pb.OAuthParamError:            {pb.OAuthErrorServerError},
		pb.OAuthParamErrorDescription: {http.StatusText(http.StatusInternalServerError)},
	}, location(t, errors.New("db down")))
}

func TestCheckInvitation(t *testing.T) {
	const email = "person@example.com"
	ctx := t.Context()
	db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
	s := Service{db: db}
	user := &model.User{ID: xdb.NewID(42), Email: email}
	denied := func() {
		t.Helper()
		err := s.checkInvitation(ctx, email)
		require.Error(t, err)
		e := httperror.NewFromPb(err)
		assert.Equal(t, http.StatusForbidden, e.HTTPStatus)
		assert.Equal(t, "you are not invited to any org", e.Message)
	}

	db.EXPECT().GetUserInvites(ctx, email).Return(nil, nil)
	db.EXPECT().GetUserByEmail(ctx, email).Return(nil, xdb.CheckNotFoundError(sql.ErrNoRows, "user", email))
	denied()

	db.EXPECT().GetUserInvites(ctx, email).Return(nil, nil)
	db.EXPECT().GetUserByEmail(ctx, email).Return(user, nil)
	db.EXPECT().GetUserMemberships(ctx, uint64(42)).Return(nil, nil)
	denied()

	db.EXPECT().GetUserInvites(ctx, email).Return(model.InviteSlice{{Email: email}}, nil)
	require.NoError(t, s.checkInvitation(ctx, email))

	rows := model.MembershipInfoSlice{{
		OrgID:     xdb.NewID(1),
		ProjectID: xdb.NewID(2),
		UserID:    user.ID,
		Role:      pb.Role_User,
	}}
	db.EXPECT().GetUserInvites(ctx, email).Return(nil, nil)
	db.EXPECT().GetUserByEmail(ctx, email).Return(user, nil)
	db.EXPECT().GetUserMemberships(ctx, uint64(42)).Return(rows, nil)
	require.NoError(t, s.checkInvitation(ctx, email))

	db.EXPECT().GetUserInvites(ctx, email).Return(nil, errors.New("db unavailable"))
	err := s.checkInvitation(ctx, email)
	require.Error(t, err)
	assert.Equal(t, http.StatusInternalServerError, httperror.NewFromPb(err).HTTPStatus)
}

// Test_otcKey covers the key of a one-time code: a code that would name another
// entry of the cache has none, and the error does not have the code
func Test_otcKey(t *testing.T) {
	code := newOTC()
	key, err := otcKey(code)
	require.NoError(t, err)
	assert.Equal(t, "auth/otc/"+code, key)
	// what otcCacheError looks for in the error of a cache
	assert.True(t, strings.HasPrefix(key, otcKeyPrefix), key)

	for _, code := range []string{
		"",
		".",
		"..",
		"../s3cret",
		"s3cret/..",
		"/s3cret",
	} {
		key, err := otcKey(code)
		require.Error(t, err, code)
		assert.Empty(t, key)
		assert.NotContains(t, fmt.Sprintf("%+v", err), "s3cret")
	}
}
