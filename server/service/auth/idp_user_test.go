package auth_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The messages of a login whose identity provider returned a user with a
// value that the service does not take, and the classes of such a value
const (
	emailNotTaken = "the email address of the account cannot be used to sign in"
	idNotTaken    = "the ID of the account cannot be used to sign in"
	nameNotTaken  = "the name of the account cannot be used to sign in"

	valueEmpty      = "empty"
	valueTooLong    = "longer than the limit"
	valueControl    = "has a control character or is no UTF-8"
	valueNotAddress = "not an address in the form of a login"
)

// idpJSON returns a handler that answers the value as JSON
func idpJSON(t *testing.T, v any) http.HandlerFunc {
	t.Helper()
	body, err := json.Marshal(v)
	require.NoError(t, err)
	return idpBody(http.StatusOK, header.ApplicationJSON, string(body))
}

// userValueCase is a user of an identity provider with a value that the
// service does not take
type userValueCase struct {
	name string
	// user is the answer for the user, and emails the one for the addresses
	// of the account, which is asked when the user has no address
	user   map[string]any
	emails []map[string]any
	// msg is the message of the refusal; field, class and size are in its
	// cause
	msg   string
	field string
	class string
	size  int
	// value is in no error and in no line
	value string
}

// cause returns the cause of the refusal
func (c *userValueCase) cause() string {
	return fmt.Sprintf("the %s of the user of the identity provider is not taken: %s, %d bytes", c.field, c.class, c.size)
}

// userValueCases returns users whose values the service does not take, each
// with a mark of its own in the value
func userValueCases() []*userValueCase {
	mark := strings.ToLower(certutil.RandomString(12))
	longName := "Name " + mark + strings.Repeat(" long", 240)
	longID := "id-" + mark + strings.Repeat("0", xdb.MaxLenForName)
	longAddress := mark + strings.Repeat("a", xdb.MaxLenForEmail) + "@example.com"
	longLocal := mark + strings.Repeat("b", xdb.MaxLenForName)
	return []*userValueCase{
		{
			name:  "address_longer_than_the_limit",
			user:  map[string]any{"login": "u1", "name": "User", "email": longAddress},
			msg:   emailNotTaken,
			field: "email",
			class: valueTooLong,
			size:  len(longAddress),
			value: mark,
		},
		{
			name:  "address_with_a_line_break",
			user:  map[string]any{"login": "u1", "name": "User", "email": mark + "@example.com\nlevel=E reason=forged"},
			msg:   emailNotTaken,
			field: "email",
			class: valueControl,
			size:  len(mark) + len("@example.com\nlevel=E reason=forged"),
			value: mark,
		},
		{
			name:  "address_with_a_display_name",
			user:  map[string]any{"login": "u1", "name": "User", "email": "user " + mark + " <" + mark + "@example.com>"},
			msg:   emailNotTaken,
			field: "email",
			class: valueNotAddress,
			size:  2*len(mark) + len("user  <@example.com>"),
			value: mark,
		},
		{
			name:  "address_with_white_space",
			user:  map[string]any{"login": "u1", "name": "User", "email": " " + mark + "@example.com"},
			msg:   emailNotTaken,
			field: "email",
			class: valueNotAddress,
			size:  len(mark) + len(" @example.com"),
			value: mark,
		},
		{
			name: "address_of_the_account_with_a_line_break",
			user: map[string]any{"login": "u1", "name": "User", "email": nil},
			emails: []map[string]any{{
				"email":    mark + "@example.com\r\n",
				"primary":  true,
				"verified": true,
			}},
			msg:   emailNotTaken,
			field: "email",
			class: valueControl,
			size:  len(mark) + len("@example.com\r\n"),
			value: mark,
		},
		{
			name:  "id_longer_than_the_limit",
			user:  map[string]any{"login": longID, "name": "User", "email": "user@example.com"},
			msg:   idNotTaken,
			field: "id",
			class: valueTooLong,
			size:  len(longID),
			value: mark,
		},
		{
			name:  "id_with_a_line_break",
			user:  map[string]any{"sub": "id-" + mark + "\nlevel=E", "name": "User", "email": "user@example.com"},
			msg:   idNotTaken,
			field: "id",
			class: valueControl,
			size:  len(mark) + len("id-\nlevel=E"),
			value: mark,
		},
		{
			name:  "no_id",
			user:  map[string]any{"name": "User " + mark, "email": "user@example.com"},
			msg:   idNotTaken,
			field: "id",
			class: valueEmpty,
			value: mark,
		},
		{
			name:  "name_longer_than_the_limit",
			user:  map[string]any{"login": "u1", "name": longName, "email": "user@example.com"},
			msg:   nameNotTaken,
			field: "name",
			class: valueTooLong,
			size:  len(longName),
			value: mark,
		},
		{
			name:  "name_with_a_line_break",
			user:  map[string]any{"login": "u1", "name": "User " + mark + "\nlevel=E", "email": "user@example.com"},
			msg:   nameNotTaken,
			field: "name",
			class: valueControl,
			size:  len(mark) + len("User \nlevel=E"),
			value: mark,
		},
		{
			// the name that is made of the address, for a user without one
			name:  "name_of_the_address_longer_than_the_limit",
			user:  map[string]any{"sub": "u1", "email": longLocal + "@example.com"},
			msg:   nameNotTaken,
			field: "name",
			class: valueTooLong,
			size:  len(longLocal),
			value: mark,
		},
	}
}

// Test_GetUserInfo_UserValues checks the values of the user that an identity
// provider returned before anything uses them: the address, the ID and the
// name at the limits of the model are taken, and a value that is longer, has
// a control character, or an address that is not one of a login, is a
// refusal whose error names the value, the class and the size, and has
// nothing of the value
func Test_GetUserInfo_UserValues(t *testing.T) {
	t.Parallel()
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)
	client := service.OAuthProvider().ClientForProvider(strings.ToLower(pb.IDP_Github.String())).Config()
	token := &oauth2.Token{AccessToken: idpTokenPrefix + newEmail()}

	t.Run("at_the_limits", func(t *testing.T) {
		const domain = "@example.com"
		address := strings.Repeat("a", xdb.MaxLenForEmail-len(domain)) + domain
		id := strings.Repeat("1", xdb.MaxLenForName)
		name := strings.Repeat("é", xdb.MaxLenForName/2)
		stub.works()
		stub.answer(idpUserPath, idpJSON(t, map[string]any{"login": id, "name": name, "email": address}))
		ui, _, err := service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
		require.NoError(t, err)
		assert.Equal(t, address, ui.Email)
		assert.Equal(t, id, ui.ID)
		assert.Equal(t, name, ui.Name)

		// the address of the account, with the ID of the user in another
		// claim and the name made of the address
		stub.answer(idpUserPath, idpJSON(t, map[string]any{"id": 35234523453, "email": nil}))
		stub.answer(idpEmailsPath, idpJSON(t, []map[string]any{{
			"email":    "First.Last" + domain,
			"primary":  true,
			"verified": true,
		}}))
		ui, _, err = service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
		require.NoError(t, err)
		assert.Equal(t, "first.last"+domain, ui.Email)
		assert.True(t, ui.EmailVerified)
		assert.Equal(t, "35234523453", ui.ID)
		assert.Equal(t, "First Last", ui.Name)
	})

	for _, tc := range userValueCases() {
		t.Run(tc.name, func(t *testing.T) {
			stub.works()
			stub.answer(idpUserPath, idpJSON(t, tc.user))
			if tc.emails != nil {
				stub.answer(idpEmailsPath, idpJSON(t, tc.emails))
			}
			ui, claims, err := service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
			assert.Nil(t, ui)
			assert.Nil(t, claims)
			he := answerError(t, err)
			assert.Equal(t, http.StatusForbidden, he.HTTPStatus)
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Equal(t, tc.msg, he.Message)
			assert.Equal(t, tc.cause(), he.Cause().Error())
			assert.NotContains(t, auth.ErrorTexts(err), tc.value)
		})
	}
}

// Test_CallbackHandler_UserValuesLogged checks a login whose identity
// provider returned a user with a value that the service does not take: the
// client is told which value, as a refusal, nobody is signed in, and the log
// has one warning with the value, the class and the size, and no line, at
// the most verbose level, with a part of the value. It replaces the log
// formatter: not parallel.
func Test_CallbackHandler_UserValuesLogged(t *testing.T) {
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)
	logEverything(t)
	capture := captureLog(t)
	seen := 0
	for _, tc := range userValueCases() {
		stub.works()
		stub.answer(idpUserPath, idpJSON(t, tc.user))
		if tc.emails != nil {
			stub.answer(idpEmailsPath, idpJSON(t, tc.emails))
		}
		email := newEmail()
		assert.Equal(t, idpError(pb.OAuthErrorAccessDenied, tc.msg), idpCallback(t.Context(), t, service, email), tc.name)
		_, err := testDb.GetUserByEmail(t.Context(), email)
		assert.True(t, db.IsNotFound(err), "%s: nobody is signed in: %v", tc.name, err)

		all := capture.lines("level=")
		lines := all[seen:]
		seen = len(all)
		var refused []string
		for _, line := range lines {
			assert.NotContains(t, line, tc.value, tc.name)
			assert.NotContains(t, line, "reason=forged", tc.name)
			if strings.Contains(line, "pkg=auth ") {
				assert.NotContains(t, line, levelError, tc.name)
			}
			if strings.Contains(line, "reason=login_failed") {
				refused = append(refused, line)
			}
		}
		require.Len(t, refused, 1, "%s: %v", tc.name, lines)
		assert.Contains(t, refused[0], levelWarning, tc.name)
		assert.True(t, strings.HasSuffix(refused[0], `err="forbidden: `+tc.msg+": "+tc.cause()+`"`), "%s: %s", tc.name, refused[0])
	}
}
