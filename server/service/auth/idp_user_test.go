package auth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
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
	valueReplaced   = "has the replacement character"
	valueSpace      = "has white space"
	valueHidden     = "has a character that is not shown or that changes the direction of the text"
	valueNotAddress = "not an address in the form of a login"

	// replaced is what a JSON decoder writes for bytes that are no UTF-8
	// and for half of a surrogate pair
	replaced = "\ufffd"
	// loneSurrogate is half of a surrogate pair as a JSON text escapes it,
	// which no text in UTF-8 has
	loneSurrogate = `\ud800`
)

// idpJSON returns a handler that answers the value as JSON
func idpJSON(t *testing.T, v any) http.HandlerFunc {
	t.Helper()
	body, err := json.Marshal(v)
	require.NoError(t, err)
	return idpBody(http.StatusOK, header.ApplicationJSON, string(body))
}

// loginDb is the DB of a test that keeps the logins that the service asks it
// to store
type loginDb struct {
	db.OrgsDb

	mu     sync.Mutex
	logins []*model.Login
}

// LoginUser keeps the login and stores it
func (d *loginDb) LoginUser(ctx context.Context, login *model.Login) (*model.Login, *model.User, error) {
	d.mu.Lock()
	d.logins = append(d.logins, login)
	d.mu.Unlock()
	return d.OrgsDb.LoginUser(ctx, login)
}

// stored returns the logins that the service asked to store since the last
// call
func (d *loginDb) stored() []*model.Login {
	d.mu.Lock()
	defer d.mu.Unlock()
	res := d.logins
	d.logins = nil
	return res
}

// requireNobody checks that a login stored nobody: the service did not ask
// the DB to store a login, and the DB has no user and no login of the address
// that the identity provider returned, in the form in which the service
// would have stored it
func requireNobody(t *testing.T, d *loginDb, address, name string) {
	t.Helper()
	assert.Empty(t, d.stored(), "%s: no login is stored", name)
	_, err := testDb.GetUserByEmail(t.Context(), address)
	assert.True(t, db.IsNotFound(err), "%s: no user of the address: %v", name, err)
	logins, err := testDb.GetLoginsByEmail(t.Context(), address)
	require.NoError(t, err, name)
	assert.Empty(t, logins, "%s: no login of the address", name)
}

// userValueCase is a user of an identity provider with a value that the
// service does not take
type userValueCase struct {
	name string
	// user is the answer for the user, and emails the one for the addresses
	// of the account, which is asked when the user has no address
	user   map[string]any
	emails []map[string]any
	// userBody and emailsBody are the same answers as a text, for what no
	// encoder writes
	userBody   string
	emailsBody string
	// address is the address of the user, as the service would store it
	address string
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

// answers makes the stub answer the user of the case
func (c *userValueCase) answers(t *testing.T, stub *idpStub) {
	t.Helper()
	stub.works()
	if c.userBody != "" {
		stub.answer(idpUserPath, idpBody(http.StatusOK, header.ApplicationJSON, c.userBody))
	} else {
		stub.answer(idpUserPath, idpJSON(t, c.user))
	}
	switch {
	case c.emailsBody != "":
		stub.answer(idpEmailsPath, idpBody(http.StatusOK, header.ApplicationJSON, c.emailsBody))
	case c.emails != nil:
		stub.answer(idpEmailsPath, idpJSON(t, c.emails))
	}
}

// userValueCases returns users whose values the service does not take, each
// with a mark of its own in the value and with an address of its own
func userValueCases() []*userValueCase {
	mark := strings.ToLower(certutil.RandomString(12))
	const domain = "@example.com"
	// who returns the address of a case whose address is taken
	who := func(n string) string {
		return n + "-" + mark + domain
	}
	longName := "Name " + mark + strings.Repeat(" long", 240)
	longID := "id-" + mark + strings.Repeat("0", xdb.MaxLenForName)
	longAddress := mark + strings.Repeat("a", xdb.MaxLenForEmail) + domain
	longLocal := mark + strings.Repeat("b", xdb.MaxLenForName)
	return []*userValueCase{
		{
			name:    "address_longer_than_the_limit",
			user:    map[string]any{"login": "u1", "name": "User", "email": longAddress},
			address: longAddress,
			msg:     emailNotTaken,
			field:   "email",
			class:   valueTooLong,
			size:    len(longAddress),
			value:   mark,
		},
		{
			name:    "address_with_a_line_break",
			user:    map[string]any{"login": "u1", "name": "User", "email": mark + domain + "\nlevel=E reason=forged"},
			address: mark + domain + "\nlevel=e reason=forged",
			msg:     emailNotTaken,
			field:   "email",
			class:   valueControl,
			size:    len(mark) + len(domain+"\nlevel=E reason=forged"),
			value:   mark,
		},
		{
			name:    "address_with_a_display_name",
			user:    map[string]any{"login": "u1", "name": "User", "email": "user " + mark + " <" + mark + domain + ">"},
			address: "user " + mark + " <" + mark + domain + ">",
			msg:     emailNotTaken,
			field:   "email",
			class:   valueSpace,
			size:    2*len(mark) + len("user  <>"+domain),
			value:   mark,
		},
		{
			name:    "address_in_angle_brackets",
			user:    map[string]any{"login": "u1", "name": "User", "email": "<" + mark + domain + ">"},
			address: "<" + mark + domain + ">",
			msg:     emailNotTaken,
			field:   "email",
			class:   valueNotAddress,
			size:    len(mark) + len("<>"+domain),
			value:   mark,
		},
		{
			name:    "address_with_white_space",
			user:    map[string]any{"login": "u1", "name": "User", "email": " " + mark + domain},
			address: " " + mark + domain,
			msg:     emailNotTaken,
			field:   "email",
			class:   valueSpace,
			size:    len(mark) + len(" "+domain),
			value:   mark,
		},
		{
			name:    "address_with_a_no_break_space",
			user:    map[string]any{"login": "u1", "name": "User", "email": mark + "\u00a0x" + domain},
			address: mark + "\u00a0x" + domain,
			msg:     emailNotTaken,
			field:   "email",
			class:   valueSpace,
			size:    len(mark) + len("\u00a0x"+domain),
			value:   mark,
		},
		{
			name:    "address_with_a_zero_width_space",
			user:    map[string]any{"login": "u1", "name": "User", "email": mark + "\u200bx" + domain},
			address: mark + "\u200bx" + domain,
			msg:     emailNotTaken,
			field:   "email",
			class:   valueHidden,
			size:    len(mark) + len("\u200bx"+domain),
			value:   mark,
		},
		{
			name:    "address_with_a_right_to_left_override",
			user:    map[string]any{"login": "u1", "name": "User", "email": mark + "\u202emoc.x" + domain},
			address: mark + "\u202emoc.x" + domain,
			msg:     emailNotTaken,
			field:   "email",
			class:   valueHidden,
			size:    len(mark) + len("\u202emoc.x"+domain),
			value:   mark,
		},
		{
			name:     "address_with_half_of_a_surrogate_pair",
			userBody: `{"login":"u1","name":"User","email":"` + mark + loneSurrogate + "x" + domain + `"}`,
			address:  mark + replaced + "x" + domain,
			msg:      emailNotTaken,
			field:    "email",
			class:    valueReplaced,
			size:     len(mark) + len(replaced+"x"+domain),
			value:    mark,
		},
		{
			name: "address_of_the_account_with_a_line_break",
			user: map[string]any{"login": "u1", "name": "User", "email": nil},
			emails: []map[string]any{{
				"email":    mark + domain + "\r\n",
				"primary":  true,
				"verified": true,
			}},
			address: mark + domain + "\r\n",
			msg:     emailNotTaken,
			field:   "email",
			class:   valueControl,
			size:    len(mark) + len(domain+"\r\n"),
			value:   mark,
		},
		{
			name:       "address_of_the_account_with_half_of_a_surrogate_pair",
			user:       map[string]any{"login": "u1", "name": "User", "email": nil},
			emailsBody: `[{"email":"` + mark + loneSurrogate + "y" + domain + `","primary":true,"verified":true}]`,
			address:    mark + replaced + "y" + domain,
			msg:        emailNotTaken,
			field:      "email",
			class:      valueReplaced,
			size:       len(mark) + len(replaced+"y"+domain),
			value:      mark,
		},
		{
			name:    "id_longer_than_the_limit",
			user:    map[string]any{"login": longID, "name": "User", "email": who("i1")},
			address: who("i1"),
			msg:     idNotTaken,
			field:   "id",
			class:   valueTooLong,
			size:    len(longID),
			value:   mark,
		},
		{
			name:    "id_with_a_line_break",
			user:    map[string]any{"sub": "id-" + mark + "\nlevel=E", "name": "User", "email": who("i2")},
			address: who("i2"),
			msg:     idNotTaken,
			field:   "id",
			class:   valueControl,
			size:    len(mark) + len("id-\nlevel=E"),
			value:   mark,
		},
		{
			name:    "no_id",
			user:    map[string]any{"name": "User " + mark, "email": who("i3")},
			address: who("i3"),
			msg:     idNotTaken,
			field:   "id",
			class:   valueEmpty,
			value:   mark,
		},
		{
			name:     "id_with_half_of_a_surrogate_pair",
			userBody: `{"sub":"id-` + mark + loneSurrogate + `","name":"User","email":"` + who("i4") + `"}`,
			address:  who("i4"),
			msg:      idNotTaken,
			field:    "id",
			class:    valueReplaced,
			size:     len(mark) + len("id-"+replaced),
			value:    mark,
		},
		{
			// the character itself, which a provider that decoded bytes
			// that are no UTF-8 sends on
			name:    "id_with_the_replacement_character",
			user:    map[string]any{"login": "id-" + mark + replaced, "name": "User", "email": who("i5")},
			address: who("i5"),
			msg:     idNotTaken,
			field:   "id",
			class:   valueReplaced,
			size:    len(mark) + len("id-"+replaced),
			value:   mark,
		},
		{
			name:    "id_with_a_byte_order_mark",
			user:    map[string]any{"login": "\ufeffid-" + mark, "name": "User", "email": who("i6")},
			address: who("i6"),
			msg:     idNotTaken,
			field:   "id",
			class:   valueHidden,
			size:    len(mark) + len("\ufeffid-"),
			value:   mark,
		},
		{
			name:    "name_longer_than_the_limit",
			user:    map[string]any{"login": "u1", "name": longName, "email": who("n1")},
			address: who("n1"),
			msg:     nameNotTaken,
			field:   "name",
			class:   valueTooLong,
			size:    len(longName),
			value:   mark,
		},
		{
			name:    "name_with_a_line_break",
			user:    map[string]any{"login": "u1", "name": "User " + mark + "\nlevel=E", "email": who("n2")},
			address: who("n2"),
			msg:     nameNotTaken,
			field:   "name",
			class:   valueControl,
			size:    len(mark) + len("User \nlevel=E"),
			value:   mark,
		},
		{
			// the name that is made of the address, for a user without one
			name:    "name_of_the_address_longer_than_the_limit",
			user:    map[string]any{"sub": "u1", "email": longLocal + domain},
			address: longLocal + domain,
			msg:     nameNotTaken,
			field:   "name",
			class:   valueTooLong,
			size:    len(longLocal),
			value:   mark,
		},
		{
			name:     "name_with_half_of_a_surrogate_pair",
			userBody: `{"login":"u1","name":"User ` + mark + loneSurrogate + `","email":"` + who("n4") + `"}`,
			address:  who("n4"),
			msg:      nameNotTaken,
			field:    "name",
			class:    valueReplaced,
			size:     len(mark) + len("User "+replaced),
			value:    mark,
		},
		{
			name:    "name_with_a_right_to_left_override",
			user:    map[string]any{"login": "u1", "name": "User " + mark + "\u202enimda", "email": who("n5")},
			address: who("n5"),
			msg:     nameNotTaken,
			field:   "name",
			class:   valueHidden,
			size:    len(mark) + len("User \u202enimda"),
			value:   mark,
		},
		{
			name:    "name_with_a_line_separator",
			user:    map[string]any{"login": "u1", "name": "User " + mark + "\u2028level=E", "email": who("n6")},
			address: who("n6"),
			msg:     nameNotTaken,
			field:   "name",
			class:   valueHidden,
			size:    len(mark) + len("User \u2028level=E"),
			value:   mark,
		},
	}
}

// Test_GetUserInfo_UserValues checks the values of the user that an identity
// provider returned before anything uses them: the address, the ID and the
// name at the limits of the model are taken, and a value that is longer, has
// a character that is not taken (a control character, what a decoder wrote
// for bytes that are no UTF-8, one that is not shown), or an address that is
// not one of a login, is a refusal whose error names the value, the class and
// the size, and has nothing of the value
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
		stub.answer(idpUserPath, idpJSON(t, map[string]any{"id": int64(35234523453), "email": nil}))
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

		// a name with what some scripts and an emoji need, and a pair of
		// surrogates that a JSON text escapes
		stub.works()
		stub.answer(idpUserPath, idpBody(http.StatusOK, header.ApplicationJSON,
			`{"login":"u1","name":"می\u200cخواهم \ud83d\udc69\u200d\ud83d\udcbb","email":"josé@example.com"}`))
		ui, _, err = service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
		require.NoError(t, err)
		assert.Equal(t, "josé@example.com", ui.Email)
		assert.Equal(t, "می\u200cخواهم 👩\u200d💻", ui.Name)
	})

	for _, tc := range userValueCases() {
		t.Run(tc.name, func(t *testing.T) {
			tc.answers(t, stub)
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
// client is told which value, as a refusal, nobody is signed in (the service
// stores no login, and the DB has no user and no login of the address that
// the provider returned), and the log has one warning with the value, the
// class and the size, and no line, at the most verbose level, with a part of
// the value. It replaces the log formatter: not parallel.
func Test_CallbackHandler_UserValuesLogged(t *testing.T) {
	stub := newIdpStub(t)
	logins := &loginDb{OrgsDb: testDb}
	service := stub.service(t, stub.srv.URL+idpTokenPath).WithDb(logins)
	logEverything(t)
	capture := captureLog(t)
	seen := 0
	for _, tc := range userValueCases() {
		tc.answers(t, stub)
		// a user that the callback stored all the same is gone when the
		// test ends
		deleteUserOnCleanup(t, tc.address)
		// the code is the token of the stub, and no address of the case
		assert.Equal(t, idpError(pb.OAuthErrorAccessDenied, tc.msg), idpCallback(t.Context(), t, service, newEmail()), tc.name)
		requireNobody(t, logins, tc.address, tc.name)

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

	// the DB of the test sees the login of a user that is taken
	stub.works()
	email := newEmail()
	deleteUserOnCleanup(t, email)
	res := idpCallback(t.Context(), t, service, email)
	require.NotEmpty(t, res.Get(pb.OAuthResponseTypeToken), res.Get(pb.OAuthParamErrorDescription))
	stored := logins.stored()
	require.Len(t, stored, 1)
	assert.Equal(t, email, stored[0].Email)
	requireUser(t, email)
}

// Test_CallbackHandler_AnswerNotUTF8 checks a login whose identity provider
// answered, for the user or for the addresses of the account, a body with
// bytes that are no UTF-8: it is not the JSON that was asked for, whichever
// value has the bytes, so the login is Unavailable and not one of a user
// whose values a decoder changed. Nobody is signed in, and the log has one
// error with the shape of the answer and no line, at the most verbose level,
// with a part of it. It replaces the log formatter: not parallel.
func Test_CallbackHandler_AnswerNotUTF8(t *testing.T) {
	stub := newIdpStub(t)
	logins := &loginDb{OrgsDb: testDb}
	service := stub.service(t, stub.srv.URL+idpTokenPath).WithDb(logins)
	client := service.OAuthProvider().ClientForProvider(strings.ToLower(pb.IDP_Github.String())).Config()
	unavailable := idpError(pb.OAuthErrorTemporarilyUnavailable, http.StatusText(http.StatusServiceUnavailable))

	mark := strings.ToLower(certutil.RandomString(12))
	const (
		domain  = "@example.com"
		notUTF8 = "the body is not the JSON that was asked for: it is not UTF-8"
	)
	who := func(n string) string {
		return n + "-" + mark + domain
	}
	user := func(id, name, address string) string {
		return `{"login":"` + id + `","name":"` + name + `","email":"` + address + `","bio":"about"}`
	}
	tcs := []struct {
		name string
		path string
		body string
		// call and msg are the call that the answer is for and the message
		// of the answer of GetUserInfo
		call string
		msg  string
		// address is the address that a decoder makes of the answer
		address string
	}{
		{
			name:    "id",
			path:    idpUserPath,
			body:    user("id-"+mark+"\xff", "User", who("b1")),
			call:    "user info",
			msg:     userInfoUnread,
			address: who("b1"),
		},
		{
			// the start of a character of two bytes, and no second one
			name:    "name",
			path:    idpUserPath,
			body:    user("b2", "User "+mark+"\xc3", who("b2")),
			call:    "user info",
			msg:     userInfoUnread,
			address: who("b2"),
		},
		{
			// a no-break space of another encoding
			name:    "address",
			path:    idpUserPath,
			body:    user("b3", "User", mark+"\xa0b3"+domain),
			call:    "user info",
			msg:     userInfoUnread,
			address: mark + replaced + "b3" + domain,
		},
		{
			// a slash in two bytes, which UTF-8 does not allow
			name:    "id_in_a_longer_form",
			path:    idpUserPath,
			body:    user("id-"+mark+"\xc0\xaf", "User", who("b4")),
			call:    "user info",
			msg:     userInfoUnread,
			address: who("b4"),
		},
		{
			// half of a surrogate pair as three bytes
			name:    "name_with_a_surrogate_in_bytes",
			path:    idpUserPath,
			body:    user("b5", "User "+mark+"\xed\xa0\x80", who("b5")),
			call:    "user info",
			msg:     userInfoUnread,
			address: who("b5"),
		},
		{
			// a value that the service does not read
			name:    "another_value",
			path:    idpUserPath,
			body:    strings.Replace(user("b6", "User "+mark, who("b6")), "about", "about\xfe", 1),
			call:    "user info",
			msg:     userInfoUnread,
			address: who("b6"),
		},
		{
			name:    "address_of_the_account",
			path:    idpEmailsPath,
			body:    `[{"email":"` + mark + "\xffb7" + domain + `","primary":true,"verified":true}]`,
			call:    "user emails",
			msg:     emailsUnavailable,
			address: mark + replaced + "b7" + domain,
		},
		{
			// an address of the account that is not the one of the login
			name: "another_address_of_the_account",
			path: idpEmailsPath,
			body: `[{"email":"` + who("b8") + `","primary":true,"verified":true},` +
				`{"email":"other` + "\xff" + domain + `","primary":false,"verified":false}]`,
			call:    "user emails",
			msg:     emailsUnavailable,
			address: who("b8"),
		},
	}

	logEverything(t)
	capture := captureLog(t)
	seen := 0
	logged := func() []string {
		all := capture.lines("level=")
		lines := all[seen:]
		seen = len(all)
		return lines
	}
	for _, tc := range tcs {
		stub.works()
		stub.answer(tc.path, idpBody(http.StatusOK, header.ApplicationJSON, tc.body))
		// a user that the callback stored all the same is gone when the
		// test ends
		deleteUserOnCleanup(t, tc.address)
		cause := fmt.Sprintf("%s endpoint %s answered HTTP 200, content type application/json, %d bytes: %s",
			tc.call, stub.srv.URL+tc.path, len(tc.body), notUTF8)

		// the call itself
		token := &oauth2.Token{AccessToken: idpTokenPrefix + newEmail()}
		ui, claims, err := service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
		assert.Nil(t, ui, tc.name)
		assert.Nil(t, claims, tc.name)
		he := answerError(t, err)
		assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus, tc.name)
		assert.Equal(t, codes.Unavailable, status.Code(err), tc.name)
		assert.Equal(t, tc.msg, he.Message, tc.name)
		assert.Equal(t, cause, he.Cause().Error(), tc.name)
		assert.NotContains(t, auth.ErrorTexts(err), mark, tc.name)
		logged()

		// the login
		assert.Equal(t, unavailable, idpCallback(t.Context(), t, service, newEmail()), tc.name)
		requireNobody(t, logins, tc.address, tc.name)
		var failed []string
		for _, line := range logged() {
			assert.NotContains(t, line, mark, tc.name)
			if strings.Contains(line, "reason=login_failed") {
				failed = append(failed, line)
			}
		}
		require.Len(t, failed, 1, tc.name)
		assert.Contains(t, failed[0], levelError, tc.name)
		assert.True(t, strings.HasSuffix(failed[0], ": "+cause+`"`), "%s: %s", tc.name, failed[0])
	}
}
