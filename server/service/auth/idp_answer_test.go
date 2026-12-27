package auth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/server/service/auth"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	userInfoUnavailable = "unable to get user info"
	userInfoUnread      = "unable to decode user info"
	emailsUnavailable   = "unable to get user emails"

	// noAnswerText is in the cause of a call that got no answer, and
	// noAnswerLine is the end of its line: the class and the names of the
	// types of the error
	noAnswerText = " did not answer: "
	noAnswerLine = `\/[a-z/]+ did not answer: [a-z ]+ \((\*?[A-Za-z0-9]+\.[A-Za-z0-9]+(: )?)+\)"$`

	// primaryAddress is the primary address of a GitHub account of a test
	// that has no usable one
	primaryAddress = "primary.address@example.org"

	// levelDebugLine marks a line of the log at DEBUG
	levelDebugLine = "level=D"
	// htmlContent is the content type of a page
	htmlContent = "text/html"
)

// libraryTexts are in the texts of the errors of the HTTP client, of the
// OAuth library and of the JSON decoder, which may quote what the other side
// sent: no log and no error of a call to an identity provider has them
var libraryTexts = []string{
	"oauth2:",
	"json:",
	"invalid character",
	"cannot unmarshal",
	"unexpected EOF",
	"read tcp",
}

// idpLeak has what an answer of an identity provider of a test carries that
// no log and no error may have: the data of a user, a token, and the code and
// the secret of the client of the login, which need escaping, in the forms
// that a body may have them in
type idpLeak struct {
	name    string
	address string
	avatar  string
	token   string
	// code is the code of the login, and secret the secret of the client
	code   string
	secret string
	// basic is the Basic authorization of the client
	basic string
	// the random parts of the code and of the secret, which every form of
	// them has
	codePart   string
	secretPart string
}

// newIdpLeak returns values of its own for a test whose client has the secret
func newIdpLeak(secret, secretPart string) *idpLeak {
	codePart := certutil.RandomString(20)
	return &idpLeak{
		name:       "Zebedee Quux " + certutil.RandomString(8),
		address:    "zebedee." + strings.ToLower(certutil.RandomString(12)) + "@leak.example",
		avatar:     "avatar-" + certutil.RandomString(12),
		token:      "gho_" + certutil.RandomString(36),
		code:       "4/0A b+c=&" + codePart,
		secret:     secret,
		basic:      base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(idpClientID) + ":" + url.QueryEscape(secret))),
		codePart:   codePart,
		secretPart: secretPart,
	}
}

// inJSON returns a text as a JSON encoder that escapes more than it must
// writes it
func inJSON(text string) string {
	return strings.NewReplacer("/", `\/`, "&", `\u0026`).Replace(text)
}

// fields returns the members of a JSON object with every value of the leak
func (l *idpLeak) fields() string {
	return `"login":"zebedee","name":"` + l.name + `","email":"` + l.address +
		`","avatar_url":"https:\/\/leak.example\/u\/` + l.avatar +
		`","token":"` + l.token +
		`","code":"` + inJSON(l.code) +
		`","code_in_a_query":"` + url.QueryEscape(l.code) +
		`","code_in_a_path":"` + url.PathEscape(l.code) +
		`","secret":"` + inJSON(l.secret) +
		`","secret_in_a_query":"` + url.QueryEscape(l.secret) +
		`","authorization":"Basic ` + l.basic +
		`","message":"\u0042ad credentials of ` + l.name + `"`
}

// object returns a JSON object with every value of the leak
func (l *idpLeak) object() string {
	return "{" + l.fields() + "}"
}

// page returns a page with every value of the leak
func (l *idpLeak) page() string {
	return "<html><body>" + l.object() + "</body></html>"
}

// values returns what no log and no error may have
func (l *idpLeak) values() []string {
	return []string{
		l.name, "Zebedee", l.address, "leak.example", l.avatar, l.token,
		l.code, inJSON(l.code), url.QueryEscape(l.code), url.PathEscape(l.code), l.codePart,
		l.secret, inJSON(l.secret), url.QueryEscape(l.secret), url.PathEscape(l.secret), l.secretPart,
		l.basic, "ad credentials", "avatar_url",
		hex.EncodeToString([]byte(l.codePart)),
	}
}

// requireNoLeak checks that a text has none of the values of the leak
func requireNoLeak(t *testing.T, l *idpLeak, text, name string) {
	t.Helper()
	for _, value := range l.values() {
		assert.NotContains(t, text, value, name)
	}
}

// idpBody returns a handler that answers the status, the content type and
// the body
func idpBody(code int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if contentType != "" {
			w.Header().Set(header.ContentType, contentType)
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// idpBodyCut returns a handler that sends the head of an answer and the body,
// which the head says is longer, and closes the connection
func idpBodyCut(contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
			contentType, len(body)+4096, body)
		_ = conn.Close()
	}
}

// answerError returns the answer of a login as the error of GetUserInfo has
// it, with its cause
func answerError(t *testing.T, err error) *httperror.Error {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	require.Error(t, he.Cause())
	return he
}

// Test_GetUserInfo_AnswerLimit checks the limit of the body of an answer of
// an identity provider for the user and for the addresses of a GitHub user: a
// body of the limit is the answer, one byte more is none (Unavailable, and
// nothing of it is parsed), a body that does not end is read to the limit and
// no further, one that comes too slowly ends at the time limit of the client,
// and a request that ends while the body is read is HTTP 408.
func Test_GetUserInfo_AnswerLimit(t *testing.T) {
	t.Parallel()
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)
	client := service.OAuthProvider().ClientForProvider(strings.ToLower(pb.IDP_Github.String())).Config()
	address := newEmail()
	token := &oauth2.Token{AccessToken: idpTokenPrefix + address}

	const limit = auth.MaxIdpAnswer
	userStart := `{"login":"limit","name":"Limit User","email":"` + address + `","pad":"`
	const userEnd = `"}`
	emailsStart := `[{"email":"` + address + `","primary":true,"verified":true},{"email":"`
	const emailsEnd = `","primary":false,"verified":false}]`
	longer := func(call, path string, code int) string {
		return fmt.Sprintf("%s endpoint %s answered HTTP %d, content type application/json, more than %d bytes: the body is longer than the limit",
			call, stub.srv.URL+path, code, limit)
	}

	tcs := []struct {
		name    string
		path    string
		handler http.HandlerFunc
		// msg is the message of the answer, and cause its cause; none for
		// an answer that is taken
		msg   string
		cause string
	}{
		{
			name:    "user_at_the_limit",
			path:    idpUserPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(userStart, userEnd, limit)),
		},
		{
			name:    "user_one_byte_more",
			path:    idpUserPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(userStart, userEnd, limit+1)),
			msg:     userInfoUnread,
			cause:   longer("user info", idpUserPath, http.StatusOK),
		},
		{
			// a text that would be the user if it were cut at the limit
			name:    "user_good_to_the_limit",
			path:    idpUserPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(userStart, userEnd, limit)+" "),
			msg:     userInfoUnread,
			cause:   longer("user info", idpUserPath, http.StatusOK),
		},
		{
			name:    "user_not_200_and_longer",
			path:    idpUserPath,
			handler: idpBody(http.StatusBadGateway, header.ApplicationJSON, auth.PaddedJSON(userStart, userEnd, limit+1)),
			msg:     userInfoUnread,
			cause:   longer("user info", idpUserPath, http.StatusBadGateway),
		},
		{
			// the read of the last bytes ends with an error: the answer is
			// longer than the limit all the same
			name: "user_one_byte_more_whose_read_fails",
			path: idpUserPath,
			handler: auth.GzipAnswer(http.StatusOK, header.ApplicationJSON,
				auth.WrongChecksumGzip(t, auth.PaddedJSON(userStart, userEnd, limit+1))),
			msg:   userInfoUnread,
			cause: longer("user info", idpUserPath, http.StatusOK),
		},
		{
			name:    "emails_at_the_limit",
			path:    idpEmailsPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(emailsStart, emailsEnd, limit)),
		},
		{
			name:    "emails_one_byte_more",
			path:    idpEmailsPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(emailsStart, emailsEnd, limit+1)),
			msg:     emailsUnavailable,
			cause:   longer("user emails", idpEmailsPath, http.StatusOK),
		},
		{
			name:    "emails_good_to_the_limit",
			path:    idpEmailsPath,
			handler: idpBody(http.StatusOK, header.ApplicationJSON, auth.PaddedJSON(emailsStart, emailsEnd, limit)+" "),
			msg:     emailsUnavailable,
			cause:   longer("user emails", idpEmailsPath, http.StatusOK),
		},
		{
			name: "emails_one_byte_more_whose_read_fails",
			path: idpEmailsPath,
			handler: auth.GzipAnswer(http.StatusOK, header.ApplicationJSON,
				auth.WrongChecksumGzip(t, auth.PaddedJSON(emailsStart, emailsEnd, limit+1))),
			msg:   emailsUnavailable,
			cause: longer("user emails", idpEmailsPath, http.StatusOK),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			stub.works()
			stub.answer(tc.path, tc.handler)
			ctx, cancel := context.WithTimeout(t.Context(), callTimeout)
			defer cancel()
			ui, _, err := service.GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
			if tc.msg == "" {
				require.NoError(t, err)
				assert.Equal(t, address, ui.Email)
				return
			}
			assert.Nil(t, ui)
			he := answerError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
			assert.Equal(t, codes.Unavailable, status.Code(err))
			assert.Equal(t, tc.msg, he.Message)
			assert.Equal(t, tc.cause, he.Cause().Error())
			assert.NoError(t, ctx.Err(), "the request is still there")
		})
	}

	endless := []struct {
		name  string
		path  string
		msg   string
		call  string
		start string
	}{
		{"user", idpUserPath, userInfoUnread, "user info", userStart},
		{"emails", idpEmailsPath, emailsUnavailable, "user emails", emailsStart},
	}
	for _, tc := range endless {
		// a body that does not end is read to the limit: the provider,
		// which would send much more, sees the client leave
		t.Run(tc.name+"_without_end", func(t *testing.T) {
			stub.works()
			body := &auth.EndlessBody{
				Start: tc.start,
				Limit: 64 * limit,
			}
			stub.answer(tc.path, body.ServeHTTP)
			ctx, cancel := context.WithTimeout(t.Context(), callTimeout)
			defer cancel()
			_, _, err := service.GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
			he := answerError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
			assert.Equal(t, tc.msg, he.Message)
			assert.Equal(t, longer(tc.call, tc.path, http.StatusOK), he.Cause().Error())
			assert.NoError(t, ctx.Err(), "the request is still there")
			require.Eventually(t, func() bool {
				_, active := body.Sent()
				return !active
			}, callTimeout, time.Millisecond)
			sent, _ := body.Sent()
			assert.Less(t, sent, int64(48*limit))
		})

		// a body that comes a byte at a time ends at the time limit of the
		// client
		t.Run(tc.name+"_too_slow", func(t *testing.T) {
			stub.works()
			slow := &auth.EndlessBody{
				Start: "[",
				Pause: time.Millisecond,
				Limit: limit,
			}
			stub.answer(tc.path, slow.ServeHTTP)
			ctx, cancel := context.WithTimeout(t.Context(), idpRequestLimit)
			defer cancel()
			_, _, err := service.WithIdpTimeout(idpShortLimit).GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
			he := answerError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
			assert.Equal(t, tc.msg, he.Message)
			cause := he.Cause().Error()
			assert.Contains(t, cause, tc.call+" endpoint "+stub.srv.URL+tc.path+" answered HTTP 200, content type application/json, ")
			assert.Contains(t, cause, " bytes: the body was not read: timed out (")
			assert.NoError(t, ctx.Err(), "the request is still there")
		})

		// the request ends while the body comes
		t.Run(tc.name+"_request_ended", func(t *testing.T) {
			stub.works()
			came := make(chan struct{}, 1)
			slow := &auth.EndlessBody{
				Start: "[",
				Pause: time.Millisecond,
				Limit: limit,
				Came:  came,
			}
			stub.answer(tc.path, slow.ServeHTTP)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				select {
				case <-came:
				case <-time.After(callTimeout):
				}
				cancel()
			}()
			_, _, err := service.GetUserInfo(ctx, pb.IDP_Github, client, nil, token)
			he := answerError(t, err)
			assert.Equal(t, http.StatusRequestTimeout, he.HTTPStatus)
			assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
			// the head of the answer may not have come when the request ends
			assert.Contains(t, []string{tc.msg, userInfoUnavailable}, he.Message)
			assert.Contains(t, he.Cause().Error(), "canceled (")
		})
	}
}

// Test_CallbackHandler_IdentityProviderAnswerLogged checks what the log and
// the error have of an answer of an identity provider that is not what was
// asked for, in each call of the callback and for each class of such an
// answer: where it came from and what kind of failure it is (the endpoint, the
// HTTP status, the media type, the size of the body, the class), on one line,
// and nothing that the provider sent. The bodies carry the data of a user, a
// token, and the code and the secret of the client in several encodings; no
// line at the most verbose level and no text of an error has any of them. It
// replaces the log formatter: not parallel.
func Test_CallbackHandler_IdentityProviderAnswerLogged(t *testing.T) {
	stub := newIdpStub(t)
	secretPart := certutil.RandomString(16)
	stub.secret = "s3cr/et +=&" + secretPart
	service := stub.service(t, stub.srv.URL+idpTokenPath)
	client := service.OAuthProvider().ClientForProvider(strings.ToLower(pb.IDP_Github.String())).Config()

	const limit = auth.MaxIdpAnswer
	refused := idpError(pb.OAuthErrorAccessDenied, exchangeRefused)
	unavailable := idpError(pb.OAuthErrorTemporarilyUnavailable, http.StatusText(http.StatusServiceUnavailable))
	unverified := idpError(pb.OAuthErrorAccessDenied, noVerifiedEmail)
	answeredAs := func(code int, mediaType string, size int, class string) string {
		return fmt.Sprintf("answered HTTP %d, content type %s, %d bytes: %s", code, mediaType, size, class)
	}
	const (
		notOK   = "the status is not 200"
		notJSON = "the body is not the JSON that was asked for (*json.SyntaxError)"
		tooLong = "more than 1048576 bytes: the body is longer than the limit"
	)

	type answerCase struct {
		name string
		path string
		// answer returns the handler of the path and what the line of the
		// failure says after the endpoint
		answer func(l *idpLeak) (http.HandlerFunc, []string)
		// exp is what the redirect URI gets, and level the level of the line
		exp   url.Values
		level string
		// msg is the message of the error of GetUserInfo, for its calls
		msg string
	}
	tcs := []answerCase{
		// the exchange of the code
		{
			name: "token_refused",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `{"error":"invalid_grant","error_description":"` + l.name + ` ` + inJSON(l.code) + `",` + l.fields() + `}`
				return idpBody(http.StatusBadRequest, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusBadRequest, header.ApplicationJSON, len(body), "OAuth error invalid_grant")}
			},
			exp:   refused,
			level: levelWarning,
		},
		{
			name: "token_refused_with_the_code_as_the_error",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `{"error":"` + inJSON(l.code) + `","error_description":"` + l.name + `"}`
				return idpBody(http.StatusBadRequest, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusBadRequest, header.ApplicationJSON, len(body), "OAuth error [other]")}
			},
			exp:   refused,
			level: levelWarning,
		},
		{
			// a short token of letters and digits may be a value of the
			// request in an encoding: the log names the codes it knows
			name: "token_refused_with_the_code_in_hex_as_the_error",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `{"error":"` + hex.EncodeToString([]byte(l.codePart)) + `"}`
				return idpBody(http.StatusBadRequest, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusBadRequest, header.ApplicationJSON, len(body), "OAuth error [other]")}
			},
			exp:   refused,
			level: levelWarning,
		},
		{
			name: "token_not_200",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.page()
				return idpBody(http.StatusBadGateway, htmlContent, body),
					[]string{answeredAs(http.StatusBadGateway, htmlContent, len(body), "no OAuth error")}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_media_type_of_the_provider",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.object()
				return idpBody(http.StatusBadGateway, "application/"+strings.ToLower(l.codePart)+"+json", body),
					[]string{answeredAs(http.StatusBadGateway, "[other]", len(body), "no OAuth error")}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_not_a_token",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return idpBody(http.StatusOK, htmlContent, l.page()),
					[]string{"did not answer: the body is no token (*errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			// the decoder of the library has the value in its error
			name: "token_time_is_no_number",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `{"access_token":"` + l.token + `","token_type":"bearer","expires_in":"` + inJSON(l.code) + ` ` + l.name + `"}`
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{"did not answer: the body is no token (*errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_without_access_token",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return idpBody(http.StatusOK, header.ApplicationJSON, l.object()),
					[]string{"did not answer: the token has no access token (*errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_body_cut",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return idpBodyCut(header.ApplicationJSON, l.object()),
					[]string{"did not answer: connection closed (*url.Error: *errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_content_coding",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return func(w http.ResponseWriter, r *http.Request) {
						_ = r.ParseForm()
						w.Header().Set(header.ContentType, header.ApplicationJSON)
						w.Header().Set("Content-Encoding", "gzip")
						_, _ = io.WriteString(w, l.object())
					},
					[]string{"did not answer: the content coding of the body is not valid (*url.Error: *errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
		},
		{
			name: "token_longer_than_the_limit",
			path: idpTokenPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := auth.PaddedJSON(`{`+l.fields()+`,"access_token":"`+l.token+`","pad":"`, `"}`, limit+1)
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{"answered HTTP 200, content type application/json, " + tooLong}
			},
			exp:   unavailable,
			level: levelError,
		},

		// the user
		{
			name: "user_not_200",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.object()
				return idpBody(http.StatusUnauthorized, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusUnauthorized, header.ApplicationJSON, len(body), notOK)}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnavailable,
		},
		{
			name: "user_not_json",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.page()
				return idpBody(http.StatusOK, htmlContent, body),
					[]string{answeredAs(http.StatusOK, htmlContent, len(body), notJSON)}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnread,
		},
		{
			name: "user_another_json",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := "[" + l.object() + "]"
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusOK, header.ApplicationJSON, len(body),
						"the body is not the JSON that was asked for (*json.UnmarshalTypeError)")}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnread,
		},
		{
			name: "user_longer_than_the_limit",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := auth.PaddedJSON("{"+l.fields()+`,"pad":"`, `"}`, limit+1)
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{"answered HTTP 200, content type application/json, " + tooLong}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnread,
		},
		{
			name: "user_body_cut",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return idpBodyCut(header.ApplicationJSON, l.object()),
					[]string{
						"answered HTTP 200, content type application/json, ",
						" bytes: the body was not read: connection closed (*errors.errorString)",
					}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnread,
		},
		{
			name: "user_no_content_type",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return func(w http.ResponseWriter, _ *http.Request) {
						w.Header()[header.ContentType] = nil
						w.WriteHeader(http.StatusNoContent)
					},
					[]string{answeredAs(http.StatusNoContent, "none", 0, notOK)}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnavailable,
		},

		{
			name: "user_no_answer",
			path: idpUserPath,
			answer: func(*idpLeak) (http.HandlerFunc, []string) {
				return idpHangUp, []string{"did not answer: connection closed (*url.Error: "}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnavailable,
		},
		{
			// the error of the HTTP client names the last URL, which is one
			// of the provider
			name: "user_redirects_without_end",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				moved := idpUserPath + "?" + url.Values{
					"name": {l.name},
					"code": {l.code},
				}.Encode()
				return func(w http.ResponseWriter, r *http.Request) {
						http.Redirect(w, r, moved, http.StatusFound)
					},
					[]string{"did not answer: failed (*url.Error: *errors.errorString)"}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnavailable,
		},

		{
			name: "user_content_coding",
			path: idpUserPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set(header.ContentType, header.ApplicationJSON)
						w.Header().Set("Content-Encoding", "gzip")
						_, _ = io.WriteString(w, l.object())
					},
					[]string{answeredAs(http.StatusOK, header.ApplicationJSON, 0,
						"the body was not read: the content coding of the body is not valid (*errors.errorString)")}
			},
			exp:   unavailable,
			level: levelError,
			msg:   userInfoUnread,
		},

		// the addresses of a GitHub user
		{
			name: "emails_no_answer",
			path: idpEmailsPath,
			answer: func(*idpLeak) (http.HandlerFunc, []string) {
				return idpHangUp, []string{"did not answer: connection closed (*url.Error: "}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			name: "emails_not_200",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.object()
				return idpBody(http.StatusForbidden, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusForbidden, header.ApplicationJSON, len(body), notOK)}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			name: "emails_not_json",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.page()
				return idpBody(http.StatusOK, htmlContent, body),
					[]string{answeredAs(http.StatusOK, htmlContent, len(body), notJSON)}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			name: "emails_another_json",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := l.object()
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{answeredAs(http.StatusOK, header.ApplicationJSON, len(body),
						"the body is not the JSON that was asked for (*json.UnmarshalTypeError)")}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			name: "emails_longer_than_the_limit",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := auth.PaddedJSON(`[{`+l.fields()+`,"primary":true,"verified":true,"pad":"`, `"}]`, limit+1)
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{"answered HTTP 200, content type application/json, " + tooLong}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			name: "emails_body_cut",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				return idpBodyCut(header.ApplicationJSON, "["+l.object()),
					[]string{
						"answered HTTP 200, content type application/json, ",
						" bytes: the body was not read: connection closed (*errors.errorString)",
					}
			},
			exp:   unavailable,
			level: levelError,
			msg:   emailsUnavailable,
		},
		{
			// GitHub answered: no address of the user is usable. The line
			// is the one of getGithubEmail, and the user is told. The primary
			// address is in the line when it is an address
			name: "emails_no_usable_address",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `[{"email":"` + primaryAddress + `","primary":true,"verified":false,"more":{` + l.fields() +
					`}},{"email":"1+` + l.codePart + `@users.noreply.github.com","primary":false,"verified":true}]`
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{
						"reason=no_usable_github_email",
						answeredAs(http.StatusOK, header.ApplicationJSON, len(body), "no usable address"),
						"primary=" + primaryAddress + " ",
						"count=2",
					}
			},
			exp:   unverified,
			level: levelWarning,
		},
		{
			// and it is not when it is any other text
			name: "emails_no_usable_address_and_no_address",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `[{"email":"` + l.name + ` <` + l.address + `>","primary":true,"verified":false}]`
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{
						"reason=no_usable_github_email",
						answeredAs(http.StatusOK, header.ApplicationJSON, len(body), "no usable address"),
						`primary="[other]" `,
						"count=1",
					}
			},
			exp:   unverified,
			level: levelWarning,
		},
		{
			name: "emails_no_usable_address_long",
			path: idpEmailsPath,
			answer: func(l *idpLeak) (http.HandlerFunc, []string) {
				body := `[{"email":"` + strings.Repeat("a", 200) + `.` + l.address + `","primary":true,"verified":false}]`
				return idpBody(http.StatusOK, header.ApplicationJSON, body),
					[]string{
						"reason=no_usable_github_email",
						`primary="[other]" `,
						"count=1",
					}
			},
			exp:   unverified,
			level: levelWarning,
		},
	}

	calls := map[string]string{
		idpTokenPath:  "token",
		idpUserPath:   "user info",
		idpEmailsPath: "user emails",
	}
	logEverything(t)
	capture := captureLog(t)
	// logged returns the lines of the log since the ones before
	seen := 0
	logged := func() []string {
		all := capture.lines("level=")
		lines := all[seen:]
		seen = len(all)
		return lines
	}
	for _, tc := range tcs {
		leak := newIdpLeak(stub.secret, secretPart)
		handler, says := tc.answer(leak)
		stub.works()
		// the user of the stub, when the path of the case is another one,
		// has the values of the leak too
		stub.answer(idpUserPath, idpBody(http.StatusOK, header.ApplicationJSON,
			`{"login":"zebedee","name":"`+leak.name+`","email":null,"avatar_url":"https:\/\/leak.example\/u\/`+leak.avatar+`"}`))
		stub.answer(tc.path, handler)
		endpoint := calls[tc.path] + " endpoint " + stub.srv.URL + tc.path + " "
		logged()

		if tc.path != idpTokenPath {
			// the call itself: no text of its error has a part of the answer
			token := &oauth2.Token{AccessToken: leak.token}
			ui, _, err := service.GetUserInfo(t.Context(), pb.IDP_Github, client, nil, token)
			assert.Nil(t, ui, tc.name)
			require.Error(t, err, tc.name)
			texts := auth.ErrorTexts(err)
			requireNoLeak(t, leak, texts, tc.name)
			for _, text := range libraryTexts {
				assert.NotContains(t, texts, text, tc.name)
			}
			if tc.msg != "" {
				he := answerError(t, err)
				assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus, tc.name)
				assert.Equal(t, tc.msg, he.Message, tc.name)
				for _, text := range says {
					assert.Contains(t, he.Cause().Error(), endpoint, tc.name)
					assert.Contains(t, he.Cause().Error(), text, tc.name)
				}
			}
			logged()
		}

		// the login: what its client is told, and the log of it
		assert.Equal(t, tc.exp, idpCallback(t.Context(), t, service, leak.code), tc.name)
		lines := logged()
		requireNoLeak(t, leak, strings.Join(lines, "\n"), tc.name)
		var failed []string
		for _, line := range lines {
			if strings.Contains(line, tc.level) && strings.Contains(line, endpoint) {
				failed = append(failed, line)
			}
		}
		require.Len(t, failed, 1, "%s: %v", tc.name, lines)
		for _, text := range says {
			assert.Contains(t, failed[0], text, tc.name)
		}
		// the class is the end of the cause, with the names of the types
		// of an error: no text of an error follows it
		switch {
		case strings.Contains(failed[0], noAnswerText):
			assert.Regexp(t, noAnswerLine, failed[0], tc.name)
		case strings.Contains(failed[0], "reason=login_failed"):
			assert.True(t, strings.HasSuffix(failed[0], says[len(says)-1]+`"`), "%s: %s", tc.name, failed[0])
		}
		for _, line := range lines {
			for _, text := range libraryTexts {
				assert.NotContains(t, line, text, tc.name)
			}
		}
		if tc.level == levelError {
			// one error, and it is the one of what answers the request
			var errs []string
			for _, line := range lines {
				if strings.Contains(line, levelError) && strings.Contains(line, "pkg=auth ") {
					errs = append(errs, line)
				}
			}
			assert.Len(t, errs, 1, "%s: %v", tc.name, errs)
			assert.Contains(t, failed[0], "reason=login_failed", tc.name)
		}
		if tc.path == idpEmailsPath {
			// the user was taken: the line of it has its shape and no claim
			var taken []string
			for _, line := range lines {
				if strings.Contains(line, "reason=userinfo") {
					taken = append(taken, line)
				}
			}
			require.Len(t, taken, 1, tc.name)
			assert.Contains(t, taken[0], levelDebugLine, tc.name)
			assert.Contains(t, taken[0], "user info endpoint "+stub.srv.URL+idpUserPath+" answered HTTP 200, content type application/json, ", tc.name)
			assert.Contains(t, taken[0], "claims=4", tc.name)
		}
	}
}

// Test_CallbackHandler_EndpointLogged checks the endpoints that the log and
// the errors of the calls to an identity provider name, with a client whose
// token endpoint and user info URL have a user, a password, a query and a
// fragment in the configuration: the scheme, the host and the path, and
// nothing else of the URL, in every line at the most verbose level. It
// replaces the log formatter: not parallel.
func Test_CallbackHandler_EndpointLogged(t *testing.T) {
	stub := newIdpStub(t)
	password := "pw-" + certutil.RandomString(16)
	key := "key-" + certutil.RandomString(16)
	fragment := "frag-" + certutil.RandomString(16)
	const user = "idp-user-of-the-url"
	configured := func(path string) string {
		return strings.Replace(stub.srv.URL, "http://", "http://"+user+":"+password+"@", 1) + path + "?key=" + key + "#" + fragment
	}
	service := stub.serviceAt(t, configured(idpTokenPath), configured(idpUserPath))
	unavailable := idpError(pb.OAuthErrorTemporarilyUnavailable, http.StatusText(http.StatusServiceUnavailable))

	logEverything(t)
	capture := captureLog(t)
	seen := 0
	// logged returns the lines since the ones before, none of which has a
	// part of a URL that is not for the log
	logged := func(name string) []string {
		t.Helper()
		all := capture.lines("level=")
		lines := all[seen:]
		seen = len(all)
		for _, line := range lines {
			for _, secret := range []string{password, key, fragment, user} {
				assert.NotContains(t, line, secret, name)
			}
		}
		return lines
	}
	requireLine := func(name string, lines []string, text string) {
		t.Helper()
		for _, line := range lines {
			if strings.Contains(line, text) {
				return
			}
		}
		assert.Fail(t, "no line with the endpoint", "%s: %q in %v", name, text, lines)
	}

	tcs := []struct {
		name    string
		path    string
		handler http.HandlerFunc
		exp     url.Values
		// says is in a line of the login
		says string
	}{
		{
			"token_refused", idpTokenPath, idpAnswer(http.StatusBadRequest, `{"error":"invalid_grant"}`),
			idpError(pb.OAuthErrorAccessDenied, exchangeRefused),
			"token endpoint " + stub.srv.URL + idpTokenPath + " answered HTTP 400, ",
		},
		{
			"token_no_answer", idpTokenPath, idpHangUp,
			unavailable,
			"token endpoint " + stub.srv.URL + idpTokenPath + " did not answer: ",
		},
		{
			"token_longer_than_the_limit", idpTokenPath, idpBody(http.StatusOK, header.ApplicationJSON, strings.Repeat(" ", auth.MaxIdpAnswer+1)),
			unavailable,
			"token endpoint " + stub.srv.URL + idpTokenPath + " answered HTTP 200, content type application/json, more than ",
		},
		{
			"user_not_200", idpUserPath, idpAnswer(http.StatusUnauthorized, `{}`),
			unavailable,
			"user info endpoint " + stub.srv.URL + idpUserPath + " answered HTTP 401, ",
		},
		{
			"user_no_answer", idpUserPath, idpHangUp,
			unavailable,
			"user info endpoint " + stub.srv.URL + idpUserPath + " did not answer: ",
		},
		{
			"emails_not_200", idpEmailsPath, idpAnswer(http.StatusInternalServerError, `{}`),
			unavailable,
			"user emails endpoint " + stub.srv.URL + idpEmailsPath + " answered HTTP 500, ",
		},
	}
	for _, tc := range tcs {
		stub.works()
		stub.answer(tc.path, tc.handler)
		logged(tc.name)
		assert.Equal(t, tc.exp, idpCallback(t.Context(), t, service, newEmail()), tc.name)
		lines := logged(tc.name)
		requireLine(tc.name, lines, tc.says)
		if tc.path == idpEmailsPath {
			// the user was taken
			requireLine(tc.name, lines, "user info endpoint "+stub.srv.URL+idpUserPath+" answered HTTP 200, ")
		}
	}

	// a login that works
	stub.works()
	email := newEmail()
	deleteUserOnCleanup(t, email)
	res := idpCallback(t.Context(), t, service, email)
	assert.NotEmpty(t, res.Get(pb.OAuthResponseTypeToken), res.Get(pb.OAuthParamErrorDescription))
	requireLine("works", logged("works"), "user info endpoint "+stub.srv.URL+idpUserPath+" answered HTTP 200, ")

	// a user info URL of the configuration that is no URL: the error of the
	// parser has it whole, and the cause has none of it
	notURL := &oauth2client.ClientConfig{
		ProviderID:  strings.ToLower(pb.IDP_Github.String()),
		UserinfoURL: "http://" + user + ":" + password + "@[::1/user?key=" + key,
	}
	_, _, err := service.GetUserInfo(t.Context(), pb.IDP_Github, notURL, nil, &oauth2.Token{AccessToken: "at"})
	he := answerError(t, err)
	assert.Equal(t, http.StatusInternalServerError, he.HTTPStatus)
	assert.Equal(t, "user info endpoint [other] is not a URL (*url.Error: *errors.errorString)", he.Cause().Error())
	texts := auth.ErrorTexts(err)
	for _, secret := range []string{password, key, user} {
		assert.NotContains(t, texts, secret)
	}
	logged("no_url")
}

// lockedBuffer is a writer of a test that goroutines share
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write adds to the buffer
func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns what was written
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Test_CallbackHandler_StandardLog checks that nothing of an answer of an
// identity provider gets to the standard logger of the process, which
// net/http writes to, outside the log of the service: a provider that sends
// more than the Content-Length of its answer says, for each of the three
// calls of a login. The login is the same as without what follows the
// answers. It replaces the output of the standard logger: not parallel.
func Test_CallbackHandler_StandardLog(t *testing.T) {
	stub := newIdpStub(t)
	service := stub.service(t, stub.srv.URL+idpTokenPath)

	captured := &lockedBuffer{}
	prev := log.Writer()
	log.SetOutput(captured)
	t.Cleanup(func() { log.SetOutput(prev) })

	after := "after the end of the answer " + certutil.RandomString(24)
	closed := make(chan string, 8)
	// trailing answers the body with its length, and more after it; it
	// tells when the client has closed the connection, which is after
	// net/http read what was sent
	trailing := func(name string, body func(r *http.Request) string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			answer := body(r)
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s%s",
				len(answer), answer, after)
			_ = conn.SetReadDeadline(time.Now().Add(callTimeout))
			_, _ = io.Copy(io.Discard, conn)
			closed <- name
		}
	}
	stub.answer(idpTokenPath, trailing("token", func(r *http.Request) string {
		return `{"access_token":"` + idpTokenPrefix + r.FormValue("code") + `","token_type":"bearer","expires_in":3600}`
	}))
	stub.answer(idpUserPath, trailing("user", func(*http.Request) string {
		return `{"id":35234523453,"login":"github-user","email":null,"name":"Idp User"}`
	}))
	stub.answer(idpEmailsPath, trailing("emails", func(r *http.Request) string {
		return `[{"email":"` + idpEmail(r) + `","primary":true,"verified":true}]`
	}))

	email := newEmail()
	deleteUserOnCleanup(t, email)
	res := idpCallback(t.Context(), t, service, email)
	assert.NotEmpty(t, res.Get(pb.OAuthResponseTypeToken), res.Get(pb.OAuthParamErrorDescription))
	requireUser(t, email)

	var calls []string
	for range 3 {
		select {
		case name := <-closed:
			calls = append(calls, name)
		case <-time.After(callTimeout):
			require.Fail(t, "a connection is still open", "closed: %v", calls)
		}
	}
	assert.ElementsMatch(t, []string{"token", "user", "emails"}, calls)
	text := captured.String()
	assert.NotContains(t, text, after)
	assert.NotContains(t, text, "Unsolicited response")
	assert.NotContains(t, text, email)
}
