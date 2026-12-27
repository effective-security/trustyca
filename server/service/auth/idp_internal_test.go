package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// formContent is the content type of an answer of a token endpoint that
	// is a query string
	formContent = "application/x-www-form-urlencoded"
	// idpWait bounds what a test of an identity provider waits for
	idpWait = 30 * time.Second
	// shortLimit is the time limit of a client of a test whose token endpoint
	// does not answer, and requestLimit the deadline of the request of that
	// test, which is not reached when the client has its limit
	shortLimit   = 50 * time.Millisecond
	requestLimit = 100 * shortLimit
)

// exchangeClientOf returns the client of the exchanges of a test, which ends a
// call after limit and takes no proxy from the environment
func exchangeClientOf(t *testing.T, limit time.Duration) *http.Client {
	t.Helper()
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Timeout:   limit,
		Transport: transport,
	}
}

// tokenEndpoint is the token endpoint of a test: it answers what the test
// sets, and keeps the requests it got
type tokenEndpoint struct {
	srv *httptest.Server

	mu      sync.Mutex
	handler http.HandlerFunc
	codes   []string
}

// newTokenEndpoint starts a token endpoint on the loopback address, closed
// when the test ends
func newTokenEndpoint(t *testing.T) *tokenEndpoint {
	t.Helper()
	e := &tokenEndpoint{}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := r.FormValue("code")
		e.mu.Lock()
		e.codes = append(e.codes, code)
		handler := e.handler
		e.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// requests returns the number of requests that the endpoint got, the one that
// asks included
func (e *tokenEndpoint) requests() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.codes)
}

// answer sets what the endpoint answers from now on
func (e *tokenEndpoint) answer(handler http.HandlerFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handler = handler
}

// config returns the client of the endpoint, with a secret of its own
func (e *tokenEndpoint) config() *oauth2.Config {
	return &oauth2.Config{
		ClientID:     "idp-client",
		ClientSecret: "client-secret-" + certutil.RandomString(16),
		RedirectURL:  "https://localhost:38989/callback",
		Endpoint: oauth2.Endpoint{
			TokenURL: e.srv.URL + "/token",
		},
	}
}

// answered returns a handler that answers the status, the content type and
// the body
func answered(code int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(header.ContentType, contentType)
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// hungUp is a handler that closes the connection after it wrote head, which
// is nothing, or the start of an answer that promises more
func hungUp(head string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, head)
		_ = conn.Close()
	}
}

// requireAnswer checks the answer of a login: its HTTP status, gRPC code and
// message, and that no text of it or of its cause, which is logged, has one
// of the secrets
func requireAnswer(t *testing.T, err error, httpStatus int, rpc codes.Code, msg string, secrets ...string) *httperror.Error {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, httpStatus, he.HTTPStatus, "%v: %v", he, he.Cause())
	assert.Equal(t, rpc, status.Code(err))
	assert.Equal(t, msg, he.Message)
	require.Error(t, he.Cause())
	texts := ErrorTexts(err)
	for _, secret := range secrets {
		assert.NotContains(t, texts, secret)
	}
	return he
}

// Test_exchangeCode checks the answer of a login by what its token endpoint
// answers to the exchange of the code: only an answer that carries an OAuth
// error refuses the login. An endpoint that fails, answers something else or
// does not answer is unavailable. No cause has the code, the secret of the
// client or the body of the answer.
func Test_exchangeCode(t *testing.T) {
	t.Parallel()
	endpoint := newTokenEndpoint(t)
	conf := endpoint.config()
	client := exchangeClientOf(t, idpWait)
	// leaked stands for what a body may have that no log should
	leaked := "leaked-" + certutil.RandomString(16)
	page := "<html><body>" + leaked + "</body></html>"
	jsonError := func(code string) string {
		return `{"error":"` + code + `","error_description":"try later","access_token":"` + leaked + `"}`
	}

	const (
		refused     = http.StatusForbidden
		unavailable = http.StatusServiceUnavailable
	)
	tcs := []struct {
		name    string
		handler http.HandlerFunc
		exp     int
	}{
		// the answers of RFC 6749 section 5.2
		{"invalid_grant", answered(http.StatusBadRequest, header.ApplicationJSON, `{"error":"invalid_grant","error_description":"Bad Request"}`), refused},
		{"invalid_grant_form", answered(http.StatusBadRequest, formContent, "error=invalid_grant&error_description=expired"), refused},
		{"invalid_request", answered(http.StatusBadRequest, header.ApplicationJSON, `{"error":"invalid_request"}`), refused},
		{"invalid_client", answered(http.StatusUnauthorized, header.ApplicationJSON, `{"error":"invalid_client"}`), refused},
		{"unauthorized_client", answered(http.StatusBadRequest, header.ApplicationJSON, `{"error":"unauthorized_client"}`), refused},
		{"access_denied", answered(http.StatusForbidden, header.ApplicationJSON, `{"error":"access_denied"}`), refused},
		// an error with HTTP 200 and a code that the RFC does not have
		{"error_with_http_200", answered(http.StatusOK, header.ApplicationJSON, `{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired.","error_uri":"https://idp.test/errors"}`), refused},
		{"error_with_http_200_form", answered(http.StatusOK, formContent, "error=bad_verification_code&error_description=The+code+passed+is+incorrect+or+expired."), refused},

		// a failure of the provider, whatever its body says
		{"http_500", answered(http.StatusInternalServerError, header.TextPlain, leaked), unavailable},
		{"http_500_invalid_grant", answered(http.StatusInternalServerError, header.ApplicationJSON, jsonError("invalid_grant")), unavailable},
		{"http_502_page", answered(http.StatusBadGateway, "text/html", page), unavailable},
		{"http_503_error", answered(http.StatusServiceUnavailable, header.ApplicationJSON, jsonError(pb.OAuthErrorTemporarilyUnavailable)), unavailable},
		{"http_504", answered(http.StatusGatewayTimeout, header.TextPlain, ""), unavailable},
		{"http_429", answered(http.StatusTooManyRequests, header.ApplicationJSON, jsonError("slow_down")), unavailable},
		{"http_408", answered(http.StatusRequestTimeout, header.ApplicationJSON, jsonError("invalid_grant")), unavailable},
		{"server_error_code", answered(http.StatusBadRequest, header.ApplicationJSON, jsonError(pb.OAuthErrorServerError)), unavailable},
		{"temporarily_unavailable_code", answered(http.StatusOK, header.ApplicationJSON, jsonError(pb.OAuthErrorTemporarilyUnavailable)), unavailable},

		// an answer that is no OAuth error and no token
		{"http_400_page", answered(http.StatusBadRequest, "text/html", page), unavailable},
		{"http_403_page", answered(http.StatusForbidden, "text/html", page), unavailable},
		{"http_404", answered(http.StatusNotFound, header.TextPlain, "404 page not found"), unavailable},
		{"http_400_other_json", answered(http.StatusBadRequest, header.ApplicationJSON, `{"message":"`+leaked+`"}`), unavailable},
		{"not_json", answered(http.StatusOK, header.ApplicationJSON, page), unavailable},
		{"not_a_form", answered(http.StatusOK, formContent, "%zz="+leaked), unavailable},
		{"no_access_token", answered(http.StatusOK, header.ApplicationJSON, `{"token_type":"bearer","id_token":"`+leaked+`"}`), unavailable},
		{"token_past_its_time", answered(http.StatusOK, header.ApplicationJSON, `{"access_token":"`+leaked+`","token_type":"bearer","expires_in":-60}`), unavailable},

		// no answer
		{"connection_closed", hungUp(""), unavailable},
		{"body_cut", hungUp("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{\"access_token\":\"" + leaked), unavailable},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			endpoint.answer(tc.handler)
			code := "code-" + certutil.RandomString(16)

			token, err := exchangeCode(t.Context(), client, conf, code)
			assert.Nil(t, token)
			if tc.exp == refused {
				requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, code, conf.ClientSecret, leaked)
				return
			}
			he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret, leaked)
			assert.Contains(t, he.Cause().Error(), conf.Endpoint.TokenURL)
		})
	}

	t.Run("token", func(t *testing.T) {
		endpoint.answer(answered(http.StatusOK, header.ApplicationJSON, `{"access_token":"at","token_type":"bearer","expires_in":3600}`))
		token, err := exchangeCode(t.Context(), client, conf, "a-code")
		require.NoError(t, err)
		assert.Equal(t, "at", token.AccessToken)
	})

	t.Run("no_listener", func(t *testing.T) {
		down := *conf
		down.Endpoint.TokenURL = "http://" + testutils.ClosedAddr(t) + "/token"
		code := "code-" + certutil.RandomString(16)
		token, err := exchangeCode(t.Context(), client, &down, code)
		assert.Nil(t, token)
		he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret)
		assert.Equal(t,
			"token endpoint "+down.Endpoint.TokenURL+" did not answer: connection refused (*url.Error: *net.OpError: *os.SyscallError: syscall.Errno)",
			he.Cause().Error())
	})

	// a provider that repeats the secrets of the request in the description
	// of its error: the cause has the error code and no description
	t.Run("answer_with_secrets", func(t *testing.T) {
		code := "code-" + certutil.RandomString(16)
		body := "error=invalid_grant&error_description=code " + code + " of " + conf.ClientSecret
		endpoint.answer(answered(http.StatusBadRequest, formContent, body))
		_, err := exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, code, conf.ClientSecret, " of ")
		assert.Equal(t,
			fmt.Sprintf("token endpoint %s answered HTTP 400, content type %s, %d bytes: OAuth error invalid_grant",
				conf.Endpoint.TokenURL, formContent, len(body)),
			he.Cause().Error())
	})
}

// slowEndpoint returns a token endpoint that answers nothing until its
// request ends or the test does, and a channel that says that a request came
func slowEndpoint(t *testing.T) (*tokenEndpoint, <-chan struct{}) {
	t.Helper()
	endpoint := newTokenEndpoint(t)
	release := make(chan struct{})
	// registered after the one that closes the server, so it runs before it
	t.Cleanup(func() { close(release) })
	came := make(chan struct{}, 8)
	endpoint.answer(func(_ http.ResponseWriter, r *http.Request) {
		// never held by a test that does not read it
		select {
		case came <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	return endpoint, came
}

// Test_exchangeCode_Slow checks the exchange with a token endpoint that does
// not answer in time: unavailable while the request is there, though the
// error of the client is a deadline that passed, and HTTP 408 when the request
// itself ended
func Test_exchangeCode_Slow(t *testing.T) {
	t.Parallel()
	endpoint, came := slowEndpoint(t)
	conf := endpoint.config()
	client := exchangeClientOf(t, idpWait)
	const code = "the-code-of-the-login"

	// the exchange ends at the time limit of the client it is given, long
	// before the request does
	t.Run("client_timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), requestLimit)
		defer cancel()
		token, err := exchangeCode(ctx, exchangeClientOf(t, shortLimit), conf, code)
		assert.Nil(t, token)
		he := requireAnswer(t, err,
			http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret)
		assert.Contains(t, he.Cause().Error(), "did not answer: "+callTimedOut+" (*url.Error: ")
		assert.NoError(t, ctx.Err(), "the request is still there")
	})

	t.Run("request_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		for len(came) > 0 {
			<-came
		}
		go func() {
			select {
			case <-came:
			case <-time.After(idpWait):
			}
			cancel()
		}()
		token, err := exchangeCode(ctx, client, conf, code)
		assert.Nil(t, token)
		requireAnswer(t, err, http.StatusRequestTimeout, codes.DeadlineExceeded, exchangeUnavailable, code, conf.ClientSecret)
	})

	t.Run("request_deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), shortLimit)
		defer cancel()
		token, err := exchangeCode(ctx, client, conf, code)
		assert.Nil(t, token)
		requireAnswer(t, err, http.StatusRequestTimeout, codes.DeadlineExceeded, exchangeUnavailable, code, conf.ClientSecret)
	})

	t.Run("request_ended_before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		token, err := exchangeCode(ctx, client, conf, code)
		assert.Nil(t, token)
		requireAnswer(t, err, http.StatusRequestTimeout, codes.DeadlineExceeded, exchangeUnavailable, code, conf.ClientSecret)
	})
}

// headCounter is a transport that calls reached once the head of its answer
// number at has come, before the client gets it: the body of that answer is
// read after reached returns
type headCounter struct {
	base    http.RoundTripper
	at      int
	reached func()

	mu    sync.Mutex
	heads int
}

func (c *headCounter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.heads++
	heads := c.heads
	c.mu.Unlock()
	if heads == c.at {
		c.reached()
	}
	return resp, nil
}

// Test_exchangeCode_BodyNotRead checks the exchange whose request ends while
// the body of an answer of the token endpoint is read, for each of the two
// requests that the library sends: the request ended, HTTP 408, and the body
// is read by the client of the exchange, whose error keeps its type.
func Test_exchangeCode_BodyNotRead(t *testing.T) {
	t.Parallel()
	const code = "the-code-of-the-login"
	tcs := []struct {
		name string
		// last is the request whose body does not come
		last int
		// cause is in the cause of the answer
		cause string
	}{
		// the library sends the second request, which fails with the error
		// of the context
		{"first_request", 1, "did not answer: " + callCanceled + " (*url.Error: "},
		// the first request is refused, and the second one fails as the
		// first one does above
		{"second_request", 2, "did not answer: " + callCanceled + " (*url.Error: "},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			endpoint := newTokenEndpoint(t)
			release := make(chan struct{})
			// registered after the one that closes the server, so it runs
			// before it
			t.Cleanup(func() { close(release) })
			endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
				if endpoint.requests() < tc.last {
					answered(http.StatusUnauthorized, header.ApplicationJSON, `{"error":"invalid_client"}`)(w, r)
					return
				}
				// the head of a token, and no body
				w.Header().Set(header.ContentType, header.ApplicationJSON)
				w.WriteHeader(http.StatusOK)
				_ = http.NewResponseController(w).Flush()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			})
			conf := endpoint.config()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := exchangeClientOf(t, idpWait)
			client.Transport = &headCounter{
				base:    client.Transport,
				at:      tc.last,
				reached: cancel,
			}
			token, err := exchangeCode(ctx, client, conf, code)
			assert.Nil(t, token)
			he := requireAnswer(t, err,
				http.StatusRequestTimeout, codes.DeadlineExceeded, exchangeUnavailable, code, conf.ClientSecret)
			assert.Contains(t, he.Cause().Error(), tc.cause)
			assert.Equal(t, tc.last, endpoint.requests())
		})
	}
}

// Test_exchangeCode_AnswerLimit checks the limit of the body of an answer of
// a token endpoint: a body of the limit is the answer, a token or a refusal,
// and one byte more is none (Unavailable), also when what the library would
// have read of it is a token or a refusal; a body that does not end is read
// to the limit and no further, one that comes too slowly ends at the time
// limit of the client, and a request that ends while the body comes is HTTP
// 408.
func Test_exchangeCode_AnswerLimit(t *testing.T) {
	t.Parallel()
	endpoint := newTokenEndpoint(t)
	conf := endpoint.config()
	client := exchangeClientOf(t, idpWait)
	const (
		code       = "the-code-of-the-login"
		limit      = maxIdpAnswer
		tokenStart = `{"access_token":"at","token_type":"bearer","pad":"`
		errorStart = `{"error":"invalid_grant","pad":"`
		padEnd     = `"}`
	)
	longer := func(httpStatus int) string {
		return fmt.Sprintf("token endpoint %s answered HTTP %d, content type %s, more than %d bytes: %s",
			conf.Endpoint.TokenURL, httpStatus, header.ApplicationJSON, limit, answerTooLong)
	}

	t.Run("token_at_the_limit", func(t *testing.T) {
		endpoint.answer(answered(http.StatusOK, header.ApplicationJSON, PaddedJSON(tokenStart, padEnd, limit)))
		token, err := exchangeCode(t.Context(), client, conf, code)
		require.NoError(t, err)
		assert.Equal(t, "at", token.AccessToken)
	})
	t.Run("refusal_at_the_limit", func(t *testing.T) {
		endpoint.answer(answered(http.StatusBadRequest, header.ApplicationJSON, PaddedJSON(errorStart, padEnd, limit)))
		_, err := exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, code, conf.ClientSecret)
		assert.Equal(t,
			fmt.Sprintf("token endpoint %s answered HTTP 400, content type %s, %d bytes: OAuth error invalid_grant",
				conf.Endpoint.TokenURL, header.ApplicationJSON, limit),
			he.Cause().Error())
	})

	tcs := []struct {
		name    string
		handler http.HandlerFunc
		status  int
	}{
		{
			"token_one_byte_more",
			answered(http.StatusOK, header.ApplicationJSON, PaddedJSON(tokenStart, padEnd, limit+1)),
			http.StatusOK,
		},
		{
			// what the library would read of it is a token
			"token_good_to_the_limit",
			answered(http.StatusOK, header.ApplicationJSON, PaddedJSON(tokenStart, padEnd, limit)+" "),
			http.StatusOK,
		},
		{
			"token_and_spaces",
			answered(http.StatusOK, header.ApplicationJSON, tokenStart+padEnd+strings.Repeat(" ", limit)),
			http.StatusOK,
		},
		{
			// what the library would read of it is a refusal
			"refusal_good_to_the_limit",
			answered(http.StatusBadRequest, header.ApplicationJSON, PaddedJSON(errorStart, padEnd, limit)+" "),
			http.StatusBadRequest,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			endpoint.answer(tc.handler)
			ctx, cancel := context.WithTimeout(t.Context(), idpWait)
			defer cancel()
			token, err := exchangeCode(ctx, client, conf, code)
			assert.Nil(t, token)
			he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret)
			assert.Equal(t, longer(tc.status), he.Cause().Error())
			assert.NoError(t, ctx.Err(), "the request is still there")
		})
	}

	// a body that does not end is read to the limit: the endpoint, which
	// would send much more, sees the client leave
	t.Run("without_end", func(t *testing.T) {
		endless := &EndlessBody{
			Start: tokenStart,
			Limit: 64 * limit,
		}
		endpoint.answer(endless.ServeHTTP)
		ctx, cancel := context.WithTimeout(t.Context(), idpWait)
		defer cancel()
		token, err := exchangeCode(ctx, client, conf, code)
		assert.Nil(t, token)
		he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret)
		assert.Equal(t, longer(http.StatusOK), he.Cause().Error())
		assert.NoError(t, ctx.Err(), "the request is still there")
		require.Eventually(t, func() bool {
			_, active := endless.Sent()
			return !active
		}, idpWait, time.Millisecond)
		sent, _ := endless.Sent()
		assert.Less(t, sent, int64(48*limit), "the two requests of the library together")
	})

	t.Run("too_slow", func(t *testing.T) {
		slow := &EndlessBody{
			Start: tokenStart,
			Pause: time.Millisecond,
			Limit: limit,
		}
		endpoint.answer(slow.ServeHTTP)
		ctx, cancel := context.WithTimeout(t.Context(), requestLimit)
		defer cancel()
		token, err := exchangeCode(ctx, exchangeClientOf(t, shortLimit), conf, code)
		assert.Nil(t, token)
		he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, code, conf.ClientSecret)
		assert.Contains(t, he.Cause().Error(), "did not answer: "+callTimedOut+" (*url.Error: ")
		assert.NoError(t, ctx.Err(), "the request is still there")
	})

	t.Run("request_ended", func(t *testing.T) {
		came := make(chan struct{}, 1)
		slow := &EndlessBody{
			Start: tokenStart,
			Pause: time.Millisecond,
			Limit: limit,
			Came:  came,
		}
		endpoint.answer(slow.ServeHTTP)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			select {
			case <-came:
			case <-time.After(idpWait):
			}
			cancel()
		}()
		token, err := exchangeCode(ctx, client, conf, code)
		assert.Nil(t, token)
		he := requireAnswer(t, err, http.StatusRequestTimeout, codes.DeadlineExceeded, exchangeUnavailable, code, conf.ClientSecret)
		assert.Contains(t, he.Cause().Error(), "did not answer: "+callCanceled+" (*url.Error: ")
	})
}

// secretForms returns the forms of a secret that a text may have: as it is,
// in a query and in a path
func secretForms(secret string) []string {
	return []string{
		secret,
		url.QueryEscape(secret),
		url.PathEscape(secret),
	}
}

// Test_exchangeCode_Secrets checks that no text of a failed exchange, which is
// logged, has the code or the secret of the client in a form in which the
// provider, the library or the HTTP client may repeat them: as they are,
// escaped as the body of the request, a path and JSON have them, and as the
// Basic authorization of the client. The cause has no text of the provider
// but an error code that is a short token.
func Test_exchangeCode_Secrets(t *testing.T) {
	t.Parallel()
	endpoint := newTokenEndpoint(t)
	conf := endpoint.config()
	conf.ClientID = "idp client/" + certutil.RandomString(8)
	secretPart := certutil.RandomString(16)
	conf.ClientSecret = "s3cr/et +=&" + secretPart
	client := exchangeClientOf(t, idpWait)
	codePart := certutil.RandomString(16)
	code := "4/0A b+c=&" + codePart

	basic := base64.StdEncoding.EncodeToString([]byte(
		url.QueryEscape(conf.ClientID) + ":" + url.QueryEscape(conf.ClientSecret)))
	// the random parts are in every form, however it is escaped
	secrets := append(secretForms(code), secretForms(conf.ClientSecret)...)
	secrets = append(secrets, basic, codePart, secretPart)
	answeredAs := func(httpStatus int, mediaType string, size int, class string) string {
		return fmt.Sprintf("token endpoint %s answered HTTP %d, content type %s, %d bytes: %s",
			conf.Endpoint.TokenURL, httpStatus, mediaType, size, class)
	}

	// what a provider repeats in the description of its refusal
	repeated := map[string]string{
		"code":                code,
		"code_in_a_query":     "code=" + url.QueryEscape(code),
		"code_in_a_path":      "/callback/" + url.PathEscape(code),
		"code_in_json":        strings.NewReplacer("/", `\/`, "&", `\u0026`).Replace(code),
		"secret":              conf.ClientSecret,
		"secret_in_a_query":   "client_secret=" + url.QueryEscape(conf.ClientSecret),
		"secret_in_a_path":    "/clients/" + url.PathEscape(conf.ClientSecret),
		"basic_authorization": "Authorization: Basic " + basic,
	}
	for name, text := range repeated {
		t.Run(name, func(t *testing.T) {
			body := url.Values{
				"error":             {"invalid_grant"},
				"error_description": {"refused " + text + " as sent"},
			}.Encode()
			endpoint.answer(answered(http.StatusBadRequest, formContent, body))
			_, err := exchangeCode(t.Context(), client, conf, code)
			he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, append(secrets, "as sent")...)
			assert.Equal(t, answeredAs(http.StatusBadRequest, formContent, len(body), "OAuth error invalid_grant"), he.Cause().Error())
		})
	}

	// an error code that is not a short token is not shown, whatever it is
	otherCodes := map[string]string{
		"the_code":            code,
		"the_code_in_a_query": url.QueryEscape(code),
		"the_secret":          conf.ClientSecret,
		"the_authorization":   "invalid_request Basic " + basic,
		"words":               "Invalid Grant",
		"upper_case":          "INVALID_GRANT",
		"json_escapes":        `invalid\u005fgrant`,
		"a_quote":             `invalid"grant`,
		"a_line":              "invalid_grant\nlevel=E",
		"long":                strings.Repeat("invalid_grant", 8),
		"a_token":             "provider_error_" + strings.ToLower(certutil.RandomString(8)),
		"the_code_in_hex":     hex.EncodeToString([]byte(code)),
		"the_secret_in_hex":   hex.EncodeToString([]byte(conf.ClientSecret)),
	}
	for name, oauthError := range otherCodes {
		t.Run("error_"+name, func(t *testing.T) {
			body := url.Values{
				"error": {oauthError},
			}.Encode()
			endpoint.answer(answered(http.StatusBadRequest, formContent, body))
			_, err := exchangeCode(t.Context(), client, conf, code)
			he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, append(secrets, oauthError)...)
			assert.Equal(t, answeredAs(http.StatusBadRequest, formContent, len(body), "OAuth error "+otherText), he.Cause().Error())
		})
	}

	// a code and a secret that are tokens themselves, which an error code
	// could be taken for
	t.Run("error_a_secret_that_is_a_token", func(t *testing.T) {
		tokens := *conf
		tokens.ClientSecret = "0f1e2d3c4b5a" + strings.ToLower(certutil.RandomString(8))
		hexCode := "a1b2c3d4e5f6" + strings.ToLower(certutil.RandomString(8))
		for _, oauthError := range []string{hexCode, tokens.ClientSecret, "invalid_" + hexCode, tokens.ClientSecret + ".x"} {
			body := `{"error":"` + oauthError + `"}`
			endpoint.answer(answered(http.StatusBadRequest, header.ApplicationJSON, body))
			_, err := exchangeCode(t.Context(), client, &tokens, hexCode)
			he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, hexCode, tokens.ClientSecret)
			assert.Equal(t, answeredAs(http.StatusBadRequest, header.ApplicationJSON, len(body), "OAuth error "+otherText), he.Cause().Error())
		}
	})

	// a token whose time is no number: the error of the library repeats it,
	// and the cause has the class of the error only
	t.Run("answer_that_is_no_token", func(t *testing.T) {
		endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(header.ContentType, header.ApplicationJSON)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at",
				"token_type":   "bearer",
				"expires_in":   r.PostForm.Encode(),
			})
		})
		// the library has the value in its error
		_, err := conf.Exchange(context.WithValue(t.Context(), oauth2.HTTPClient, client), code)
		require.Error(t, err)
		require.Contains(t, err.Error(), codePart)

		_, err = exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, secrets...)
		assert.Equal(t,
			"token endpoint "+conf.Endpoint.TokenURL+" did not answer: "+answerNoToken+" (*errors.errorString)",
			he.Cause().Error())
	})

	// a token endpoint that redirects, with the code in the URL: the redirect
	// is not followed, and it is the answer
	t.Run("redirect", func(t *testing.T) {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			var moved []string
			var mu sync.Mutex
			endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" {
					mu.Lock()
					moved = append(moved, r.Method+" "+r.URL.Path)
					mu.Unlock()
					answered(http.StatusBadRequest, header.ApplicationJSON, `{"error":"invalid_grant"}`)(w, r)
					return
				}
				http.Redirect(w, r, "/moved/"+url.PathEscape(code)+"?"+r.PostForm.Encode(), status)
			})
			_, err := exchangeCode(t.Context(), client, conf, code)
			he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, append(secrets, "moved")...)
			assert.Contains(t, he.Cause().Error(), fmt.Sprintf("answered HTTP %d, content type %s, 0 bytes: %s", status, noneText, answerNoOAuthErr))
			mu.Lock()
			assert.Empty(t, moved, "status %d", status)
			mu.Unlock()
		}
	})

	// an error of the HTTP client that names a URL with the secrets, and
	// errors of the library without a type: the cause has none of their texts
	t.Run("errors_that_are_no_answer", func(t *testing.T) {
		query := url.Values{
			"code":          {code},
			"client_secret": {conf.ClientSecret},
		}.Encode()
		tcs := []struct {
			failure error
			class   string
		}{
			{
				&url.Error{
					Op:  "Post",
					URL: "https://idp.test/moved/" + url.PathEscape(code) + "?" + query,
					Err: stderrors.New("x509: certificate is valid for " + codePart + ".idp.test"),
				},
				callFailedText + " (*url.Error: *errors.errorString)",
			},
			{
				stderrors.New("oauth2: cannot fetch token: " + query + " for Basic " + basic),
				answerNotRead + " (*errors.errorString)",
			},
			{
				stderrors.New("oauth2: cannot parse response: invalid URL escape \"" + code + "\""),
				answerNoToken + " (*errors.errorString)",
			},
			{
				stderrors.New("code " + code + " of " + conf.ClientSecret),
				callFailedText + " (*errors.errorString)",
			},
		}
		for _, tc := range tcs {
			he := requireAnswer(t, exchangeFailure(t.Context(), conf.Endpoint.TokenURL, tc.failure),
				http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, append(secrets, "idp.test", "x509")...)
			assert.Equal(t, "token endpoint "+conf.Endpoint.TokenURL+" did not answer: "+tc.class, he.Cause().Error())
			// the cause is a text: it has no error of the client in it
			var transport *url.Error
			assert.False(t, errors.As(he.Cause(), &transport))
		}
	})
}

// Test_oauthErrorText checks which OAuth error code of a token endpoint the
// log names: one of the list of this package, and no other text
func Test_oauthErrorText(t *testing.T) {
	t.Parallel()
	for _, shown := range []string{
		"invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "invalid_scope", "access_denied",
		pb.OAuthErrorServerError, pb.OAuthErrorTemporarilyUnavailable,
		"bad_verification_code", "incorrect_client_credentials", "redirect_uri_mismatch",
		"interaction_required", "slow_down",
	} {
		assert.Equal(t, shown, oauthErrorText(shown))
	}
	for _, shown := range oauthErrors {
		assert.Equal(t, shown, oauthErrorText(shown))
		// each is a short token
		assert.Regexp(t, "^[a-z_]{1,40}$", shown)
	}
	for _, other := range []string{
		"", " ", "Invalid_grant", "INVALID_GRANT", "invalid grant", "invalid_grant ", " invalid_grant",
		"invalid/grant", "invalid%5Fgrant", `invalid\grant`, `invalid"grant`, "invalid_grant\n",
		"invalid_grant\x00", "invalid_gränt", "invalid_grant,invalid_client", "invalid_grant2",
		"invalid_gran", "a", "error.v2-x", "[other]", "none",
		// a value in an encoding of letters and digits is a token too
		"a1b2c3d4e5f6a7b8c9d0", "0f1e2d3c4b5a69788796",
		strings.Repeat("invalid_grant", 2),
	} {
		assert.Equal(t, otherText, oauthErrorText(other), "%q", other)
	}
}

// Test_answerMediaType checks the media type of an answer that the log names:
// one of a few, and no text of the header
func Test_answerMediaType(t *testing.T) {
	t.Parallel()
	tcs := []struct {
		contentType string
		exp         string
	}{
		{"", noneText},
		{header.ApplicationJSON, header.ApplicationJSON},
		{"application/json; charset=utf-8", header.ApplicationJSON},
		{"Application/JSON ;charset=UTF-8", header.ApplicationJSON},
		{"application/problem+json", "application/problem+json"},
		{formContent, formContent},
		{"text/html; charset=utf-8", "text/html"},
		{header.TextPlain, header.TextPlain},
		{"application/xml", "application/xml"},
		{"text/xml", "text/xml"},
		{"application/octet-stream", otherText},
		{"application/a1b2c3d4e5f6", otherText},
		{"text/html-secret", otherText},
		{"; charset=utf-8", otherText},
		{"application/json\x00", otherText},
		{"anything at all", otherText},
	}
	for _, tc := range tcs {
		h := http.Header{}
		if tc.contentType != "" {
			h.Set(header.ContentType, tc.contentType)
		}
		assert.Equal(t, tc.exp, answerMediaType(h), "%q", tc.contentType)
	}
}

// Test_failureClass checks the class and the types that the log has of an
// error of a call that got no answer: texts of this package and names of
// types, whatever the text of the error is
func Test_failureClass(t *testing.T) {
	t.Parallel()
	const leak = "leaked-by-the-other-side"
	get := func(err error) error {
		return &url.Error{Op: "Get", URL: "https://idp.test/user?" + leak, Err: err}
	}
	tcs := []struct {
		name  string
		err   error
		class string
		types string
	}{
		{"canceled", get(context.Canceled), callCanceled, "*url.Error: *errors.errorString"},
		{"deadline", get(context.DeadlineExceeded), callTimedOut, "*url.Error: context.deadlineExceededError"},
		{"timeout", get(&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}), callTimedOut, "*url.Error: *net.OpError: *poll.DeadlineExceededError"},
		{"host", get(&net.OpError{Op: "dial", Err: &net.DNSError{Err: leak, Name: leak, IsNotFound: true}}), callNoHost, "*url.Error: *net.OpError: *net.DNSError"},
		{"certificate", get(&tls.CertificateVerificationError{Err: x509.HostnameError{Host: leak}}), callNoTrust, "*url.Error: *tls.CertificateVerificationError: x509.HostnameError"},
		{"refused", get(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}), callRefused, "*url.Error: *net.OpError: *os.SyscallError: syscall.Errno"},
		{"reset", get(&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}), callClosed, "*url.Error: *net.OpError: *os.SyscallError: syscall.Errno"},
		{"closed", get(io.EOF), callClosed, "*url.Error: *errors.errorString"},
		{"body_cut", io.ErrUnexpectedEOF, callClosed, "*errors.errorString"},
		{"not_http", get(stderrors.New("malformed HTTP response \"" + leak + "\"")), callFailedText, "*url.Error: *errors.errorString"},
		{"library_body", stderrors.New("oauth2: cannot fetch token: " + leak), answerNotRead, "*errors.errorString"},
		{"library_json", stderrors.New("oauth2: cannot parse json: " + leak), answerNoToken, "*errors.errorString"},
		{"library_form", stderrors.New("oauth2: cannot parse response: " + leak), answerNoToken, "*errors.errorString"},
		{"library_token", stderrors.New("oauth2: server response missing access_token"), answerNoAccess, "*errors.errorString"},
		{"other_text", stderrors.New(leak + " oauth2: cannot parse json"), callFailedText, "*errors.errorString"},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.class, failureClass(tc.err))
			assert.Equal(t, tc.types, errorTypes(tc.err))
			cause := callFailure(callUserInfo, "https://idp.test/user", tc.err)
			assert.Equal(t, "user info endpoint https://idp.test/user did not answer: "+tc.class+" ("+tc.types+")", cause.Error())
			assert.NotContains(t, ErrorTexts(cause), leak)
		})
	}

	// the types of a long chain end
	var deep error = stderrors.New("the first")
	for range 2 * maxErrorTypes {
		deep = &url.Error{Op: "Get", URL: "https://idp.test", Err: deep}
	}
	assert.Equal(t, strings.TrimSuffix(strings.Repeat("*url.Error: ", maxErrorTypes), ": "), errorTypes(deep))
	assert.Empty(t, errorTypes(nil))
}

// Test_idpUnavailable checks which failed call of an identity provider is
// answered as a request that ended: the one whose error is the error of the
// context of the request
func Test_idpUnavailable(t *testing.T) {
	t.Parallel()
	const msg = "unable to call the provider"
	live := t.Context()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	past, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()

	tcs := []struct {
		name  string
		ctx   context.Context
		err   error
		ended bool
	}{
		{"failure", live, errors.New("connection refused"), false},
		{"deadline_of_the_call", live, errors.WithStack(context.DeadlineExceeded), false},
		{"canceled_call", live, errors.WithStack(context.Canceled), false},
		{"request_canceled", canceled, errors.Wrap(context.Canceled, "unable to get user info"), true},
		{"request_past_deadline", past, errors.Wrap(context.DeadlineExceeded, "unable to get user info"), true},
		// the provider answered, and the request ended after it
		{"answer_then_canceled", canceled, errors.New("token endpoint answered HTTP 500"), false},
		// the time limit of the call passed, and the request was canceled
		{"deadline_of_the_call_then_canceled", canceled, errors.WithStack(context.DeadlineExceeded), false},
		// the text of an error says nothing
		{"text", canceled, errors.New(context.Canceled.Error()), false},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := idpUnavailable(tc.ctx, tc.err, msg)
			var he *httperror.Error
			require.True(t, errors.As(err, &he), "%v", err)
			assert.Equal(t, msg, he.Message)
			assert.Equal(t, tc.err, he.Cause())
			if tc.ended {
				assert.Equal(t, http.StatusRequestTimeout, he.HTTPStatus)
				assert.Equal(t, codes.DeadlineExceeded, status.Code(err))
				return
			}
			assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
			assert.Equal(t, codes.Unavailable, status.Code(err))
		})
	}
}

// Test_grantRefused checks which answer of a token endpoint refuses the
// exchange: an OAuth error code that is not one of a failure of the provider,
// with an HTTP status that is not one either
func Test_grantRefused(t *testing.T) {
	t.Parallel()
	answer := func(code int, oauthError string) *oauth2.RetrieveError {
		return &oauth2.RetrieveError{
			Response:  &http.Response{StatusCode: code},
			ErrorCode: oauthError,
		}
	}
	for _, refused := range []*oauth2.RetrieveError{
		answer(http.StatusBadRequest, "invalid_grant"),
		answer(http.StatusOK, "invalid_grant"),
		answer(http.StatusOK, "bad_verification_code"),
		answer(http.StatusUnauthorized, "invalid_client"),
		answer(http.StatusBadRequest, "unsupported_grant_type"),
		answer(http.StatusBadRequest, "invalid_scope"),
		{ErrorCode: "invalid_grant"},
	} {
		assert.True(t, grantRefused(refused), "%d %s", answerStatus(refused), refused.ErrorCode)
	}
	for _, other := range []*oauth2.RetrieveError{
		answer(http.StatusBadRequest, ""),
		answer(http.StatusUnauthorized, ""),
		answer(http.StatusInternalServerError, ""),
		answer(http.StatusInternalServerError, "invalid_grant"),
		answer(http.StatusBadGateway, "invalid_grant"),
		answer(http.StatusServiceUnavailable, "invalid_grant"),
		answer(http.StatusTooManyRequests, "invalid_grant"),
		answer(http.StatusRequestTimeout, "invalid_grant"),
		answer(http.StatusMultipleChoices, "invalid_grant"),
		answer(http.StatusFound, "invalid_grant"),
		answer(http.StatusTemporaryRedirect, "invalid_grant"),
		answer(http.StatusPermanentRedirect, "invalid_grant"),
		answer(http.StatusBadRequest, pb.OAuthErrorServerError),
		answer(http.StatusOK, pb.OAuthErrorTemporarilyUnavailable),
		{},
	} {
		assert.False(t, grantRefused(other), "%d %s", answerStatus(other), other.ErrorCode)
	}
}
