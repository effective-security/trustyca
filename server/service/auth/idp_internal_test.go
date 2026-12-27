package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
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
// message, and that its cause, which is logged, has none of the secrets
func requireAnswer(t *testing.T, err error, httpStatus int, rpc codes.Code, msg string, secrets ...string) *httperror.Error {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, httpStatus, he.HTTPStatus, "%v: %v", he, he.Cause())
	assert.Equal(t, rpc, status.Code(err))
	assert.Equal(t, msg, he.Message)
	require.Error(t, he.Cause())
	logged := he.Error() + ": " + he.Cause().Error()
	for _, secret := range secrets {
		assert.NotContains(t, logged, secret)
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
		assert.Contains(t, he.Cause().Error(), down.Endpoint.TokenURL)
		assert.Contains(t, he.Cause().Error(), "dial tcp")
	})

	// a provider that repeats the secrets of the request in its error
	t.Run("answer_with_secrets", func(t *testing.T) {
		code := "code-" + certutil.RandomString(16)
		endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(header.ContentType, formContent)
			w.WriteHeader(http.StatusBadRequest)
			descr := "code " + r.FormValue("code") + " of " + conf.ClientSecret + " " + strings.Repeat("x", 2*maxAnswerText)
			_, _ = io.WriteString(w, "error=invalid_grant&error_description="+descr)
		})
		_, err := exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, code, conf.ClientSecret)
		cause := he.Cause().Error()
		assert.Contains(t, cause, `"invalid_grant" "code `+redactedText+` of `+redactedText)
		assert.Contains(t, cause, "HTTP 400")
		assert.Less(t, len(cause), len(conf.Endpoint.TokenURL)+2*maxAnswerText)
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
		assert.Contains(t, he.Cause().Error(), "Client.Timeout")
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
// requests that the library sends: the request ended, HTTP 408, though the
// error that the library returns for the body does not say so.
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
		{"first_request", 1, "context canceled"},
		// the first request is refused, and the error of the second one has
		// no type
		{"second_request", 2, "oauth2: cannot fetch token: context canceled"},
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

// secretForms returns the forms of a secret that a text may have: as it is,
// in a query and in a path
func secretForms(secret string) []string {
	return []string{
		secret,
		url.QueryEscape(secret),
		url.PathEscape(secret),
	}
}

// Test_exchangeCode_Secrets checks that no cause of a failed exchange, which
// is logged, has the code or the secret of the client in a form in which the
// provider or the HTTP client may repeat them: as they are, escaped as the
// body of the request and a path have them, and as the Basic authorization of
// the client. The values need escaping, so each form is another text.
func Test_exchangeCode_Secrets(t *testing.T) {
	t.Parallel()
	endpoint := newTokenEndpoint(t)
	conf := endpoint.config()
	conf.ClientID = "idp client/" + certutil.RandomString(8)
	conf.ClientSecret = "s3cr/et +=&" + certutil.RandomString(16)
	client := exchangeClientOf(t, idpWait)
	code := "4/0A b+c=&" + certutil.RandomString(16)

	basic := base64.StdEncoding.EncodeToString([]byte(
		url.QueryEscape(conf.ClientID) + ":" + url.QueryEscape(conf.ClientSecret)))
	secrets := append(secretForms(code), secretForms(conf.ClientSecret)...)
	secrets = append(secrets, basic)
	for i, secret := range secrets {
		for _, other := range secrets[i+1:] {
			require.NotEqual(t, secret, other)
		}
	}

	// what a provider repeats in the description of its refusal
	repeated := map[string]string{
		"code":                code,
		"code_in_a_query":     "code=" + url.QueryEscape(code),
		"code_in_a_path":      "/callback/" + url.PathEscape(code),
		"secret":              conf.ClientSecret,
		"secret_in_a_query":   "client_secret=" + url.QueryEscape(conf.ClientSecret),
		"secret_in_a_path":    "/clients/" + url.PathEscape(conf.ClientSecret),
		"basic_authorization": "Authorization: Basic " + basic,
	}
	for name, text := range repeated {
		t.Run(name, func(t *testing.T) {
			endpoint.answer(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(header.ContentType, formContent)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, url.Values{
					"error":             {"invalid_grant"},
					"error_description": {"refused " + text + " as sent"},
				}.Encode())
			})
			_, err := exchangeCode(t.Context(), client, conf, code)
			he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, secrets...)
			assert.Contains(t, he.Cause().Error(), redactedText+" as sent")
		})
	}

	// the request itself, as the provider got it: the body of both requests
	// and the authorization of the first one
	t.Run("request", func(t *testing.T) {
		var mu sync.Mutex
		var authorization string
		endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if value := r.Header.Get(header.Authorization); value != "" {
				authorization = value
			}
			w.Header().Set(header.ContentType, formContent)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, url.Values{
				"error":             {"invalid_request " + authorization},
				"error_description": {r.PostForm.Encode()},
			}.Encode())
		})
		_, err := exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusForbidden, codes.PermissionDenied, exchangeRefused, secrets...)
		cause := he.Cause().Error()
		assert.Contains(t, cause, "Basic "+redactedText)
		assert.Contains(t, cause, "client_secret="+redactedText)
		assert.Contains(t, cause, "code="+redactedText)
	})

	// a token whose time is no number: the error of the library repeats it
	t.Run("answer_that_is_no_token", func(t *testing.T) {
		endpoint.answer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(header.ContentType, header.ApplicationJSON)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at",
				"token_type":   "bearer",
				"expires_in":   r.PostForm.Encode(),
			})
		})
		_, err := exchangeCode(t.Context(), client, conf, code)
		he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, secrets...)
		cause := he.Cause().Error()
		assert.Contains(t, cause, "oauth2: cannot parse json")
		assert.Contains(t, cause, redactedText)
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
			he := requireAnswer(t, err, http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, secrets...)
			assert.Contains(t, he.Cause().Error(), fmt.Sprintf("answered HTTP %d", status))
			mu.Lock()
			assert.Empty(t, moved, "status %d", status)
			mu.Unlock()
		}
	})

	// an error of the HTTP client that names a URL with the secrets, and one
	// of the library without a type
	t.Run("errors_that_are_no_answer", func(t *testing.T) {
		query := url.Values{
			"code":          {code},
			"client_secret": {conf.ClientSecret},
		}.Encode()
		for _, failure := range []error{
			&url.Error{
				Op:  "Post",
				URL: "https://idp.test/moved/" + url.PathEscape(code) + "?" + query,
				Err: errors.New("connection refused"),
			},
			errors.Newf("oauth2: cannot fetch token: %s for Basic %s", query, basic),
			errors.New("code " + code + " of " + conf.ClientSecret),
		} {
			he := requireAnswer(t, exchangeFailure(t.Context(), conf, code, failure),
				http.StatusServiceUnavailable, codes.Unavailable, exchangeUnavailable, secrets...)
			cause := he.Cause().Error()
			assert.Contains(t, cause, conf.Endpoint.TokenURL)
			assert.Contains(t, cause, redactedText)
			// the cause is a text: it has no error of the client in it
			var transport *url.Error
			assert.False(t, errors.As(he.Cause(), &transport))
		}
	})
}

// Test_answerText checks the text of an answer for the log: every form of a
// secret is replaced, the longest first, and the text is cut after that, so
// that a secret at the cut leaves nothing of itself.
func Test_answerText(t *testing.T) {
	t.Parallel()
	conf := &oauth2.Config{
		ClientID:     "idp client",
		ClientSecret: "s3cr/et +=&k9",
	}
	const code = "4/0A b+c=&z7"
	secrets := exchangeSecrets(conf, code)
	// the longest first, each once
	for i := 1; i < len(secrets); i++ {
		assert.GreaterOrEqual(t, len(secrets[i-1]), len(secrets[i]))
		assert.NotContains(t, secrets[:i], secrets[i])
	}
	basic := base64.StdEncoding.EncodeToString([]byte("idp+client:" + url.QueryEscape(conf.ClientSecret)))
	for _, form := range append(append(secretForms(code), secretForms(conf.ClientSecret)...), basic) {
		assert.Contains(t, secrets, form)
		assert.Equal(t, "a "+redactedText+" b", answerText("a "+form+" b", secrets), form)

		// the secret starts before the cut and ends after it
		for _, before := range []int{1, len(form) / 2, len(form) - 1} {
			start := strings.Repeat("x", maxAnswerText-before)
			end := " after " + strings.Repeat("z", maxAnswerText)
			replaced := start + redactedText + end
			assert.Equal(t, replaced[:maxAnswerText]+"...", answerText(start+form+end, secrets), "%s at %d", form, before)
		}
	}

	// a secret that is a part of another one
	inner := &oauth2.Config{ClientSecret: "abc" + code + "def"}
	assert.Equal(t, redactedText+" "+redactedText, answerText(inner.ClientSecret+" "+code, exchangeSecrets(inner, code)))

	// no secret: only the cut
	assert.Equal(t, "plain", answerText("plain", exchangeSecrets(&oauth2.Config{}, "")))
	assert.Empty(t, exchangeSecrets(&oauth2.Config{ClientID: "idp-client"}, ""))
	long := strings.Repeat("y", maxAnswerText+1)
	assert.Equal(t, long[:maxAnswerText]+"...", answerText(long, nil))
	assert.Equal(t, long[:maxAnswerText], answerText(long[:maxAnswerText], nil))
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
