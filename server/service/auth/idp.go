package auth

import (
	"cmp"
	"context"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
)

const (
	// exchangeRefused is the message of a login whose identity provider
	// refused the exchange of the authorization code
	exchangeRefused = "authorization failed: unable to exchange token"
	// exchangeUnavailable is the message of a login whose identity provider
	// neither exchanged nor refused the authorization code
	exchangeUnavailable = "unable to exchange token"
	// emailsUnavailable is the message of a login whose identity provider did
	// not return the addresses of the user
	emailsUnavailable = "unable to get user emails"

	// maxAnswerText is how much of a text of the answer of an identity
	// provider is kept for the log
	maxAnswerText = 200
	// redactedText stands in a text of the log for a value that no log has
	redactedText = "[redacted]"
)

// idpUnavailable returns the answer of a login whose identity provider did not
// answer a call of the callback, or answered what is no answer to it:
// Unavailable, HTTP 503 (temporarily_unavailable on the redirect URI), which
// the client can retry. It refuses nothing: only an answer of the provider
// that says so refuses a login. A call that failed because the request ended,
// its client gone or its deadline passed, is HTTP 408, as failedCheck answers
// it.
//
// The error of the HTTP client says itself that the request ended: it wraps
// the error of the context. The time limit of idpClient is a deadline that
// passed too, so the context of the request is asked first: a provider that is
// slow for a request that is still there is Unavailable.
//
// The client gets msg. err is the cause, for the log of what answers the
// request (writeOauthError), once; the caller passes nothing secret in it.
func idpUnavailable(ctx context.Context, err error, msg string) error {
	if ended := ctx.Err(); ended != nil && stderrors.Is(err, ended) {
		return idpRequestEnded(ctx, err, msg)
	}
	return httperror.NewGrpcFromCtx(ctx, codes.Unavailable, "%s", msg).WithCause(err)
}

// idpRequestEnded returns the answer of a login whose call of an identity
// provider failed because the request ended: HTTP 408 with msg, and err as
// the cause for the log
func idpRequestEnded(ctx context.Context, err error, msg string) error {
	return httperror.Timeout("%s", msg).WithCause(err).WithContext(ctx)
}

// exchangeCode exchanges the authorization code of a login for the token of
// its identity provider, with client, which bounds the call (Service.idpClient)
// and follows no redirect here (exchangeClient). The error is the answer of
// the login (exchangeFailure). A token that the provider returns past its time
// is no answer to the exchange: idpUnavailable.
func exchangeCode(ctx context.Context, client *http.Client, conf *oauth2.Config, code string) (*oauth2.Token, error) {
	// the exchange uses the client of the context
	token, err := conf.Exchange(context.WithValue(ctx, oauth2.HTTPClient, exchangeClient(client)), code)
	if err != nil {
		return nil, exchangeFailure(ctx, conf, code, err)
	}
	if !token.Valid() {
		return nil, idpUnavailable(ctx,
			errors.Errorf("token endpoint %s returned a token that is not valid", conf.Endpoint.TokenURL),
			exchangeUnavailable)
	}
	return token, nil
}

// exchangeClient returns the client of a code exchange: a copy of client that
// follows no redirect. The request of an exchange is for the token endpoint of
// the configuration and for no other URL: an endpoint that redirects has not
// answered the exchange, and the redirect is returned as the answer it is, an
// *oauth2.RetrieveError with its status.
func exchangeClient(client *http.Client) *http.Client {
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &bounded
}

// exchangeFailure returns the answer of a login whose code exchange failed,
// by the type of the error of oauth2.Config.Exchange and never by its text:
//
//   - an *oauth2.RetrieveError that carries an OAuth error code is an answer
//     of the provider that refuses the exchange (grantRefused): Forbidden,
//     access_denied on the redirect URI;
//   - an *oauth2.RetrieveError of another kind is an answer that refuses
//     nothing: a failure of the provider (HTTP 5xx, 429, 408, the codes
//     server_error and temporarily_unavailable), or a status that is not a
//     success with a body that is no OAuth error;
//   - any other error is no answer: the provider was not reached or took
//     longer than the client waits (*url.Error), its body could not be read or
//     is no token, or it has no access token. The library returns the last
//     three without a type, and the first of them without the error it had.
//
// The last two are idpUnavailable. An error that is no answer is the one of a
// request that ended (idpRequestEnded) when the context of the request has
// ended, whatever the error says: a body that is not read to its end because
// the client left has no error of the context in it, and nothing else failed.
// An answer is answered as what it says also for a request that ended.
//
// The cause is for the log, and it is a text: it keeps no error of the
// library or of the HTTP client, whose texts are not ours. For an answer it
// has the HTTP status and the OAuth error of the provider (exchangeAnswer),
// never the body, which the text of an *oauth2.RetrieveError has. For the
// other errors it has the token endpoint and the text of the error, which may
// repeat what the provider sent (a value that is no number, in the error of
// the JSON decoder) or name a URL: it is cleaned as a text of an answer is
// (answerText, exchangeSecrets).
func exchangeFailure(ctx context.Context, conf *oauth2.Config, code string, err error) error {
	tokenURL := conf.Endpoint.TokenURL
	secrets := exchangeSecrets(conf, code)
	var answer *oauth2.RetrieveError
	if !errors.As(err, &answer) {
		cause := errors.Newf("token endpoint %s: %s", tokenURL, answerText(err.Error(), secrets))
		if ctx.Err() != nil {
			return idpRequestEnded(ctx, cause, exchangeUnavailable)
		}
		return idpUnavailable(ctx, cause, exchangeUnavailable)
	}
	cause := exchangeAnswer(tokenURL, answer, secrets)
	if grantRefused(answer) {
		return httperror.Forbidden(exchangeRefused).WithCause(cause).WithContext(ctx)
	}
	return idpUnavailable(ctx, cause, exchangeUnavailable)
}

// exchangeSecrets returns the secrets of a code exchange in the forms in which
// a text may repeat them, the longest first, since a form may be a part of
// another: the code and the secret of the client as they are, as the library
// sends them in the body of the request (url.QueryEscape) and as a path has
// them (url.PathEscape), and the value of the Basic authorization, in which
// the library sends the ID and the secret of the client, each escaped as in
// the body.
func exchangeSecrets(conf *oauth2.Config, code string) []string {
	var secrets []string
	if code != "" {
		secrets = append(secrets, code, url.QueryEscape(code), url.PathEscape(code))
	}
	if secret := conf.ClientSecret; secret != "" {
		inQuery := url.QueryEscape(secret)
		credentials := url.QueryEscape(conf.ClientID) + ":" + inQuery
		secrets = append(secrets, secret, inQuery, url.PathEscape(secret),
			base64.StdEncoding.EncodeToString([]byte(credentials)))
	}
	slices.SortFunc(secrets, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	return slices.Compact(secrets)
}

// grantRefused reports whether the answer of a token endpoint refuses the
// exchange of the code: it has an OAuth error code (RFC 6749 section 5.2, as
// invalid_grant for a code that is not valid, was used or has expired) that is
// not one of a failure of the provider, with an HTTP status that is not one
// either. The status may be a success: some providers answer an error with
// HTTP 200, and the library returns it as any other. A redirect is no answer
// to the exchange, which follows none (exchangeClient), whatever its body
// says.
//
// Every other code refuses the login, not only invalid_grant: the library
// tries both ways of sending the credentials of the client for every exchange
// (oauth2.AuthStyleAutoDetect, and the oauth2.Config of a login is new) and
// returns the error of the second one, which for a code that is not valid may
// be another code, as invalid_client, of a provider that takes one way only.
func grantRefused(answer *oauth2.RetrieveError) bool {
	switch answer.ErrorCode {
	case "", pb.OAuthErrorServerError, pb.OAuthErrorTemporarilyUnavailable:
		return false
	}
	status := answerStatus(answer)
	if status >= http.StatusMultipleChoices && status < http.StatusBadRequest {
		return false
	}
	return status < http.StatusInternalServerError &&
		status != http.StatusTooManyRequests &&
		status != http.StatusRequestTimeout
}

// answerStatus returns the HTTP status of the answer of a token endpoint
func answerStatus(answer *oauth2.RetrieveError) int {
	if answer.Response == nil {
		return 0
	}
	return answer.Response.StatusCode
}

// exchangeAnswer returns the answer of a token endpoint that is no token, for
// the log: its HTTP status and its OAuth error code and description, each cut
// to maxAnswerText. The body is not there, since a provider may put anything
// in it, and what a provider repeats of the secrets of the request
// (exchangeSecrets) is replaced.
func exchangeAnswer(tokenURL string, answer *oauth2.RetrieveError, secrets []string) error {
	text := fmt.Sprintf("token endpoint %s answered HTTP %d", tokenURL, answerStatus(answer))
	if answer.ErrorCode != "" {
		text += fmt.Sprintf(": %q %q",
			answerText(answer.ErrorCode, secrets),
			answerText(answer.ErrorDescription, secrets))
	}
	return errors.New(text)
}

// answerText returns a text of the answer of an identity provider for the
// log, without the secrets and no longer than maxAnswerText. The secrets are
// replaced before the text is cut: a cut that came first could leave the start
// of one at the end of the text.
func answerText(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, redactedText)
		}
	}
	if len(text) > maxAnswerText {
		text = text[:maxAnswerText] + "..."
	}
	return text
}
