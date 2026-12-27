package auth

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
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
		return httperror.Timeout("%s", msg).WithCause(err).WithContext(ctx)
	}
	return httperror.NewGrpcFromCtx(ctx, codes.Unavailable, "%s", msg).WithCause(err)
}

// exchangeCode exchanges the authorization code of a login for the token of
// its identity provider, with idpClient. The error is the answer of the login
// (exchangeFailure). A token that the provider returns past its time is no
// answer to the exchange: idpUnavailable.
func exchangeCode(ctx context.Context, conf *oauth2.Config, code string) (*oauth2.Token, error) {
	// the exchange uses the client of the context, which is bounded
	token, err := conf.Exchange(context.WithValue(ctx, oauth2.HTTPClient, idpClient()), code)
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
//     longer than idpClient waits (*url.Error), its body could not be read or
//     is no token, or it has no access token. The library returns the last
//     three without a type.
//
// The last two are idpUnavailable.
//
// The cause is for the log. For an answer it has the HTTP status and the
// OAuth error of the provider (exchangeAnswer), never the body, which the text
// of an *oauth2.RetrieveError has. The other errors name the token endpoint and
// what failed: the code and the secret of the client are sent in the body or
// in a header of the request, which no error of the HTTP client has.
func exchangeFailure(ctx context.Context, conf *oauth2.Config, code string, err error) error {
	tokenURL := conf.Endpoint.TokenURL
	var answer *oauth2.RetrieveError
	if !errors.As(err, &answer) {
		return idpUnavailable(ctx, errors.Wrapf(err, "token endpoint %s", tokenURL), exchangeUnavailable)
	}
	cause := exchangeAnswer(tokenURL, answer, code, conf.ClientSecret)
	if grantRefused(answer) {
		return httperror.Forbidden(exchangeRefused).WithCause(cause).WithContext(ctx)
	}
	return idpUnavailable(ctx, cause, exchangeUnavailable)
}

// grantRefused reports whether the answer of a token endpoint refuses the
// exchange of the code: it has an OAuth error code (RFC 6749 section 5.2, as
// invalid_grant for a code that is not valid, was used or has expired) that is
// not one of a failure of the provider, with an HTTP status that is not one
// either. The status may be a success: some providers answer an error with
// HTTP 200, and the library returns it as any other.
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
// in it, and what a provider repeats of the secrets of the request (the code,
// the secret of the client) is replaced.
func exchangeAnswer(tokenURL string, answer *oauth2.RetrieveError, secrets ...string) error {
	text := fmt.Sprintf("token endpoint %s answered HTTP %d", tokenURL, answerStatus(answer))
	if answer.ErrorCode != "" {
		text += fmt.Sprintf(": %q %q",
			answerText(answer.ErrorCode, secrets),
			answerText(answer.ErrorDescription, secrets))
	}
	return errors.New(text)
}

// answerText returns a text of the answer of an identity provider for the
// log, without the secrets and no longer than maxAnswerText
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
