package auth

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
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

	// userInfoUnavailable is the message of a login whose identity provider
	// did not return the user, and userInfoUnread the one of a login whose
	// answer for the user could not be read
	userInfoUnavailable = "unable to get user info"
	userInfoUnread      = "unable to decode user info"

	// maxIdpAnswer is the longest body of an answer of an identity provider
	// that the callback reads, in bytes: the limit of the library for the
	// answer of a token endpoint. A body that is longer is no answer.
	maxIdpAnswer = 1 << 20
	// maxErrorTypes is how many types of an error and of what it wraps the
	// log names
	maxErrorTypes = 6
	// otherText stands in the log for a value of an identity provider that
	// is not one the log shows, and noneText for one that is not there
	otherText = "[other]"
	noneText  = "none"

	// The calls of the callback to an identity provider, as the log names
	// their endpoints
	callToken     = "token"
	callUserInfo  = "user info"
	callUserEmail = "user emails"
)

// The classes of an answer of an identity provider that is not what was asked
// for, as the log names them
const (
	answerNotOK      = "the status is not 200"
	answerNotJSON    = "the body is not the JSON that was asked for"
	answerNotUTF8    = answerNotJSON + ": it is not UTF-8"
	answerTooLong    = "the body is longer than the limit"
	answerNotRead    = "the body was not read"
	answerNoAddress  = "no usable address"
	answerNoToken    = "the body is no token"
	answerNoAccess   = "the token has no access token"
	answerNoOAuthErr = "no OAuth error"
)

// The classes of a call to an identity provider that failed without an
// answer, as the log names them
const (
	callCanceled   = "canceled"
	callTimedOut   = "timed out"
	callNoHost     = "the host was not resolved"
	callNoTrust    = "the certificate was not verified"
	callRefused    = "connection refused"
	callClosed     = "connection closed"
	callBadCoding  = "the content coding of the body is not valid"
	callFailedText = "failed"
)

// logMediaTypes are the media types of an answer of an identity provider that
// the log names; any other one is otherText
var logMediaTypes = []string{
	header.ApplicationJSON,
	"application/problem+json",
	"application/x-www-form-urlencoded",
	"application/xml",
	"text/html",
	header.TextPlain,
	"text/xml",
}

// oauthErrors are the OAuth error codes of a token endpoint that the log
// names: the ones of RFC 6749 (sections 5.2 and 4.1.2.1), of OpenID Connect
// and of RFC 9449, and the ones with which the providers of a login refuse a
// code exchange. Any other one is otherText: add a code here to see it.
var oauthErrors = []string{
	pb.OAuthErrorInvalidRequest,
	oauthInvalidClient,
	"invalid_grant",
	pb.OAuthErrorUnauthorizedClient,
	"unsupported_grant_type",
	pb.OAuthErrorInvalidScope,
	pb.OAuthErrorAccessDenied,
	pb.OAuthErrorUnsupportedResponseType,
	pb.OAuthErrorServerError,
	pb.OAuthErrorTemporarilyUnavailable,
	"interaction_required",
	"login_required",
	"consent_required",
	"account_selection_required",
	"invalid_dpop_proof",
	"use_dpop_nonce",
	"bad_verification_code",
	githubInvalidClient,
	"redirect_uri_mismatch",
	"unverified_user_email",
	"slow_down",
}

const (
	// oauthInvalidClient is the code of RFC 6749 section 5.2 for a client
	// that the token endpoint does not accept, and githubInvalidClient the
	// one that GitHub has for it
	oauthInvalidClient  = "invalid_client"
	githubInvalidClient = "incorrect_client_credentials"
)

// clientErrors are the OAuth error codes with which a token endpoint refuses
// the client and not the code of an exchange (clientRefused)
var clientErrors = []string{
	oauthInvalidClient,
	githubInvalidClient,
	pb.OAuthErrorUnauthorizedClient,
}

// libraryFailures are the texts with which golang.org/x/oauth2 starts the
// errors of a code exchange that have no type, and the class of each. The
// text of such an error may go on with what the provider sent, so the log has
// the class only: one of these, whatever follows the start.
var libraryFailures = []struct {
	start string
	class string
}{
	{"oauth2: cannot fetch token", answerNotRead},
	{"oauth2: cannot parse json", answerNoToken},
	{"oauth2: cannot parse response", answerNoToken},
	{"oauth2: server response missing access_token", answerNoAccess},
}

// idpAnswer is what an error or a log line says of an answer of an identity
// provider: which call it answered, the endpoint that was asked, which is
// the one of the configuration, and its shape. It has nothing that the
// provider wrote: no part of the body, no text of a header, no reason of the
// status. The body of an answer for a user is personal data, and the one of
// a provider that fails is anything.
type idpAnswer struct {
	call string
	// endpoint is the endpoint in the form of endpointText
	endpoint string
	// status is the HTTP status code
	status int
	// mediaType is the media type of the answer when it is one of
	// logMediaTypes, otherText or noneText
	mediaType string
	// size is the number of bytes of the body that were read, at most one
	// more than maxIdpAnswer
	size int
}

// newIdpAnswer returns what the log says of an answer of a call to the
// endpoint, whose URL is the one that was asked, with the status and the
// headers of the answer and a body of size bytes
func newIdpAnswer(call, endpoint string, status int, h http.Header, size int) *idpAnswer {
	return &idpAnswer{
		call:      call,
		endpoint:  endpointText(endpoint),
		status:    status,
		mediaType: answerMediaType(h),
		size:      size,
	}
}

// endpointText returns the endpoint of a call to an identity provider for
// the log and the errors: the scheme, the host and the path of its URL. The
// URL is the one of the configuration, and its user and password, its query
// and its fragment may be credentials of the service: none of them is in the
// text. A text that is no URL with a host is otherText. Every line and every
// cause of the three calls names its endpoint through this function.
func endpointText(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return otherText
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

// endpointInvalid returns the cause of a login whose endpoint of a call to
// an identity provider is no URL that can be asked: the call and the types of
// the error. The text of the error has the URL as the configuration has it.
func endpointInvalid(call string, err error) error {
	return errors.Newf("%s endpoint %s is not a URL (%s)", call, otherText, errorTypes(err))
}

// String returns the answer for the log
func (a *idpAnswer) String() string {
	size := fmt.Sprintf("%d bytes", a.size)
	if a.size > maxIdpAnswer {
		size = fmt.Sprintf("more than %d bytes", maxIdpAnswer)
	}
	return fmt.Sprintf("%s endpoint %s answered HTTP %d, content type %s, %s",
		a.call, a.endpoint, a.status, a.mediaType, size)
}

// failure returns the cause of a login whose answer of an identity provider
// is not what was asked for: the answer and the class of the failure, with
// the types of err when an error says so
func (a *idpAnswer) failure(class string, err error) error {
	if err != nil {
		return errors.Newf("%s: %s (%s)", a, class, errorTypes(err))
	}
	return errors.Newf("%s: %s", a, class)
}

// answerMediaType returns the media type of an answer of an identity provider
// for the log: the one of its Content-Type when it is one of logMediaTypes,
// noneText without the header and otherText for anything else, since the
// header is a text of the provider
func answerMediaType(h http.Header) string {
	value := h.Get(header.ContentType)
	if value == "" {
		return noneText
	}
	mediaType, _, _ := strings.Cut(value, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	if slices.Contains(logMediaTypes, mediaType) {
		return mediaType
	}
	return otherText
}

// callFailure returns the cause of a login whose call to an identity provider
// got no answer: the call, the endpoint, the class of the failure and the
// types of the error, and never its text. The error of an HTTP client may
// have what the other side sent (the names of a certificate, the bytes of an
// answer that is not HTTP), and the one of the library the value of the
// provider that it could not decode.
func callFailure(call, endpoint string, err error) error {
	return errors.Newf("%s endpoint %s did not answer: %s (%s)",
		call, endpointText(endpoint), failureClass(err), errorTypes(err))
}

// failureClass returns the class of an error of a call to an identity
// provider that is no answer, by its type, and for the errors of the library
// that have none by the start of their text (libraryFailures). It is one of
// the texts of this package.
func failureClass(err error) string {
	var (
		timed  net.Error
		host   *net.DNSError
		trust  *tls.CertificateVerificationError
		coding flate.CorruptInputError
	)
	switch {
	case stderrors.Is(err, context.Canceled):
		return callCanceled
	case stderrors.Is(err, context.DeadlineExceeded), stderrors.As(err, &timed) && timed.Timeout():
		return callTimedOut
	case stderrors.As(err, &host):
		return callNoHost
	case stderrors.As(err, &trust):
		return callNoTrust
	case stderrors.Is(err, syscall.ECONNREFUSED):
		return callRefused
	case stderrors.Is(err, syscall.ECONNRESET), stderrors.Is(err, io.EOF), stderrors.Is(err, io.ErrUnexpectedEOF):
		return callClosed
	case stderrors.Is(err, gzip.ErrHeader), stderrors.Is(err, gzip.ErrChecksum), stderrors.As(err, &coding):
		return callBadCoding
	}
	text := err.Error()
	for _, known := range libraryFailures {
		if strings.HasPrefix(text, known.start) {
			return known.class
		}
	}
	return callFailedText
}

// errorTypes returns the types of an error and of what it wraps, the
// outermost first, at most maxErrorTypes of them: names of the code, which
// tell an operator what failed where the text of the error cannot be shown
func errorTypes(err error) string {
	var types []string
	for range maxErrorTypes {
		if err == nil {
			break
		}
		types = append(types, fmt.Sprintf("%T", err))
		err = stderrors.Unwrap(err)
	}
	return strings.Join(types, ": ")
}

// The values of the user of an identity provider that the service checks, as
// the log names them
const (
	fieldEmail = "email"
	fieldID    = "id"
	fieldName  = "name"
)

// The classes of a value of the user of an identity provider that the service
// does not take, as the log names them
const (
	valueEmpty      = "empty"
	valueTooLong    = "longer than the limit"
	valueControl    = "has a control character or is no UTF-8"
	valueReplaced   = "has the replacement character"
	valueSpace      = "has white space"
	valueHidden     = "has a character that is not shown or that changes the direction of the text"
	valueNotAddress = "not an address in the form of a login"
)

// userRefusals are the messages of a login whose identity provider returned
// a user with a value that the service does not take, by the value. The
// client gets the message; it has nothing of the value.
var userRefusals = map[string]string{
	fieldEmail: "the email address of the account cannot be used to sign in",
	fieldID:    "the ID of the account cannot be used to sign in",
	fieldName:  "the name of the account cannot be used to sign in",
}

// userValueClass returns why the service does not take the ID or the name
// that an identity provider returned for a user, and nothing for a value it
// takes. The value is empty or longer than limit bytes, which is the limit of
// its column (model.Login), or it has a character that no log, no token and
// no list of the service should carry:
//
//   - a control character, or bytes that are no UTF-8;
//   - the replacement character, which a decoder writes for bytes that are no
//     UTF-8 and for half of a surrogate pair, so that two values of the
//     provider would be one value here;
//   - a separator of lines or paragraphs, a bidirectional control or a byte
//     order mark (hiddenInText), which no name needs.
//
// The joiners and the other format characters are taken: the names of some
// scripts and an emoji have them. An address takes none of them
// (loginAddressClass).
func userValueClass(value string, limit int) string {
	switch {
	case value == "":
		return valueEmpty
	case len(value) > limit:
		return valueTooLong
	case !utf8.ValidString(value), strings.ContainsFunc(value, unicode.IsControl):
		return valueControl
	case strings.ContainsRune(value, utf8.RuneError):
		return valueReplaced
	case strings.ContainsFunc(value, hiddenInText):
		return valueHidden
	}
	return ""
}

// byteOrderMark is the zero width no-break space, U+FEFF
const byteOrderMark rune = 0xFEFF

// hiddenInText reports whether a character breaks or reorders the text of a
// name or an ID where it is shown: the separators of lines and paragraphs
// (U+2028, U+2029), the bidirectional controls (the property Bidi_Control:
// the embeddings, overrides and isolates and their ends, U+202A to U+202E and
// U+2066 to U+2069, and the marks U+061C, U+200E and U+200F) and the byte
// order mark
func hiddenInText(r rune) bool {
	return r == byteOrderMark || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Bidi_Control)
}

// hiddenInAddress reports whether a character of an address is one that is
// not shown, so that two addresses with and without it look the same: what
// is no letter, mark, number, punctuation or symbol by the Unicode tables of
// the Go release (the format characters, as the zero width space, the joiners
// and the soft hyphen; the private use and the unassigned ones), and the
// letters and marks that Unicode says to ignore by default (the variation
// selectors, the fillers). White space is asked before it.
func hiddenInAddress(r rune) bool {
	return !unicode.IsGraphic(r) ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// loginAddressClass returns why the service does not take the address that an
// identity provider returned for a user, and nothing for an address it
// takes. The rules are the ones of the address of a login by email, and the
// limit of the column: the address is in the form of normalEmail, passes
// validLoginEmail, and is what net/mail reads of it, so it has no display
// name and no comment. net/mail takes every character that is not ASCII in an
// address, so the characters are asked here: the ones that a name does not
// have either (userValueClass), white space of any kind anywhere, and what
// is not shown (hiddenInAddress).
func loginAddressClass(ctx context.Context, email string) string {
	if class := userValueClass(email, xdb.MaxLenForEmail); class != "" {
		return class
	}
	switch {
	case strings.ContainsFunc(email, unicode.IsSpace):
		return valueSpace
	case strings.ContainsFunc(email, hiddenInAddress):
		return valueHidden
	}
	if email != normalEmail(email) || validLoginEmail(ctx, email) != nil {
		return valueNotAddress
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Name != "" || addr.Address != email {
		return valueNotAddress
	}
	return ""
}

// userRefused returns the answer of a login whose identity provider returned
// a user with a value that the service does not take: the provider answered,
// and the user is not one of this service, so it is a refusal
// (PermissionDenied, access_denied on the redirect URI) with the message of
// the value. The cause, for the log, names the value, the class and the
// size, and never the value itself.
func userRefused(ctx context.Context, field, class string, size int) error {
	return httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "%s", userRefusals[field]).
		WithCause(errors.Newf("the %s of the user of the identity provider is not taken: %s, %d bytes", field, class, size))
}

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
	return idpNoAnswer(ctx, err, err, msg)
}

// idpNoAnswer is idpUnavailable for a call that failed with err, an error of
// the HTTP client, whose text no log has: the answer is decided by err, and
// its cause for the log is cause, which the caller made of the class and the
// types of err (callFailure, idpAnswer.failure). Without an err the answer is
// Unavailable.
func idpNoAnswer(ctx context.Context, err, cause error, msg string) error {
	if ended := ctx.Err(); ended != nil && stderrors.Is(err, ended) {
		return idpRequestEnded(ctx, cause, msg)
	}
	return httperror.NewGrpcFromCtx(ctx, codes.Unavailable, "%s", msg).WithCause(cause)
}

// askIdp sends a request of the callback for the user to an identity provider
// and returns the body of its answer, which is a JSON text, and the answer for
// the log. The answer is one with HTTP 200 and a body of maxIdpAnswer bytes
// at most that is UTF-8: the body is read to one byte more than the limit and
// no further, so that an answer that is longer, or that does not end, is
// known and is not parsed in part, whatever the read of its last bytes said.
// A JSON text is UTF-8 (RFC 8259), and the decoder writes the replacement
// character for the bytes that are not, so that two values of the provider
// become one: a body with such bytes is not the JSON that was asked for,
// whichever value has them.
//
// The error is the answer of the login: Unavailable, or HTTP 408 when the
// call failed because the request ended (idpNoAnswer), with askMsg for a call
// without an answer and for a status that is not 200, and readMsg for a body
// that could not be read, is longer than the limit or is no UTF-8. Its cause
// has no part of the body and no text of the error (idpAnswer, callFailure).
func (s *Service) askIdp(ctx context.Context, call string, req *http.Request, askMsg, readMsg string) ([]byte, *idpAnswer, error) {
	endpoint := req.URL.String()
	resp, err := s.idpClient().Do(req)
	if err != nil {
		return nil, nil, idpNoAnswer(ctx, err, callFailure(call, endpoint, err), askMsg)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIdpAnswer+1))
	answer := newIdpAnswer(call, endpoint, resp.StatusCode, resp.Header, len(body))
	switch {
	case answer.size > maxIdpAnswer:
		// the size decides before the error of the read does, which only
		// says whether the request ended
		return nil, nil, idpNoAnswer(ctx, err, answer.failure(answerTooLong, nil), readMsg)
	case err != nil:
		return nil, nil, idpNoAnswer(ctx, err, answer.failure(answerNotRead+": "+failureClass(err), err), readMsg)
	case resp.StatusCode != http.StatusOK:
		return nil, nil, idpUnavailable(ctx, answer.failure(answerNotOK, nil), askMsg)
	case !utf8.Valid(body):
		return nil, nil, idpUnavailable(ctx, answer.failure(answerNotUTF8, nil), readMsg)
	}
	return body, answer, nil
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
		return nil, exchangeFailure(ctx, conf.Endpoint, err)
	}
	if !token.Valid() {
		return nil, idpUnavailable(ctx,
			errors.Errorf("%s endpoint %s returned a token that is not valid", callToken, endpointText(conf.Endpoint.TokenURL)),
			exchangeUnavailable)
	}
	return token, nil
}

// exchangeClient returns the client of one code exchange: a copy of client
// that follows no redirect and takes no answer that is longer than
// maxIdpAnswer (boundedAnswers, which is of this exchange alone). The request of an exchange is for the token endpoint of
// the configuration and for no other URL: an endpoint that redirects has not
// answered the exchange, and the redirect is returned as the answer it is, an
// *oauth2.RetrieveError with its status.
func exchangeClient(client *http.Client) *http.Client {
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	next := client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	bounded.Transport = &boundedAnswers{next: next}
	return &bounded
}

// answerTooLongError is the error of a code exchange whose token endpoint
// answered a body that is longer than maxIdpAnswer. It has the shape of the
// answer, for the log.
type answerTooLongError struct {
	// status is the HTTP status code of the answer, and mediaType its media
	// type as answerMediaType returns it
	status    int
	mediaType string
}

// Error returns the class of the failure
func (e *answerTooLongError) Error() string {
	return answerTooLong
}

// boundedAnswers is the transport of a code exchange: it reads the body of
// an answer itself, to one byte more than maxIdpAnswer and no further, and
// returns the answer with the body it read, or an *answerTooLongError for a
// body that is longer or does not end. The library reads the same number of
// bytes and parses what it got, so without this it would take the start of a
// longer answer for the answer. A body that is not read fails the call with
// the error of the read, which keeps its type; a body that was read is the
// answer also when its Close fails, as it is for the library; an answer
// without a body is returned as it is; one of more bytes than the
// limit is the answer that is too long whatever its read said afterwards,
// as the error of a checksum that comes with the last bytes.
//
// It is the transport of one exchange, and after an answer that is longer
// than the limit it sends nothing more and fails every request with the error
// of that answer: for a provider whose auth style is not configured
// (oauth2.AuthStyleAutoDetect) the library sends an exchange that failed again,
// with the credentials of the client in the body, and
// the provider, which spent the code for the answer that was too long, would
// refuse the second request. The exchange had an answer that is none, which
// is Unavailable, and not that refusal.
type boundedAnswers struct {
	next http.RoundTripper
	// long is the first answer that was longer than the limit
	long atomic.Pointer[answerTooLongError]
}

// RoundTrip sends the request and reads the body of its answer
func (b *boundedAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	if long := b.long.Load(); long != nil {
		// a transport closes the body of a request that it does not send
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, long
	}
	resp, err := b.next.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		// no body to read: the HTTP client takes an answer without one as an
		// empty body, and refuses the others
		return resp, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIdpAnswer+1))
	// a body that was read to its end is the answer, whatever its Close
	// says: an error here would make the library send the exchange again
	_ = resp.Body.Close()
	switch {
	case len(body) > maxIdpAnswer:
		// the size decides before the error of the read does: a reader may
		// return its last bytes together with an error
		long := &answerTooLongError{
			status:    resp.StatusCode,
			mediaType: answerMediaType(resp.Header),
		}
		b.long.CompareAndSwap(nil, long)
		return nil, b.long.Load()
	case err != nil:
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// exchangeFailure returns the answer of a login whose code exchange failed,
// by the type of the error of oauth2.Config.Exchange and never by its text:
//
//   - an *oauth2.RetrieveError that carries an OAuth error code is an answer
//     of the provider that refuses the exchange (grantRefused): Forbidden,
//     access_denied on the redirect URI, or, when it refuses the client of
//     this service and not the code (clientRefused), a failure of the server:
//     HTTP 500, server_error, which the operator has to fix;
//   - an *oauth2.RetrieveError of another kind is an answer that refuses
//     nothing: a failure of the provider (HTTP 5xx, 429, 408, the codes
//     server_error and temporarily_unavailable), or a status that is not a
//     success with a body that is no OAuth error;
//   - any other error is no answer: the provider was not reached, took longer
//     than the client waits, or its body could not be read or is longer than
//     maxIdpAnswer (*url.Error, the last one with an *answerTooLongError,
//     after which the exchange is not sent again), or the body is no token or
//     has no access token, which the library returns without a type.
//
// The last two are idpUnavailable. An error that is no answer is the one of a
// request that ended (idpRequestEnded) when the context of the request has
// ended, whatever the error says: nothing else failed. An answer is answered
// as what it says also for a request that ended.
//
// The cause is for the log, and it is a text of this package: it keeps no
// error of the library or of the HTTP client, and none of their texts, which
// may have what the provider sent (the value that the JSON decoder could not
// take, the URL of a redirect, the names of a certificate). For an answer it
// has the token endpoint, the HTTP status, the media type, the size of the
// body and the OAuth error code when that is one of oauthErrors
// (exchangeAnswer); for the other errors the token endpoint, the class of the
// failure and the types of the error (callFailure). Nothing of the provider
// is in it, so nothing of the request that a provider repeats is: the code
// and the secret of the client need no replacement.
func exchangeFailure(ctx context.Context, endpoint oauth2.Endpoint, err error) error {
	tokenURL := endpoint.TokenURL
	var answer *oauth2.RetrieveError
	if !stderrors.As(err, &answer) {
		cause := callFailure(callToken, tokenURL, err)
		var long *answerTooLongError
		if stderrors.As(err, &long) {
			shape := &idpAnswer{
				call:      callToken,
				endpoint:  endpointText(tokenURL),
				status:    long.status,
				mediaType: long.mediaType,
				size:      maxIdpAnswer + 1,
			}
			cause = shape.failure(answerTooLong, nil)
		}
		if ctx.Err() != nil {
			return idpRequestEnded(ctx, cause, exchangeUnavailable)
		}
		return idpUnavailable(ctx, cause, exchangeUnavailable)
	}
	cause := exchangeAnswer(tokenURL, answer)
	if grantRefused(answer) {
		if clientRefused(endpoint.AuthStyle, answer) {
			return httperror.Unexpected(exchangeUnavailable).WithCause(cause).WithContext(ctx)
		}
		return httperror.Forbidden(exchangeRefused).WithCause(cause).WithContext(ctx)
	}
	return idpUnavailable(ctx, cause, exchangeUnavailable)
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
// Every other code refuses the login, not only invalid_grant. Which of them
// are about the client and not about the code, clientRefused tells.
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

// clientRefused reports whether an answer that refuses an exchange
// (grantRefused) refuses the client of this service, with one of
// clientErrors: its ID or its secret is wrong, or it may not do this. The user
// cannot fix that with another login.
//
// It is known only for a provider whose auth style is configured. For the
// others the library tries both ways of sending the credentials of the client
// for every exchange (oauth2.AuthStyleAutoDetect, and the oauth2.Config of a
// login is new) and returns the error of the second one, which for a code that
// is not valid may be invalid_client, of a provider that takes one way only.
func clientRefused(style oauth2.AuthStyle, answer *oauth2.RetrieveError) bool {
	return style != oauth2.AuthStyleAutoDetect && slices.Contains(clientErrors, answer.ErrorCode)
}

// answerStatus returns the HTTP status of the answer of a token endpoint
func answerStatus(answer *oauth2.RetrieveError) int {
	if answer.Response == nil {
		return 0
	}
	return answer.Response.StatusCode
}

// exchangeAnswer returns the answer of a token endpoint that is no token, for
// the log: the endpoint, the HTTP status, the media type and the size of the
// body (idpAnswer), and the OAuth error code (oauthErrorText). The
// description of the error and the body are not there: both are free text of
// the provider.
func exchangeAnswer(tokenURL string, answer *oauth2.RetrieveError) error {
	var h http.Header
	if answer.Response != nil {
		h = answer.Response.Header
	}
	shape := newIdpAnswer(callToken, tokenURL, answerStatus(answer), h, len(answer.Body))
	if answer.ErrorCode == "" {
		return shape.failure(answerNoOAuthErr, nil)
	}
	return shape.failure("OAuth error "+oauthErrorText(answer.ErrorCode), nil)
}

// oauthErrorText returns the OAuth error code of a token endpoint for the
// log: the code when it is one of oauthErrors, and otherText for any other
// one. The code tells an operator why a provider refused, and it is a text of
// the provider all the same: a code that is only a short token could still be
// a value of the request in an encoding of letters and digits. So the log has
// a code of the list, which is a text of this package, or says that the code
// is another one.
func oauthErrorText(code string) string {
	if slices.Contains(oauthErrors, code) {
		return code
	}
	return otherText
}
