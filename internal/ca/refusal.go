package ca

import (
	"context"
	"net/http"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// refusals are the errors that say, without an answer of a cloud, that a key
// provider does not do what it was asked for until somebody changes something
var refusals = []error{
	ErrKeyProviderNotFound,
	ErrOrgKeyProvidersDisabled,
	ErrKeyProviderNotActive,
	cryptoprov.ErrNotSupported,
	cryptoprov.ErrProviderExcluded,
	awskmscrypto.ErrKeyOutOfScope,
}

// ProviderRefusal tells the refusal of a key provider, which the same request
// gets again until somebody changes something at the provider or in the
// deployment, from a failure that may pass: no answer, a timeout, a limit of
// requests or a failure inside the provider. It returns why the provider
// refuses, for the caller: the code of the answer of the cloud or of the
// token, or the error of this package. The message of the provider is not
// returned: it can name what is of the deployment.
//
// What is not known to be a refusal is not one: of the answers of a PKCS#11
// token, only the ones of tokenRefusals are.
func ProviderRefusal(err error) (string, bool) {
	if err == nil || errors.IsAny(err, context.Canceled, context.DeadlineExceeded) {
		return "", false
	}
	for _, refusal := range refusals {
		if errors.Is(err, refusal) {
			return refusal.Error(), true
		}
	}
	if awsRefuses(err) || gcpRefuses(err) {
		return cloudCode(err), true
	}
	var token cryptoprov.PKCS11Error
	if errors.As(err, &token) && slices.Contains(tokenRefusals, token.PKCS11Name()) {
		return token.PKCS11Name(), true
	}
	return "", false
}

// tokenRefusals are the answers of a PKCS#11 module that last until somebody
// changes the key, the token or its PIN in the configuration. Any other can
// pass: a token that is not there, a session that ended, a device that failed.
var tokenRefusals = []string{
	"CKR_ACTION_PROHIBITED",
	"CKR_FUNCTION_NOT_SUPPORTED",
	"CKR_PIN_EXPIRED",
	"CKR_PIN_INCORRECT",
	"CKR_PIN_INVALID",
	"CKR_PIN_LEN_RANGE",
	"CKR_PIN_LOCKED",
	"CKR_TOKEN_WRITE_PROTECTED",
}

// awsSessionExpired are the codes of AWS for temporary credentials that have
// expired: those of this service, which it renews. A key provider of an org
// has none.
var awsSessionExpired = []string{"ExpiredToken", "ExpiredTokenException"}

// awsNoCode is the code that the client of AWS gives an answer without one
const awsNoCode = "UnknownError"

// awsRefuses reports whether the error is an answer of AWS that refuses the
// request: one with the status of a client error and a code that is not of
// the limits, the timeouts and an expired session, which AWS answers with
// such a status too, and that the SDK does not mark as one to repeat, as it
// does for a difference of the clocks
func awsRefuses(err error) bool {
	var answer interface{ HTTPStatusCode() int }
	var api interface{ ErrorCode() string }
	if !errors.As(err, &answer) || !errors.As(err, &api) ||
		api.ErrorCode() == "" || api.ErrorCode() == awsNoCode {
		return false
	}
	if (retry.RetryableError{}).IsErrorRetryable(err) == aws.TrueTernary {
		return false
	}
	code := answer.HTTPStatusCode()
	if code < http.StatusBadRequest || code >= http.StatusInternalServerError ||
		code == http.StatusTooManyRequests || code == http.StatusRequestTimeout {
		return false
	}
	_, throttled := retry.DefaultThrottleErrorCodes[api.ErrorCode()]
	_, retried := retry.DefaultRetryableErrorCodes[api.ErrorCode()]
	return !throttled && !retried && !slices.Contains(awsSessionExpired, api.ErrorCode())
}

// gcpRefuses reports whether the error is an answer of Google Cloud that
// refuses the request. The gRPC client makes Unauthenticated itself when it
// gets no token, for whatever reason, a timeout too: such an error has no
// details, which an answer of a Google API has.
func gcpRefuses(err error) bool {
	var answer interface{ GRPCStatus() *status.Status }
	if !errors.As(err, &answer) {
		return false
	}
	st := answer.GRPCStatus()
	switch st.Code() {
	case codes.Unauthenticated:
		return len(st.Details()) > 0
	case codes.PermissionDenied, codes.FailedPrecondition,
		codes.InvalidArgument, codes.NotFound, codes.Unimplemented:
		return true
	}
	return false
}
