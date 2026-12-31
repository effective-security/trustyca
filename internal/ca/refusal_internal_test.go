package ca

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"
)

// TestProviderRefusal_AWS covers what the client of AWS KMS returns for the
// answers to a removal: a refusal has the code of the answer and nothing of
// its message, and an answer that a retry may change is no refusal
func TestProviderRefusal_AWS(t *testing.T) {
	t.Parallel()
	const secret = "arn:aws:iam::123456789012:role/deployment"
	for name, tc := range map[string]struct {
		status  int
		code    string
		refused bool
	}{
		"no permission":     {http.StatusBadRequest, "AccessDeniedException", true},
		"unknown identity":  {http.StatusBadRequest, "UnrecognizedClientException", true},
		"state of the key":  {http.StatusBadRequest, "KMSInvalidStateException", true},
		"throttled":         {http.StatusBadRequest, "ThrottlingException", false},
		"expired session":   {http.StatusBadRequest, "ExpiredTokenException", false},
		"limit":             {http.StatusBadRequest, "LimitExceededException", false},
		"timeout":           {http.StatusBadRequest, "RequestTimeout", false},
		"too many requests": {http.StatusTooManyRequests, "Other", false},
		"internal":          {http.StatusInternalServerError, "KMSInternalException", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, fmt.Sprintf(`{"__type":%q,"message":%q}`, tc.code, secret))
			}))
			defer srv.Close()
			_, err := scheduleDeletion(t.Context(), srv.URL)
			require.ErrorContains(t, err, tc.code)
			reason, refused := ProviderRefusal(errors.WithMessage(err, "unable to destroy key"))
			assert.Equal(t, tc.refused, refused)
			if tc.refused {
				assert.Equal(t, tc.code, reason)
			} else {
				assert.Empty(t, reason)
			}
		})
	}

	// an answer without a code, of a proxy or a load balancer: the client
	// gives it one of its own
	t.Run("no code", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"try again"}`)
		}))
		defer srv.Close()
		_, err := scheduleDeletion(t.Context(), srv.URL)
		require.ErrorContains(t, err, "try again")
		_, refused := ProviderRefusal(err)
		assert.False(t, refused)
	})

	// the clock of the service differs from the one of AWS, which the client
	// corrects for its next request
	t.Run("clock skew", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.Header().Set("Date", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"__type":"InvalidSignatureException","message":"Signature not yet current"}`)
		}))
		defer srv.Close()
		_, err := scheduleDeletion(t.Context(), srv.URL)
		require.ErrorContains(t, err, "InvalidSignatureException")
		_, refused := ProviderRefusal(err)
		assert.False(t, refused)
	})

	t.Run("no answer", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		_, err := scheduleDeletion(t.Context(), srv.URL)
		require.Error(t, err)
		_, refused := ProviderRefusal(err)
		assert.False(t, refused)
	})
}

// scheduleDeletion asks the KMS at the address to remove a key, once
func scheduleDeletion(ctx context.Context, url string) (*kms.ScheduleKeyDeletionOutput, error) {
	client := kms.New(kms.Options{
		Region:           "us-west-2",
		BaseEndpoint:     aws.String(url),
		Credentials:      credentials.NewStaticCredentialsProvider("AKIAAAAAAAAAAAAAAAAA", "secret", ""),
		RetryMaxAttempts: 1,
	})
	return client.ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: aws.String("key")})
}

// detailed returns an answer of a Google API with the code: it has details
func detailed(t *testing.T, code codes.Code) error {
	t.Helper()
	st, err := status.New(code, "secret").WithDetails(new(emptypb.Empty))
	require.NoError(t, err)
	return st.Err()
}

// failingToken gives no token: its endpoint does not answer
type failingToken struct{}

func (failingToken) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return nil, errors.New("token endpoint: i/o timeout")
}

func (failingToken) RequireTransportSecurity() bool { return false }

// tokenFailure returns what the gRPC client makes of a token that it did not
// get: the request never reached the service
func tokenFailure(t *testing.T) error {
	t.Helper()
	lis := bufconn.Listen(1024)
	srv := grpc.NewServer()
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:kms",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(failingToken{}))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	err = conn.Invoke(t.Context(), "/kms/Destroy", new(emptypb.Empty), new(emptypb.Empty))
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	return err
}

// tokenAnswer is the answer of a PKCS#11 module, as the provider returns it
type tokenAnswer struct {
	code uint
	name string
}

var _ cryptoprov.PKCS11Error = tokenAnswer{}

func (a tokenAnswer) Error() string      { return "secret" }
func (a tokenAnswer) PKCS11Code() uint   { return a.code }
func (a tokenAnswer) PKCS11Name() string { return a.name }

// TestProviderRefusal covers the answers of Google Cloud KMS, the errors of
// this package and of xpki, and what tells nothing of the provider
func TestProviderRefusal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		err    error
		reason string
	}{
		{"nil", nil, ""},
		{"unknown", errors.New("no permission to destroy"), ""},
		{"gcp permission", status.Error(codes.PermissionDenied, "secret"), "PermissionDenied"},
		{"gcp identity", detailed(t, codes.Unauthenticated), "Unauthenticated"},
		{"gcp token of the client", tokenFailure(t), ""},
		{"gcp state", status.Error(codes.FailedPrecondition, "secret"), "FailedPrecondition"},
		{"gcp unavailable", status.Error(codes.Unavailable, "secret"), ""},
		{"gcp quota", status.Error(codes.ResourceExhausted, "secret"), ""},
		{"gcp internal", status.Error(codes.Internal, "secret"), ""},
		{"gcp deadline", status.Error(codes.DeadlineExceeded, "secret"), ""},
		{"context", errors.Mark(context.DeadlineExceeded, ErrKeyProviderNotFound), ""},
		{"no provider", errors.WithMessage(ErrKeyProviderNotFound, "secret"), ErrKeyProviderNotFound.Error()},
		{"feature off", errors.WithStack(ErrOrgKeyProvidersDisabled), ErrOrgKeyProvidersDisabled.Error()},
		{"not verified", errors.WithStack(ErrKeyProviderNotActive), ErrKeyProviderNotActive.Error()},
		{"excluded from the build", errors.WithMessage(cryptoprov.ErrProviderExcluded, "secret"), cryptoprov.ErrProviderExcluded.Error()},
		{"not supported", errors.WithMessage(cryptoprov.ErrNotSupported, "secret"), cryptoprov.ErrNotSupported.Error()},
		{"outside of the provider", errors.WithMessage(awskmscrypto.ErrKeyOutOfScope, "secret"), awskmscrypto.ErrKeyOutOfScope.Error()},
		{"token key kept", errors.WithMessage(tokenAnswer{0x1B, "CKR_ACTION_PROHIBITED"}, "secret"), "CKR_ACTION_PROHIBITED"},
		{"token function", tokenAnswer{0x54, "CKR_FUNCTION_NOT_SUPPORTED"}, "CKR_FUNCTION_NOT_SUPPORTED"},
		{"token PIN wrong", tokenAnswer{0xA0, "CKR_PIN_INCORRECT"}, "CKR_PIN_INCORRECT"},
		{"token PIN invalid", tokenAnswer{0xA1, "CKR_PIN_INVALID"}, "CKR_PIN_INVALID"},
		{"token PIN length", tokenAnswer{0xA2, "CKR_PIN_LEN_RANGE"}, "CKR_PIN_LEN_RANGE"},
		{"token PIN expired", tokenAnswer{0xA3, "CKR_PIN_EXPIRED"}, "CKR_PIN_EXPIRED"},
		{"token PIN locked", tokenAnswer{0xA4, "CKR_PIN_LOCKED"}, "CKR_PIN_LOCKED"},
		{"token read only", tokenAnswer{0xE2, "CKR_TOKEN_WRITE_PROTECTED"}, "CKR_TOKEN_WRITE_PROTECTED"},
		{"token device", tokenAnswer{0x30, "CKR_DEVICE_ERROR"}, ""},
		{"token away", tokenAnswer{0xE0, "CKR_TOKEN_NOT_PRESENT"}, ""},
		{"token session", tokenAnswer{0xB3, "CKR_SESSION_HANDLE_INVALID"}, ""},
		{"token of a vendor", tokenAnswer{0x80000001, "0x80000001"}, ""},
		{"token and context", errors.Mark(tokenAnswer{0xA4, "CKR_PIN_LOCKED"}, context.Canceled), ""},
		{"closed", errors.WithStack(ErrOrgKeyProvidersClosed), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reason, refused := ProviderRefusal(tc.err)
			assert.Equal(t, tc.reason, reason)
			assert.Equal(t, tc.reason != "", refused)
		})
	}
}
