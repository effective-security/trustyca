package config_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/effective-security/trustyca/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckPath(t *testing.T) {
	const (
		setting = "auth.jwt_provider"
		// token is in a value that no error has
		token      = "t0ken-s3cret"
		hasControl = setting + ": a path is expected, not the content of a file: the value has a line break or another control character"
		tooLong    = setting + ": a path is expected, not the content of a file: the value is longer than 4096 bytes"
	)
	require.Equal(t, 4096, config.MaxPathLen)

	for _, tc := range []struct {
		name  string
		value string
		err   string
	}{
		{
			// a setting that is optional has no value
			name: "empty",
		},
		{
			name:  "absolute",
			value: "/etc/trustyca/jwt-provider.yaml",
		},
		{
			name:  "relative",
			value: "../etc/dev/jwt-provider.yaml",
		},
		{
			name:  "spaces_and_other_alphabets",
			value: "/home/the operator/конфигурация/鍵 .yaml",
		},
		{
			name:  "windows",
			value: `C:\ProgramData\trustyca\jwt-provider.yaml`,
		},
		{
			name:  "longest",
			value: "/" + strings.Repeat("a", config.MaxPathLen-1),
		},
		{
			name:  "too_long",
			value: "/" + token + strings.Repeat("a", config.MaxPathLen),
			err:   tooLong,
		},
		{
			name:  "document",
			value: "issuer: trustyca\nkeys:\n  - id: 1\n    seed: " + token,
			err:   hasControl,
		},
		{
			name:  "pem",
			value: "-----BEGIN PRIVATE KEY-----\n" + token + "\n-----END PRIVATE KEY-----",
			err:   hasControl,
		},
		{
			name:  "line_break_at_the_end",
			value: "/etc/" + token + "\n",
			err:   hasControl,
		},
		{
			name:  "carriage_return",
			value: "/etc/" + token + "\r",
			err:   hasControl,
		},
		{
			name:  "tab",
			value: "/etc/" + token + "\tx",
			err:   hasControl,
		},
		{
			name:  "nul",
			value: "/etc/" + token + "\x00",
			err:   hasControl,
		},
		{
			name:  "escape",
			value: "/etc/\x1b[31m" + token,
			err:   hasControl,
		},
		{
			name:  "delete",
			value: "/etc/" + token + "\x7f",
			err:   hasControl,
		},
		{
			name:  "next_line",
			value: "/etc/" + token + "\u0085",
			err:   hasControl,
		},
		{
			// the line break is named first
			name:  "long_document",
			value: token + "\n" + strings.Repeat("a", config.MaxPathLen),
			err:   hasControl,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := config.CheckPath(setting, tc.value)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), token)
		})
	}
}
