package pbconv_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/stretchr/testify/assert"
)

func TestNormalKeyAlgo(t *testing.T) {
	t.Parallel()
	for in, exp := range map[string]string{
		"":        "",
		"rsa":     "RSA",
		" ecdsa ": "ECDSA",
		"ml-dsa":  "ML-DSA",
		"mldsa":   "ML-DSA",
		"DSA":     "DSA",
	} {
		assert.Equal(t, exp, pbconv.NormalKeyAlgo(in), "%q", in)
	}
}

func TestKeySizes(t *testing.T) {
	t.Parallel()
	sizes, ok := pbconv.KeySizes("ECDSA")
	assert.True(t, ok)
	assert.Equal(t, []int{256, 384}, sizes)
	sizes, ok = pbconv.KeySizes("DSA")
	assert.False(t, ok)
	assert.Empty(t, sizes)
}

// TestSetKeySpecUnsupported covers the key of an issuer that a request for a
// new issuer cannot name: the service reports the key as it is, and says
// that it makes no such key
func TestSetKeySpecUnsupported(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name string
		spec *pb.KeySpec
		exp  bool
	}{
		{
			name: "no key",
		},
		{
			name: "P-384",
			spec: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 384,
			},
		},
		{
			name: "RSA 4096",
			spec: &pb.KeySpec{
				Algo: "RSA",
				Size: 4096,
			},
		},
		{
			name: "ML-DSA-65",
			spec: &pb.KeySpec{
				Algo: "ML-DSA",
				Size: 65,
			},
		},
		{
			// an imported root may have a curve the service does not make
			name: "P-521",
			spec: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 521,
			},
			exp: true,
		},
		{
			name: "RSA 8192",
			spec: &pb.KeySpec{
				Algo: "RSA",
				Size: 8192,
			},
			exp: true,
		},
		{
			name: "another algorithm",
			spec: &pb.KeySpec{
				Algo: "Ed25519",
				Size: 256,
			},
			exp: true,
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// a value of an earlier answer does not stay
			issuer := &pb.Issuer{
				KeySpec:            tc.spec,
				KeySpecUnsupported: !tc.exp,
			}
			pbconv.SetKeySpecUnsupported(issuer)
			assert.Equal(t, tc.exp, issuer.KeySpecUnsupported)
		})
	}
}
