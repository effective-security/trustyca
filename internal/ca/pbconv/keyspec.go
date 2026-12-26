package pbconv

import (
	"slices"
	"strings"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xpki/v2/csr"
)

// keyAlgoMLDSAAlias is the spelling of csr.AlgoMLDSA without the hyphen
const keyAlgoMLDSAAlias = "MLDSA"

// keySizes lists the sizes of the keys the service generates per key
// algorithm: the RSA modulus in bits, the ECDSA curve size, or the ML-DSA
// (FIPS 204) parameter set
var keySizes = map[string][]int{
	csr.AlgoRSA:   {2048, 3072, 4096},
	csr.AlgoECDSA: {csr.CurveP256, csr.CurveP384},
	csr.AlgoMLDSA: {csr.MLDSA44, csr.MLDSA65, csr.MLDSA87},
}

// NormalKeyAlgo returns the algorithm of a pb.KeySpec in the spelling of
// csr.KeyRequest: RSA, ECDSA or ML-DSA, for which "MLDSA" is accepted. An
// algorithm the service does not know is returned in upper case.
func NormalKeyAlgo(algo string) string {
	algo = strings.ToUpper(strings.TrimSpace(algo))
	if algo == keyAlgoMLDSAAlias {
		return csr.AlgoMLDSA
	}
	return algo
}

// KeySizes returns the sizes of the keys the service generates for an
// algorithm in the spelling of NormalKeyAlgo, and false for an algorithm it
// makes no key of. It is the one list for the check of a request and for the
// report of an issuer.
func KeySizes(algo string) ([]int, bool) {
	sizes, ok := keySizes[algo]
	return slices.Clone(sizes), ok
}

// SetKeySpecUnsupported sets the KeySpecUnsupported of the issuers: the
// KeySpec an issuer reports is the key of its certificate, and a certificate
// that was signed elsewhere may have a key the service does not generate. A
// request for a new issuer with such a KeySpec is refused.
func SetKeySpecUnsupported(issuers ...*pb.Issuer) {
	for _, issuer := range issuers {
		issuer.KeySpecUnsupported = issuer.KeySpec != nil && !keySpecGenerated(issuer.KeySpec)
	}
}

// keySpecGenerated says whether the service generates a key of the
// specification as it is, without the defaults of a request
func keySpecGenerated(spec *pb.KeySpec) bool {
	return slices.Contains(keySizes[NormalKeyAlgo(spec.Algo)], int(spec.Size))
}
