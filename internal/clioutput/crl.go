package clioutput

import (
	"encoding/pem"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/x/fileutil/resolve"
)

const (
	// crlPEMType is the PEM block type of a CRL
	crlPEMType = "X509 CRL"
	// derSequence is the first byte of a DER encoded CRL
	derSequence = 0x30
)

// ReadCRL returns the PEM of the CRL in a file, with ~ expanded, as the
// import of the CRL of an upstream CA takes it: the text of a PEM file as
// it is, for the server to check, or the PEM encoding of a DER file, the
// form a CRL distribution point serves
func ReadCRL(path string) (string, error) {
	data, err := os.ReadFile(resolve.ExpandPath(path))
	if err != nil {
		return "", errors.WithMessage(err, "unable to read the CRL")
	}
	if block, _ := pem.Decode(data); block != nil {
		return strings.TrimSpace(string(data)), nil
	}
	if len(data) == 0 || data[0] != derSequence {
		return "", errors.Errorf("the file is not a CRL in PEM or DER: %s", path)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: crlPEMType, Bytes: data})), nil
}
