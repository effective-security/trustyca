package cliflags

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
)

// ParseIssuerStatus parses an issuer status of a flag; empty is Unknown,
// which filters nothing
func ParseIssuerStatus(val string) (pb.IssuerStatus_Enum, error) {
	if val == "" {
		return pb.IssuerStatus_Unknown, nil
	}
	status := pb.IssuerStatus_Unknown.Parse(val)
	if status == pb.IssuerStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}

// ParseAuthorityType parses an authority type of a flag; empty is Unknown,
// which filters nothing
func ParseAuthorityType(val string) (pb.AuthorityType_Enum, error) {
	if val == "" {
		return pb.AuthorityType_Unknown, nil
	}
	typ := pb.AuthorityType_Unknown.Parse(val)
	if typ == pb.AuthorityType_Unknown {
		return typ, errors.Errorf("invalid type: %s", val)
	}
	return typ, nil
}

// ParseRequiredAuthorityType parses the authority type of a new issuer,
// which is required
func ParseRequiredAuthorityType(val string) (pb.AuthorityType_Enum, error) {
	typ, err := ParseAuthorityType(val)
	if err != nil {
		return typ, err
	}
	if typ == pb.AuthorityType_Unknown {
		return typ, errors.New("type is required")
	}
	return typ, nil
}

// ParseCeremonyStatus parses a ceremony status of a flag; empty is Unknown,
// which filters nothing
func ParseCeremonyStatus(val string) (pb.CeremonyStatus_Enum, error) {
	if val == "" {
		return pb.CeremonyStatus_Unknown, nil
	}
	status := pb.CeremonyStatus_Unknown.Parse(val)
	if status == pb.CeremonyStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}

// ParseCeremonyType parses a ceremony type of a flag; empty is Unknown,
// which filters nothing
func ParseCeremonyType(val string) (pb.CeremonyType_Enum, error) {
	if val == "" {
		return pb.CeremonyType_Unknown, nil
	}
	typ := pb.CeremonyType_Unknown.Parse(val)
	if typ == pb.CeremonyType_Unknown {
		return typ, errors.Errorf("invalid type: %s", val)
	}
	return typ, nil
}

// ParseCertificateStatus parses a certificate status of a flag; empty is
// Unknown, which filters nothing
func ParseCertificateStatus(val string) (pb.CertificateStatus_Enum, error) {
	if val == "" {
		return pb.CertificateStatus_Unknown, nil
	}
	status := pb.CertificateStatus_Unknown.Parse(val)
	if status == pb.CertificateStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}

// ParseReason parses the revocation reason of a flag; empty is
// Unspecified
func ParseReason(val string) (pb.ReasonCode_Enum, error) {
	reason := pb.ReasonCode_Unspecified
	if val == "" {
		return reason, nil
	}
	if reason = pb.ReasonCode_Unspecified.Parse(val); reason == pb.ReasonCode_Unspecified && val != pb.ReasonCode_Unspecified.String() {
		return reason, errors.Errorf("invalid reason: %s", val)
	}
	return reason, nil
}

// ParseTrust parses the trust scope of a trust anchor; empty is Any
func ParseTrust(val string) (pb.Trust_Enum, error) {
	trust := pb.Trust_Any
	if val == "" {
		return trust, nil
	}
	if trust = pb.Trust_Any.Parse(val); trust == pb.Trust_Any {
		return trust, errors.Errorf("invalid trust: %s", val)
	}
	return trust, nil
}
