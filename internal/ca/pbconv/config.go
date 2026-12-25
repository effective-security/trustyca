package pbconv

import (
	"slices"
	"strings"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xpki/v2/authority"
)

// IssuerConfigFromPb converts the runtime settings of an issuer row to the
// configuration of the authority issuer with the label. The AIA section is
// always present, so that the CRL and OCSP timings fall back to the
// authority defaults when the row does not set them; the profiles are empty
// and are registered by the Registry.
func IssuerConfigFromPb(label string, c *pb.IssuerConfig) (*authority.IssuerConfig, error) {
	res := &authority.IssuerConfig{
		Label:    label,
		AIA:      &authority.AIAConfig{},
		Profiles: map[string]*authority.CertProfile{},
	}
	if c == nil {
		return res, nil
	}
	crlExpiry, err := parseDuration(c.CrlExpiry, "CrlExpiry")
	if err != nil {
		return nil, err
	}
	crlRenewal, err := parseDuration(c.CrlRenewal, "CrlRenewal")
	if err != nil {
		return nil, err
	}
	ocspExpiry, err := parseDuration(c.OcspExpiry, "OcspExpiry")
	if err != nil {
		return nil, err
	}
	res.AllowedProfiles = slices.Clone(c.AllowedProfiles)
	res.OmitDisabledExtensions = c.OmitDisabledExtensions
	res.AIA = &authority.AIAConfig{
		AiaURL:               c.AiaURL,
		OcspURL:              c.OcspURL,
		CrlURL:               c.CrlURL,
		CRLExpiry:            crlExpiry,
		OCSPExpiry:           ocspExpiry,
		CRLRenewal:           crlRenewal,
		DelegatedOCSPProfile: c.DelegatedOcspProfile,
	}
	return res, nil
}

// IssuerConfigToPb converts the configuration of a ca-config issuer to the
// runtime settings stored on its row: the AIA section, the allowed profiles
// and the extension policy. File locations and the loaded profiles are not
// settings of the row.
func IssuerConfigToPb(c *authority.IssuerConfig) *pb.IssuerConfig {
	res := &pb.IssuerConfig{
		AllowedProfiles:        slices.Clone(c.AllowedProfiles),
		OmitDisabledExtensions: c.OmitDisabledExtensions,
	}
	if c.AIA != nil {
		res.AiaURL = c.AIA.AiaURL
		res.OcspURL = c.AIA.OcspURL
		res.CrlURL = c.AIA.CrlURL
		res.CrlExpiry = formatDuration(c.AIA.CRLExpiry)
		res.CrlRenewal = formatDuration(c.AIA.CRLRenewal)
		res.OcspExpiry = formatDuration(c.AIA.OCSPExpiry)
		res.DelegatedOcspProfile = c.AIA.DelegatedOCSPProfile
	}
	return res
}

// The placeholders of the issuer in the AIA, CRL and OCSP URL templates of
// an issuer configuration: `${ISSUER_ID}` of the API and `:ISSUER_ID`, which
// the config loader does not expand as an environment variable. Both are
// replaced with the Subject Key Identifier of the issuer.
const (
	IssuerIDVariable    = "${ISSUER_ID}"
	IssuerIDPlaceholder = ":ISSUER_ID"
)

// The names of the URL templates of an issuer, as pb.IssuerConfig spells
// them: an error or a report about an address names it so
const (
	AiaURLField  = "AiaURL"
	OcspURLField = "OcspURL"
	CrlURLField  = "CrlURL"
)

// NormalIssuerURL returns the template with the `:ISSUER_ID` placeholder in
// place of `${ISSUER_ID}`: the two spell one template
func NormalIssuerURL(template string) string {
	return strings.ReplaceAll(template, IssuerIDVariable, IssuerIDPlaceholder)
}

// SetUnlistedURLs sets the UnlistedURLs of the issuers: the addresses of
// their settings that the deployment does not list (urls, the IssuerURLs of
// the server metadata). Only an issuer that signs certificates, now or once
// it is activated, has any. An address without a list takes any template.
func SetUnlistedURLs(urls *pb.IssuerURLs, issuers ...*pb.Issuer) {
	for _, issuer := range issuers {
		issuer.UnlistedURLs = nil
		if issuer.Status != pb.IssuerStatus_Active && issuer.Status != pb.IssuerStatus_Pending {
			continue
		}
		cfg := issuer.Config
		for _, address := range []struct {
			field    pb.IssuerURLField_Enum
			template string
			allowed  []string
		}{
			{field: pb.IssuerURLField_AiaURL, template: cfg.GetAiaURL(), allowed: urls.GetAiaURL().GetAllowed()},
			{field: pb.IssuerURLField_OcspURL, template: cfg.GetOcspURL(), allowed: urls.GetOcspURL().GetAllowed()},
			{field: pb.IssuerURLField_CrlURL, template: cfg.GetCrlURL(), allowed: urls.GetCrlURL().GetAllowed()},
		} {
			if !IssuerURLListed(address.template, address.allowed) {
				issuer.UnlistedURLs = append(issuer.UnlistedURLs, address.field)
			}
		}
	}
}

// IssuerURLListed says whether the settings of an issuer may name the
// template: the list has it, in either spelling of the placeholder, or there
// is no list, or no address
func IssuerURLListed(template string, allowed []string) bool {
	return template == "" || len(allowed) == 0 || slices.Contains(allowed, NormalIssuerURL(template))
}

// ExpandIssuerURL returns the URL of an AIA, CRL or OCSP template of an
// issuer with its Subject Key Identifier in place of the placeholders, as
// the authority puts it in the certificates it issues
func ExpandIssuerURL(template, skid string) string {
	res := strings.ReplaceAll(template, IssuerIDVariable, skid)
	return strings.ReplaceAll(res, IssuerIDPlaceholder, skid)
}
