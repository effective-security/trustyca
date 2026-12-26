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

// UninheritedURLs returns the public addresses of the settings of an issuer
// with the key identifier that a new issuer with its label does not take, in
// the order of the settings: the one rule of a request without settings and
// of what an issuer reports. An AIA or CRL address without the issuer in it
// is one fixed address, where the certificates of the new issuer would find
// the certificate or the CRL of another key. An OCSP request names its
// issuer, so one address may serve several issuers, unless it has the key
// identifier of this one: that address answers for no other issuer.
func UninheritedURLs(cfg *pb.IssuerConfig, skid string) []pb.IssuerURLField_Enum {
	var res []pb.IssuerURLField_Enum
	if isFixedURL(cfg.GetAiaURL(), skid) {
		res = append(res, pb.IssuerURLField_AiaURL)
	}
	ocsp := cfg.GetOcspURL()
	if ocsp != "" && skid != "" && strings.Contains(strings.ToLower(ocsp), strings.ToLower(skid)) {
		res = append(res, pb.IssuerURLField_OcspURL)
	}
	if isFixedURL(cfg.GetCrlURL(), skid) {
		res = append(res, pb.IssuerURLField_CrlURL)
	}
	return res
}

// isFixedURL says whether an address is the same for every issuer: it has
// no placeholder of the issuer
func isFixedURL(template, skid string) bool {
	return template != "" && ExpandIssuerURL(template, skid) == template
}

// SetUninheritedURLs sets the UninheritedURLs of the issuers. Only an Active
// issuer has any: a request without settings takes the ones of the Active
// issuer with its label.
func SetUninheritedURLs(issuers ...*pb.Issuer) {
	for _, issuer := range issuers {
		issuer.UninheritedURLs = nil
		if issuer.Status == pb.IssuerStatus_Active {
			issuer.UninheritedURLs = UninheritedURLs(issuer.Config, issuer.SKID)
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
