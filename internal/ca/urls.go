package ca

import (
	"net/url"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
)

// The names of the URL templates of an issuer, as pb.IssuerConfig spells
// them: an error of IssuerURLs names the one it refuses
const (
	aiaURLField  = "AiaURL"
	ocspURLField = "OcspURL"
	crlURLField  = "CrlURL"
)

// sampleIssuerID stands for the Subject Key Identifier of an issuer when a
// configured template is checked: a template is a URL once the placeholder
// is replaced
const sampleIssuerID = "0123456789abcdef0123456789abcdef01234567"

// URLTemplates is what the operator configures for one public address of
// the issuers: the AIA issuer certificate, the OCSP responder or the CRL
// distribution point
type URLTemplates struct {
	// Default is the template to offer first; empty for none
	Default string
	// Allowed lists the templates the deployment accepts; empty accepts
	// any
	Allowed []string
}

// IssuerURLsConfig is the configuration of the public addresses of the
// issuers of a deployment (ca.issuer_urls)
type IssuerURLsConfig struct {
	// AIA configures IssuerConfig.AiaURL
	AIA URLTemplates
	// OCSP configures IssuerConfig.OcspURL
	OCSP URLTemplates
	// CRL configures IssuerConfig.CrlURL
	CRL URLTemplates
}

// IssuerURLs is what a deployment says of the public addresses its issuers
// put in the certificates they sign: for each of the AIA issuer certificate,
// the OCSP responder and the CRL distribution point, the URL template to
// offer first and the templates the settings of an issuer may name. The
// addresses are those of the configuration only, never of a request or of a
// listener, so the instance of an offline tier names the listener of the
// online one that publishes for it. It does not change after it is built,
// so it is read without a lock; a nil value configures nothing and accepts
// every address.
type IssuerURLs struct {
	aia  URLTemplates
	ocsp URLTemplates
	crl  URLTemplates
}

// NewIssuerURLs returns the addresses of the configuration. A template is
// an absolute http or https URL without credentials once the issuer is in
// place of the placeholder, written with `:ISSUER_ID` or `${ISSUER_ID}`;
// the default of an address with a list of allowed templates is one of
// them. A configuration that does not hold fails, so that a deployment
// starts with the addresses it was given or not at all.
func NewIssuerURLs(cfg IssuerURLsConfig) (*IssuerURLs, error) {
	aia, err := newURLTemplates(aiaURLField, cfg.AIA)
	if err != nil {
		return nil, err
	}
	ocsp, err := newURLTemplates(ocspURLField, cfg.OCSP)
	if err != nil {
		return nil, err
	}
	crl, err := newURLTemplates(crlURLField, cfg.CRL)
	if err != nil {
		return nil, err
	}
	return &IssuerURLs{
		aia:  aia,
		ocsp: ocsp,
		crl:  crl,
	}, nil
}

// newURLTemplates returns the checked templates of one address, each with
// the `:ISSUER_ID` placeholder and listed once
func newURLTemplates(field string, cfg URLTemplates) (URLTemplates, error) {
	res := URLTemplates{
		Allowed: make([]string, 0, len(cfg.Allowed)),
	}
	for _, val := range cfg.Allowed {
		template, err := checkedURLTemplate(val)
		if err != nil {
			return res, errors.WithMessagef(err, "%s: allowed", field)
		}
		if !slices.Contains(res.Allowed, template) {
			res.Allowed = append(res.Allowed, template)
		}
	}
	if strings.TrimSpace(cfg.Default) == "" {
		return res, nil
	}
	template, err := checkedURLTemplate(cfg.Default)
	if err != nil {
		return res, errors.WithMessagef(err, "%s: default", field)
	}
	if len(res.Allowed) > 0 && !slices.Contains(res.Allowed, template) {
		return res, errors.Errorf("%s: default is not one of the allowed URL templates: %s", field, template)
	}
	res.Default = template
	return res, nil
}

// checkedURLTemplate returns a configured template with the `:ISSUER_ID`
// placeholder, or the reason it is no public address
func checkedURLTemplate(val string) (string, error) {
	template := normalURLTemplate(strings.TrimSpace(val))
	if template == "" {
		return "", errors.New("empty URL template")
	}
	u, err := url.Parse(pbconv.ExpandIssuerURL(template, sampleIssuerID))
	if err != nil {
		return "", errors.Errorf("invalid URL template: %s", template)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.Errorf("URL template is not an http or https URL: %s", template)
	}
	if u.Hostname() == "" {
		return "", errors.Errorf("URL template has no host: %s", template)
	}
	if u.User != nil {
		// the template is not repeated: it holds a secret
		return "", errors.New("URL template carries credentials")
	}
	return template, nil
}

// normalURLTemplate returns the template with the `:ISSUER_ID` placeholder
// in place of `${ISSUER_ID}`: the two spell one template
func normalURLTemplate(template string) string {
	return strings.ReplaceAll(template, pbconv.IssuerIDVariable, pbconv.IssuerIDPlaceholder)
}

// Check refuses the settings of an issuer that name an address the
// deployment does not allow: a template that is not in the list of its
// address, when the operator configured one. An address without a list
// takes any template, and an empty address is always allowed: the
// certificates then carry none. The settings of an update may keep the
// address the issuer has (current), so that an issuer registered before
// the list changes its other settings; nil is an issuer without settings.
// The error is ErrURLNotAllowed with the name of the field.
func (u *IssuerURLs) Check(cfg, current *pb.IssuerConfig) error {
	if u == nil || cfg == nil {
		return nil
	}
	err := u.aia.check(aiaURLField, cfg.AiaURL, current.GetAiaURL())
	if err != nil {
		return err
	}
	err = u.ocsp.check(ocspURLField, cfg.OcspURL, current.GetOcspURL())
	if err != nil {
		return err
	}
	return u.crl.check(crlURLField, cfg.CrlURL, current.GetCrlURL())
}

// check refuses a template that is neither allowed nor the one in place
func (t URLTemplates) check(field, template, current string) error {
	if template == "" || len(t.Allowed) == 0 || template == current {
		return nil
	}
	if slices.Contains(t.Allowed, normalURLTemplate(template)) {
		return nil
	}
	return errors.WithMessage(ErrURLNotAllowed, field)
}

// Pb returns the addresses as the API describes them: every address has an
// entry, with the mode Unconfigured when the operator configured nothing
// for it
func (u *IssuerURLs) Pb() *pb.IssuerURLs {
	if u == nil {
		u = &IssuerURLs{}
	}
	return &pb.IssuerURLs{
		AiaURL:  u.aia.pb(),
		OcspURL: u.ocsp.pb(),
		CrlURL:  u.crl.pb(),
	}
}

// pb returns the description of one address
func (t URLTemplates) pb() *pb.IssuerURLTemplates {
	res := &pb.IssuerURLTemplates{
		Mode:    pb.IssuerURLMode_Unconfigured,
		Default: t.Default,
	}
	switch {
	case len(t.Allowed) > 0:
		res.Mode = pb.IssuerURLMode_Restricted
		res.Allowed = slices.Clone(t.Allowed)
	case t.Default != "":
		res.Mode = pb.IssuerURLMode_Suggested
	}
	return res
}
