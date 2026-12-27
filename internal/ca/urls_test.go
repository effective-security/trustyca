package ca_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// The templates of the tests: the routes of an online AIA listener, and the
// fixed address of a file an offline CA publishes
const (
	urlAia      = "http://aia.example.com/v1/cert/:ISSUER_ID"
	urlAiaVar   = "http://aia.example.com/v1/cert/${ISSUER_ID}"
	urlAiaFixed = "https://pki.example.com/root.crt"
	urlOcsp     = "http://aia.example.com/v1/ocspi/:ISSUER_ID"
	urlCrl      = "http://aia.example.com/v1/crl/:ISSUER_ID"
	urlOther    = "http://elsewhere.example/v1/cert/:ISSUER_ID"

	urlNotAllowed = "the URL is not one of the URL templates the server allows"
)

func TestNewIssuerURLs(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name string
		cfg  ca.IssuerURLsConfig
		err  string
		exp  *pb.IssuerURLs
	}{
		{
			name: "nothing configured",
			exp: &pb.IssuerURLs{
				AiaURL:  &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
				OcspURL: &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
				CrlURL:  &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
			},
		},
		{
			name: "a default, a list and nothing",
			cfg: ca.IssuerURLsConfig{
				AIA: ca.URLTemplates{
					Default: urlAia,
				},
				CRL: ca.URLTemplates{
					Default: urlCrl,
					Allowed: []string{urlCrl},
				},
			},
			exp: &pb.IssuerURLs{
				AiaURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Suggested,
					Default: urlAia,
				},
				OcspURL: &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
				CrlURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Restricted,
					Default: urlCrl,
					Allowed: []string{urlCrl},
				},
			},
		},
		{
			name: "one spelling of the placeholder, each template once, in order, no default",
			cfg: ca.IssuerURLsConfig{
				AIA: ca.URLTemplates{
					Default: " " + urlAiaVar + " ",
					Allowed: []string{urlAiaFixed, urlAiaVar, " " + urlAia, urlAiaFixed},
				},
				OCSP: ca.URLTemplates{
					Default: "  ",
					Allowed: []string{urlOcsp},
				},
			},
			exp: &pb.IssuerURLs{
				AiaURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Restricted,
					Default: urlAia,
					Allowed: []string{urlAiaFixed, urlAia},
				},
				OcspURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Restricted,
					Allowed: []string{urlOcsp},
				},
				CrlURL: &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
			},
		},
		{
			name: "the issuer in the host name",
			cfg: ca.IssuerURLsConfig{
				CRL: ca.URLTemplates{
					Default: "http://:ISSUER_ID.crl.example.com/current.crl",
				},
			},
			exp: &pb.IssuerURLs{
				AiaURL:  &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
				OcspURL: &pb.IssuerURLTemplates{Mode: pb.IssuerURLMode_Unconfigured},
				CrlURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Suggested,
					Default: "http://:ISSUER_ID.crl.example.com/current.crl",
				},
			},
		},
		{
			name: "a default that is not allowed",
			cfg: ca.IssuerURLsConfig{
				AIA: ca.URLTemplates{
					Default: urlOther,
					Allowed: []string{urlAia},
				},
			},
			err: "AiaURL: default is not one of the allowed URL templates: " + urlOther,
		},
		{
			name: "an empty entry",
			cfg: ca.IssuerURLsConfig{
				OCSP: ca.URLTemplates{
					Allowed: []string{urlOcsp, " "},
				},
			},
			err: "OcspURL: allowed: empty URL template",
		},
		{
			name: "no scheme",
			cfg: ca.IssuerURLsConfig{
				CRL: ca.URLTemplates{
					Allowed: []string{"aia.example.com/v1/crl/:ISSUER_ID"},
				},
			},
			err: "CrlURL: allowed: URL template is not an http or https URL: aia.example.com/v1/crl/:ISSUER_ID",
		},
		{
			name: "another scheme",
			cfg: ca.IssuerURLsConfig{
				CRL: ca.URLTemplates{
					Default: "ldap://ldap.example.com/cn=ca",
				},
			},
			err: "CrlURL: default: URL template is not an http or https URL: ldap://ldap.example.com/cn=ca",
		},
		{
			name: "no host",
			cfg: ca.IssuerURLsConfig{
				AIA: ca.URLTemplates{
					Default: "http:///v1/cert/:ISSUER_ID",
				},
			},
			err: "AiaURL: default: URL template has no host: http:///v1/cert/:ISSUER_ID",
		},
		{
			name: "not a URL",
			cfg: ca.IssuerURLsConfig{
				AIA: ca.URLTemplates{
					Default: "http://aia.example.com:port/:ISSUER_ID",
				},
			},
			err: "AiaURL: default: invalid URL template: http://aia.example.com:port/:ISSUER_ID",
		},
		{
			name: "credentials are refused and not repeated",
			cfg: ca.IssuerURLsConfig{
				OCSP: ca.URLTemplates{
					Allowed: []string{"http://user:secret@aia.example.com/v1/ocsp"},
				},
			},
			err: "OcspURL: allowed: URL template carries credentials",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			urls, err := ca.NewIssuerURLs(tc.cfg)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				assert.Nil(t, urls)
				return
			}
			require.NoError(t, err)
			got := urls.Pb()
			assert.True(t, proto.Equal(tc.exp, got), "%v", got)
		})
	}
}

func TestIssuerURLs_Pb(t *testing.T) {
	t.Parallel()
	// a deployment without the section answers every address, Unconfigured
	var none *ca.IssuerURLs
	got := none.Pb()
	for name, templates := range map[string]*pb.IssuerURLTemplates{
		"AiaURL":  got.AiaURL,
		"OcspURL": got.OcspURL,
		"CrlURL":  got.CrlURL,
	} {
		require.NotNil(t, templates, name)
		assert.Equal(t, pb.IssuerURLMode_Unconfigured, templates.Mode, name)
		assert.Empty(t, templates.Default, name)
		assert.Empty(t, templates.Allowed, name)
	}

	// the answer is the caller's: the addresses are not changed through it
	cfg := ca.IssuerURLsConfig{
		AIA: ca.URLTemplates{
			Allowed: []string{urlAia, urlAiaFixed},
		},
	}
	urls, err := ca.NewIssuerURLs(cfg)
	require.NoError(t, err)
	urls.Pb().AiaURL.Allowed[0] = urlOther
	cfg.AIA.Allowed[1] = urlOther
	assert.Equal(t, []string{urlAia, urlAiaFixed}, urls.Pb().AiaURL.Allowed)

	// the registry carries them to the service
	registry := ca.NewRegistry(nil, nil, ca.Options{IssuerURLs: urls})
	assert.Same(t, urls, registry.IssuerURLs())
	bare := ca.NewRegistry(nil, nil, ca.Options{})
	assert.Nil(t, bare.IssuerURLs())
	// a closed registry still has them
	assert.NoError(t, registry.Close())
	assert.NoError(t, bare.Close())
	assert.Same(t, urls, registry.IssuerURLs())
}

func TestIssuerURLs_Check(t *testing.T) {
	t.Parallel()
	// AIA and CRL have a list, OCSP a default only
	urls, err := ca.NewIssuerURLs(ca.IssuerURLsConfig{
		AIA: ca.URLTemplates{
			Default: urlAia,
			Allowed: []string{urlAia, urlAiaFixed},
		},
		OCSP: ca.URLTemplates{
			Default: urlOcsp,
		},
		CRL: ca.URLTemplates{
			Allowed: []string{urlCrl},
		},
	})
	require.NoError(t, err)

	tcases := []struct {
		name    string
		urls    *ca.IssuerURLs
		cfg     *pb.IssuerConfig
		current *pb.IssuerConfig
		err     string
	}{
		{
			name: "no settings",
			urls: urls,
		},
		{
			name: "no address: the certificates carry none",
			urls: urls,
			cfg:  &pb.IssuerConfig{CrlExpiry: "24h"},
		},
		{
			name: "the allowed templates, in either spelling of the placeholder",
			urls: urls,
			cfg: &pb.IssuerConfig{
				AiaURL: urlAiaVar,
				CrlURL: urlCrl,
			},
		},
		{
			name: "a fixed address of the list",
			urls: urls,
			cfg:  &pb.IssuerConfig{AiaURL: urlAiaFixed},
		},
		{
			name: "an address without a list takes any template",
			urls: urls,
			cfg: &pb.IssuerConfig{
				OcspURL:              "http://ocsp.elsewhere.example/",
				DelegatedOcspProfile: "ocsp",
			},
		},
		{
			name: "a deployment without the section takes any template",
			cfg: &pb.IssuerConfig{
				AiaURL:  urlOther,
				OcspURL: "not a URL",
				CrlURL:  "ldap://ldap.example.com/cn=ca",
			},
		},
		{
			name: "an AIA address that is not listed",
			urls: urls,
			cfg: &pb.IssuerConfig{
				AiaURL: urlOther,
				CrlURL: urlCrl,
			},
			err: "AiaURL: " + urlNotAllowed,
		},
		{
			name: "a CRL address that is not listed",
			urls: urls,
			cfg: &pb.IssuerConfig{
				AiaURL: urlAia,
				CrlURL: urlCrl + "/",
			},
			err: "CrlURL: " + urlNotAllowed,
		},
		{
			name: "the template of another address",
			urls: urls,
			cfg:  &pb.IssuerConfig{CrlURL: urlAia},
			err:  "CrlURL: " + urlNotAllowed,
		},
		{
			name: "a template is not trimmed: the certificates would carry the space",
			urls: urls,
			cfg:  &pb.IssuerConfig{AiaURL: urlAia + " "},
			err:  "AiaURL: " + urlNotAllowed,
		},
		{
			name: "an update keeps the address the issuer has",
			urls: urls,
			cfg: &pb.IssuerConfig{
				AiaURL:    urlOther,
				CrlURL:    urlCrl,
				CrlExpiry: "48h",
			},
			current: &pb.IssuerConfig{
				AiaURL: urlOther,
			},
		},
		{
			name: "an update names no address the issuer does not have",
			urls: urls,
			cfg: &pb.IssuerConfig{
				AiaURL: urlOther,
			},
			current: &pb.IssuerConfig{
				AiaURL: "http://old.example.com/ca.crt",
				CrlURL: urlOther,
			},
			err: "AiaURL: " + urlNotAllowed,
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.urls.Check(tc.cfg, tc.current)
			if tc.err == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.err)
			assert.ErrorIs(t, err, ca.ErrURLNotAllowed)
		})
	}
}
