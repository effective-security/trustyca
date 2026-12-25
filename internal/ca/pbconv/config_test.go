package pbconv_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/stretchr/testify/assert"
)

func TestSetUnlistedURLs(t *testing.T) {
	t.Parallel()
	const (
		listed    = "http://aia.example.com/v1/cert/:ISSUER_ID"
		listedVar = "http://aia.example.com/v1/cert/${ISSUER_ID}"
		crl       = "http://aia.example.com/v1/crl/:ISSUER_ID"
		other     = "http://old.example.com/:ISSUER_ID"
	)
	restricted := func(allowed string) *pb.IssuerURLTemplates {
		return &pb.IssuerURLTemplates{
			Mode:    pb.IssuerURLMode_Restricted,
			Allowed: []string{allowed},
		}
	}
	// a list for two addresses, and an offer for the third
	urls := &pb.IssuerURLs{
		AiaURL: restricted(listed),
		OcspURL: &pb.IssuerURLTemplates{
			Mode:    pb.IssuerURLMode_Suggested,
			Default: listed,
		},
		CrlURL: restricted(crl),
	}
	all := &pb.IssuerConfig{
		AiaURL:  other,
		OcspURL: other,
		CrlURL:  other,
	}
	tcases := []struct {
		name   string
		urls   *pb.IssuerURLs
		cfg    *pb.IssuerConfig
		status pb.IssuerStatus_Enum
		exp    []pb.IssuerURLField_Enum
	}{
		{name: "an address that is only offered takes any", urls: urls, cfg: all, status: pb.IssuerStatus_Active, exp: []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL, pb.IssuerURLField_CrlURL}},
		{name: "pending", urls: urls, cfg: all, status: pb.IssuerStatus_Pending, exp: []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL, pb.IssuerURLField_CrlURL}},
		{name: "archived signs no certificate", urls: urls, cfg: all, status: pb.IssuerStatus_Archived},
		{name: "destroyed", urls: urls, cfg: all, status: pb.IssuerStatus_Destroyed},
		{name: "external", urls: urls, cfg: all, status: pb.IssuerStatus_External},
		{name: "listed", urls: urls, cfg: &pb.IssuerConfig{AiaURL: listed, CrlURL: crl}, status: pb.IssuerStatus_Active},
		{name: "the other spelling of the placeholder", urls: urls, cfg: &pb.IssuerConfig{AiaURL: listedVar}, status: pb.IssuerStatus_Active},
		{name: "the template of another address", urls: urls, cfg: &pb.IssuerConfig{CrlURL: listed}, status: pb.IssuerStatus_Active, exp: []pb.IssuerURLField_Enum{pb.IssuerURLField_CrlURL}},
		{name: "no address", urls: urls, cfg: &pb.IssuerConfig{}, status: pb.IssuerStatus_Active},
		{name: "no settings", urls: urls, status: pb.IssuerStatus_Active},
		{name: "no list", urls: &pb.IssuerURLs{}, cfg: all, status: pb.IssuerStatus_Active},
		{name: "nothing configured", cfg: all, status: pb.IssuerStatus_Active},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issuer := &pb.Issuer{
				Status: tc.status,
				Config: tc.cfg,
				// what was there is replaced
				UnlistedURLs: []pb.IssuerURLField_Enum{pb.IssuerURLField_OcspURL},
			}
			pbconv.SetUnlistedURLs(tc.urls, issuer)
			assert.Equal(t, tc.exp, issuer.UnlistedURLs)
		})
	}
}
