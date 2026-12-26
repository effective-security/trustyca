package backend

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Suffixes of the labels of the CA profiles of the checks of a registration:
// each is a profile a root signs itself with (ceremonyRootProfile) and one a
// parent signs with (testCAProfile)
const (
	// profileWithExtension allows checkedExtension
	profileWithExtension = "-EXT"
	// profileOfRSA signs RSA keys only
	profileOfRSA = "-RSA"
	// profileOfNames signs the common names that start with Named
	profileOfNames = "-NAMED"
	// profileOfEncipherment has a key usage that an ML-DSA key cannot have
	profileOfEncipherment = "-KU"
	// checkedExtension is the identifier of an extension of a request
	checkedExtension = "1.2.3.4"
	// checkedExtensionValue is a value of it: a DER NULL
	checkedExtensionValue = "hex:0500"
	// failedIssuer starts every refusal of a request of an issuer
	failedIssuer = "bad_request: failed to create issuer: "
	// checkedLabel and checkedName are the label and the common name of the
	// issuer of a checked request
	checkedLabel = "NEW"
	checkedName  = "New CA"
	// notText ends the refusal of a value that the database does not store
	notText = ": a NUL character or bytes that are not UTF-8"
)

// countedTx is a DB that counts the transactions of the authority operations
type countedTx struct {
	db.CaDb
	count atomic.Int32
}

func (f *countedTx) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	f.count.Add(1)
	return f.CaDb.WithAuthorityTx(ctx, orgID, exclusive, run)
}

// count returns the number of ceremonies the store has
func (s *ceremonyStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

// checkedProfile returns the CA profile of a suffix over a definition
func checkedProfile(def *pb.CertProfile, suffix string) *pb.CertProfile {
	p := &pb.CertProfile{
		Label:        def.Label + suffix,
		IssuerLabel:  def.IssuerLabel,
		Expiry:       def.Expiry,
		Backdate:     def.Backdate,
		Usages:       def.Usages,
		CAConstraint: def.CAConstraint,
	}
	switch suffix {
	case profileWithExtension:
		p.AllowedExtensions = []string{checkedExtension}
	case profileOfRSA:
		p.AllowedKeyAlgorithms = []string{"rsa"}
	case profileOfNames:
		p.AllowedNames = "^Named "
	case profileOfEncipherment:
		p.Usages = append([]string{"key encipherment"}, def.Usages...)
	}
	return p
}

// checkedProfiles adds the CA profiles of the checks of a registration
func checkedProfiles(r *renewal) {
	for _, def := range []*pb.CertProfile{
		rootProfileDef(ceremonyRootProfile),
		caProfileDef(testCAProfile, testRootLabel),
	} {
		for _, suffix := range []string{"", profileWithExtension, profileOfRSA, profileOfNames, profileOfEncipherment} {
			if def.Label+suffix != testCAProfile {
				r.addProfile(testOrgID(), xdb.ID(0), checkedProfile(def, suffix))
			}
		}
	}
}

// TestService_RegisterCheck_BeforeKey refuses every value of a request that
// fails the certificate request or its signature, or that makes a row the
// registry does not store, before a key is made for it, for a root, an
// issuer a parent signs and a Pending issuer: the key provider is not asked
// for a key, no transaction starts and nothing is stored. The ceremony of the
// same request is refused with the same answer, and is not stored either.
func TestService_RegisterCheck_BeforeKey(t *testing.T) {
	t.Parallel()

	type registration struct {
		name string
		// request returns a request that registers, signed with the CA
		// profile of the suffix when the kind has one
		request func(r *renewal, suffix string) *privpb.RegisterIssuerRequest
		// store expects the row of the issuer
		store func(r *renewal)
	}
	root := registration{
		name: "root",
		request: func(_ *renewal, suffix string) *privpb.RegisterIssuerRequest {
			return &privpb.RegisterIssuerRequest{
				Label:   checkedLabel,
				Type:    pb.AuthorityType_Root,
				Subject: &pb.X509Subject{CommonName: checkedName},
				Profile: ceremonyRootProfile + suffix,
			}
		},
		store: func(r *renewal) { storeRootIssuer(r.testCA, nil) },
	}
	signed := registration{
		name: "signed",
		request: func(r *renewal, suffix string) *privpb.RegisterIssuerRequest {
			return &privpb.RegisterIssuerRequest{
				Label:    checkedLabel,
				Type:     pb.AuthorityType_Issuing,
				Subject:  &pb.X509Subject{CommonName: checkedName},
				ParentID: r.root.ID.String(),
				Profile:  testCAProfile + suffix,
			}
		},
		store: func(r *renewal) { storeIssuer(r.testCA, nil) },
	}
	pending := registration{
		name: "pending",
		request: func(*renewal, string) *privpb.RegisterIssuerRequest {
			return &privpb.RegisterIssuerRequest{
				Label:   checkedLabel,
				Type:    pb.AuthorityType_Issuing,
				Subject: &pb.X509Subject{CommonName: checkedName},
			}
		},
		store: func(r *renewal) { storeIssuer(r.testCA, nil) },
	}
	extensions := func(list ...*pb.X509Extension) func(req *privpb.RegisterIssuerRequest) {
		return func(req *privpb.RegisterIssuerRequest) { req.Extensions = list }
	}
	const (
		rootRequest   = failedIssuer + "unable to preview root certificate: process request: "
		rootSigned    = failedIssuer + "unable to preview root certificate: sign request: "
		issuerRequest = failedIssuer + "unable to preview issuer request: failed to sign request: "
		issuerSigned  = failedIssuer + "unable to preview issuer certificate: "
		pendingRead   = failedIssuer + "invalid certificate request: unable to parse the request: "
	)

	for _, tc := range []struct {
		name string
		// suffix of the CA profile
		suffix string
		change func(req *privpb.RegisterIssuerRequest)
		// the error of each kind of registration; empty when it registers,
		// as no CA profile is known for a Pending issuer
		root, signed, pending string
	}{
		{
			name:   "valid",
			suffix: profileWithExtension,
			change: func(req *privpb.RegisterIssuerRequest) {
				req.SAN = []string{"ca.example.com"}
				req.Extensions = []*pb.X509Extension{
					{
						ID:    checkedExtension,
						Value: checkedExtensionValue,
					},
				}
			},
		},
		{
			name: "name of SAN that does not parse",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.SAN = []string{"ca.example.com", "a..b"}
			},
			root:    rootRequest + `invalid SAN "a..b": empty DNS label`,
			signed:  issuerRequest + `invalid SAN "a..b": empty DNS label`,
			pending: issuerRequest + `invalid SAN "a..b": empty DNS label`,
		},
		{
			name:    "extension without a value",
			suffix:  profileWithExtension,
			change:  extensions(&pb.X509Extension{ID: checkedExtension}),
			root:    rootRequest + "invalid extensions: extension 1.2.3.4: value or content is required",
			signed:  issuerRequest + "invalid extensions: extension 1.2.3.4: value or content is required",
			pending: issuerRequest + "invalid extensions: extension 1.2.3.4: value or content is required",
		},
		{
			name:   "extension with a value that does not decode",
			suffix: profileWithExtension,
			change: extensions(&pb.X509Extension{
				ID:    checkedExtension,
				Value: "zz!",
			}),
			root:    rootRequest + "invalid extensions: failed to decode extension: zz!: illegal base64 data at input byte 2",
			signed:  issuerRequest + "invalid extensions: failed to decode extension: zz!: illegal base64 data at input byte 2",
			pending: issuerRequest + "invalid extensions: failed to decode extension: zz!: illegal base64 data at input byte 2",
		},
		{
			name: "extension with an identifier that does not encode",
			change: extensions(&pb.X509Extension{
				ID:    "3.1",
				Value: checkedExtensionValue,
			}),
			root:    rootRequest + "create CSR: x509: failed to serialise extensions attribute: asn1: structure error: invalid object identifier",
			signed:  issuerRequest + "create CSR: x509: failed to serialise extensions attribute: asn1: structure error: invalid object identifier",
			pending: issuerRequest + "create CSR: x509: failed to serialise extensions attribute: asn1: structure error: invalid object identifier",
		},
		{
			name:   "two extensions with one identifier",
			suffix: profileWithExtension,
			change: extensions(
				&pb.X509Extension{
					ID:    checkedExtension,
					Value: checkedExtensionValue,
				},
				&pb.X509Extension{
					ID:    checkedExtension,
					Value: checkedExtensionValue,
				},
			),
			root:    rootRequest + "failed to parse: x509: certificate request contains duplicate requested extensions",
			signed:  issuerSigned + "failed to parse CSR: failed to parse: x509: certificate request contains duplicate requested extensions",
			pending: pendingRead + "x509: certificate request contains duplicate requested extensions",
		},
		{
			name: "extension of subject alternative names that is not DER",
			change: extensions(&pb.X509Extension{
				ID:    "2.5.29.17",
				Value: checkedExtensionValue,
			}),
			root:    rootRequest + "failed to parse: x509: invalid subject alternative names",
			signed:  issuerSigned + "failed to parse CSR: failed to parse: x509: invalid subject alternative names",
			pending: pendingRead + "x509: invalid subject alternative names",
		},
		{
			name: "extension the CA profile does not allow",
			change: extensions(&pb.X509Extension{
				ID:    checkedExtension,
				Value: checkedExtensionValue,
			}),
			root:   rootSigned + "extension not allowed: 1.2.3.4",
			signed: issuerSigned + "extension not allowed: 1.2.3.4",
		},
		{
			name:   "key algorithm the CA profile does not allow",
			suffix: profileOfRSA,
			change: func(*privpb.RegisterIssuerRequest) {},
			root:   rootSigned + "public key algorithm ECDSA is not allowed by profile SELF-RSA",
			signed: issuerSigned + "public key algorithm ECDSA is not allowed by profile CA-RSA",
		},
		{
			name:   "common name the CA profile does not allow",
			suffix: profileOfNames,
			change: func(*privpb.RegisterIssuerRequest) {},
			root:   rootSigned + "CommonName does not match allowed list: " + checkedName,
			signed: issuerSigned + "CommonName does not match allowed list: " + checkedName,
		},
		{
			name:   "key usage of the CA profile that an ML-DSA key cannot have",
			suffix: profileOfEncipherment,
			change: func(req *privpb.RegisterIssuerRequest) {
				req.KeySpec = &pb.KeySpec{
					Algo: "ML-DSA",
					Size: 44,
				}
			},
			root:   rootSigned + "profile SELF-KU: key usage not allowed for an ML-DSA key: key encipherment",
			signed: issuerSigned + "profile CA-KU: key usage not allowed for an ML-DSA key: key encipherment",
		},
		{
			name: "subject that does not encode",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{CommonName: "New \xff CA"}
			},
			root:    rootRequest + "create CSR: asn1: string not valid UTF-8",
			signed:  issuerRequest + "create CSR: asn1: string not valid UTF-8",
			pending: issuerRequest + "create CSR: asn1: string not valid UTF-8",
		},
		// what the row of the issuer does not hold
		{
			name: "subject that is too long",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{CommonName: strings.Repeat("a", 300)}
			},
			root:    failedIssuer + "invalid subject length: 303",
			signed:  failedIssuer + "invalid subject length: 303",
			pending: failedIssuer + "invalid subject length: 303",
		},
		{
			name: "longest subject",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{CommonName: strings.Repeat("a", model.MaxLenForName-len("CN="))}
			},
		},
		{
			name: "subject with a NUL character",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{CommonName: "New\x00CA"}
			},
			root:    failedIssuer + "invalid subject" + notText,
			signed:  failedIssuer + "invalid subject" + notText,
			pending: failedIssuer + "invalid subject" + notText,
		},
		{
			name: "subject of empty names",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{Names: []*pb.X509Name{{}}}
			},
			root:    failedIssuer + "unable to preview root certificate: invalid request: empty name",
			signed:  failedIssuer + "invalid subject: required",
			pending: failedIssuer + "invalid subject: required",
		},
		{
			// the certificate a parent signs has the serial number, the
			// request of a Pending issuer does not
			name: "subject of names with a serial number",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Subject = &pb.X509Subject{Names: []*pb.X509Name{{SerialNumber: "123"}}}
			},
			root:    failedIssuer + "unable to preview root certificate: invalid request: empty name",
			pending: failedIssuer + "invalid subject: required",
		},
		{
			name: "settings with a NUL character",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Config = &pb.IssuerConfig{AllowedProfiles: []string{"a\x00b"}}
			},
			root:    failedIssuer + "invalid config" + notText,
			signed:  failedIssuer + "invalid config" + notText,
			pending: failedIssuer + "invalid config" + notText,
		},
	} {
		for _, kind := range []struct {
			registration
			err string
		}{
			{
				registration: root,
				err:          tc.root,
			},
			{
				registration: signed,
				err:          tc.signed,
			},
			{
				registration: pending,
				err:          tc.pending,
			},
		} {
			t.Run(kind.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()
				// the rows take no issuer but the one a test expects
				r := newRenewal(t, false)
				checkedProfiles(r)
				counted := &countedTx{CaDb: r.cadb}
				svc := New(counted, r.orgsdb, newFakeAuthorizer(), r.registry)
				req := kind.request(r, tc.suffix)
				tc.change(req)
				keys, made := r.keyCount(t), r.prov.made.Load()

				if kind.err == "" {
					kind.store(r)
					issuer, err := svc.RegisterIssuer(r.ctx, req)
					require.NoError(t, err)
					stored, err := r.rows.getIssuer(r.ctx, rowID(t, issuer.ID))
					require.NoError(t, err)
					assert.Equal(t, checkedLabel, stored.Label)
					assert.Equal(t, made+1, r.prov.made.Load(), "one key is made")
					assert.Equal(t, keys+1, r.keyCount(t), "and stays")
					assert.Equal(t, int32(1), counted.count.Load(), "in one transaction")
					assert.Equal(t, 1, r.events.count(pb.EventType_IssuerRegistered))
					return
				}

				_, err := svc.RegisterIssuer(r.ctx, req)
				require.EqualError(t, err, kind.err)
				_, err = svc.CreateCeremony(r.ctx, &privpb.CreateCeremonyRequest{IssuerKey: req})
				require.EqualError(t, err, kind.err, "the ceremony of the request")

				assert.Equal(t, made, r.prov.made.Load(), "the key provider is not asked for a key")
				assert.Equal(t, keys, r.keyCount(t), "no key is in the provider")
				assert.Zero(t, counted.count.Load(), "no transaction starts")
				assert.Zero(t, r.ceremonies.count(), "no ceremony is stored")
				assert.Zero(t, r.events.count(pb.EventType_IssuerRegistered))
			})
		}
	}
}

// TestService_RegisterCheck_ExecuteCeremony executes the ceremony of a request
// whose CA profile changed since the ceremony was created: the checks of the
// request run again, and refuse it with the answer of the direct call before
// a key is made. The ceremony is not failed by it.
func TestService_RegisterCheck_ExecuteCeremony(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// def is the definition of the CA profile of the request
		def     *pb.CertProfile
		request func(r *renewal, profile string) *privpb.RegisterIssuerRequest
		err     string
	}{
		{
			name: "root",
			def:  rootProfileDef(ceremonyRootProfile),
			request: func(_ *renewal, profile string) *privpb.RegisterIssuerRequest {
				return &privpb.RegisterIssuerRequest{
					Label:   checkedLabel,
					Type:    pb.AuthorityType_Root,
					Subject: &pb.X509Subject{CommonName: checkedName},
					Profile: profile,
				}
			},
			err: failedIssuer + "unable to preview root certificate: sign request: extension not allowed: 1.2.3.4",
		},
		{
			name: "signed",
			def:  caProfileDef(testCAProfile, testRootLabel),
			request: func(r *renewal, profile string) *privpb.RegisterIssuerRequest {
				return &privpb.RegisterIssuerRequest{
					Label:    checkedLabel,
					Type:     pb.AuthorityType_Issuing,
					Subject:  &pb.X509Subject{CommonName: checkedName},
					ParentID: r.root.ID.String(),
					Profile:  profile,
				}
			},
			err: failedIssuer + "unable to preview issuer certificate: extension not allowed: 1.2.3.4",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// the rows take no issuer: none is registered
			r := newRenewal(t, false)
			checkedProfiles(r)
			profile := tc.def.Label + profileWithExtension
			req := tc.request(r, profile)
			req.Extensions = []*pb.X509Extension{
				{
					ID:    checkedExtension,
					Value: checkedExtensionValue,
				},
			}
			c, err := r.svc.CreateCeremony(r.ctx, &privpb.CreateCeremonyRequest{IssuerKey: req})
			require.NoError(t, err)
			status := r.ceremonies.row(c.ID).Status

			// the profile allows the extension no longer; the registry drops
			// it as it does when the service stores a profile
			changed := checkedProfile(tc.def, "")
			changed.Label = profile
			r.addProfile(testOrgID(), xdb.ID(0), changed)
			r.registry.InvalidateProfile(testOrgID(), xdb.ID(0), profile)
			keys, made := r.keyCount(t), r.prov.made.Load()
			_, err = r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
			require.EqualError(t, err, tc.err)
			assert.Equal(t, made, r.prov.made.Load(), "the key provider is not asked for a key")
			assert.Equal(t, keys, r.keyCount(t), "no key is in the provider")
			assert.Equal(t, status, r.ceremonies.row(c.ID).Status, "the ceremony is as it was")
			assert.NotEqual(t, pb.CeremonyStatus_Failed, status)
			assert.Zero(t, r.events.count(pb.EventType_IssuerRegistered))
		})
	}
}
