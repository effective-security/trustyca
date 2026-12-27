package ca_test

import (
	"crypto"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

const (
	// changedOcspExpiry is the validity of the OCSP responses in the settings
	// that changeSettings stores
	changedOcspExpiry = 2 * time.Hour
)

// ocspHashes returns the hashes of the name and of the key of the issuer as
// an OCSP request with SHA-256 names them: hashes that find an issuer in
// memory only
func ocspHashes(t *testing.T, row *model.Issuer) (name, key []byte) {
	t.Helper()
	issuerCert, err := certutil.ParseFromPEM([]byte(row.Pem))
	require.NoError(t, err)
	der, err := ocsp.CreateRequest(issuerCert, issuerCert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	req, err := ocsp.ParseRequest(der)
	require.NoError(t, err)
	return req.IssuerNameHash, req.IssuerKeyHash
}

// changeSettings stores other settings of the issuer and invalidates it, as
// the service does once the change is committed
func (f *heldFixture) changeSettings(row *model.Issuer) *model.Issuer {
	f.t.Helper()
	cfg, err := row.GetConfig()
	require.NoError(f.t, err)
	cfg.OcspExpiry = changedOcspExpiry.String()
	changed := f.changedElsewhere(row, cfg)
	f.registry.InvalidateIssuer(changed)
	return changed
}

// changeStatus stores the status of the issuer and invalidates it, as the
// service does once the change is committed
func (f *heldFixture) changeStatus(row *model.Issuer, status pb.IssuerStatus_Enum) *model.Issuer {
	f.t.Helper()
	changed, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
		ID:     row.ID.UInt64(),
		OrgID:  row.OrgID.UInt64(),
		Status: status,
	})
	require.NoError(f.t, err)
	f.registry.InvalidateIssuer(changed)
	return changed
}

// beside runs the lookup beside the change. With a read, the lookup waits
// once that read has its rows, the change is stored and invalidated, and the
// lookup goes on with what it read. Without one the caller of the lookup read
// its row before the change, and the lookup runs after it.
func (f *heldFixture) beside(t *testing.T, read, arg string, lookup, change func()) {
	t.Helper()
	if read == "" {
		change()
		lookup()
		return
	}
	f.held.during(t, read, arg, lookup, change)
}

// byHash is a lookup of an issuer by a hash of an OCSP request
type byHash struct {
	name   string
	lookup func() (*authority.Issuer, *model.Issuer, error)
}

// byHashes returns the lookups of the issuer of the row by the hashes that
// only an issuer in memory answers
func (f *heldFixture) byHashes(t *testing.T, row *model.Issuer) []byHash {
	t.Helper()
	nameHash, keyHash := ocspHashes(t, row)
	return []byHash{
		{
			name: "IssuerByKeyHash",
			lookup: func() (*authority.Issuer, *model.Issuer, error) {
				return f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
			},
		},
		{
			name: "IssuerByNameHash",
			lookup: func() (*authority.Issuer, *model.Issuer, error) {
				return f.registry.IssuerByNameHash(f.ctx, crypto.SHA256, nameHash)
			},
		},
	}
}

// TestRegistry_BuiltBesideInvalidation covers the issuer that a lookup builds
// from what was read before a change of the issuer, or of the profile of its
// delegated OCSP responder, when the change is invalidated before the build
// ends: by the lookup itself, which read a label, a key identifier or the
// profile, or by its caller, which read the row. The lookup answers its
// request, which ran beside the change. What it built is not found afterwards:
// the lookups by the key identifier and by the hashes of an OCSP request,
// which look in memory first, answer with the issuer of the change.
func TestRegistry_BuiltBesideInvalidation(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	label := func(row *model.Issuer) string { return row.Label }
	skid := func(row *model.Issuer) string { return row.Skid }
	responder := func(*model.Issuer) string { return ocspProfile }

	tests := []struct {
		name string
		// profile is true when the issuer has a delegated OCSP responder and
		// the change replaces the profile of the responder; otherwise the
		// change is of the settings of the issuer
		profile bool
		// read and arg name the read of the lookup that waits for the change;
		// with no read the caller read the row before the change and the
		// lookup runs after it
		read string
		arg  func(row *model.Issuer) string
		// lookup builds the issuer of the row for the profile
		lookup func(f *heldFixture, row *model.Issuer, profile string) error
	}{
		{
			name: "Resolve by a label",
			read: readFindIssuer,
			arg:  label,
			lookup: func(f *heldFixture, _ *model.Issuer, profile string) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: profile})
				return err
			},
		},
		{
			name: "IssuerBySKID",
			read: readGetIssuerBySKID,
			arg:  skid,
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				_, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
				return err
			},
		},
		{
			name: "IssuerByKeyHash",
			read: readGetIssuerBySKID,
			arg:  skid,
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				// the SHA-1 hash of the key is the key identifier of the row
				issuerCert, err := certutil.ParseFromPEM([]byte(row.Pem))
				if err != nil {
					return err
				}
				_, _, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA1, issuerCert.SubjectKeyId)
				return err
			},
		},
		{
			name:    "the profile of a responder, Resolve",
			profile: true,
			read:    readFindProfile,
			arg:     responder,
			lookup: func(f *heldFixture, _ *model.Issuer, profile string) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: profile})
				return err
			},
		},
		{
			name:    "the profile of a responder, IssuerBySKID",
			profile: true,
			read:    readFindProfile,
			arg:     responder,
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				_, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
				return err
			},
		},
		{
			name:    "the profile of a responder, Issuer",
			profile: true,
			read:    readFindProfile,
			arg:     responder,
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				_, err := f.registry.Issuer(f.ctx, row)
				return err
			},
		},
		{
			name: "Issuer of the CRL publisher",
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				_, published, err := ca.NewCrlPublisher(f.db, f.registry).PublishCrl(f.ctx, row, true)
				if err == nil && !published {
					return assert.AnError
				}
				return err
			},
		},
		{
			name: "Issuer",
			lookup: func(f *heldFixture, row *model.Issuer, _ string) error {
				_, err := f.registry.Issuer(f.ctx, row)
				return err
			},
		},
		{
			name: "Resolve with the row",
			lookup: func(f *heldFixture, row *model.Issuer, profile string) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:   f.org,
					Profile: profile,
					Issuer:  row,
				})
				return err
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row, profile := f.h.issuer, peerProfile
			if tc.profile {
				row, profile = f.responder(), responderPeer
			}
			arg := ""
			if tc.read != "" {
				arg = tc.arg(row)
			}
			// current checks an issuer that a lookup found after the change
			var changed *model.Issuer
			current := func(name string, issuer *authority.Issuer, found *model.Issuer) {
				t.Helper()
				require.Equal(t, row.ID.UInt64(), found.ID.UInt64(), name)
				if tc.profile {
					assert.Equal(t, changedExpiry, responderExpiryOf(t, issuer, ocspProfile), "%s: the profile of the responder", name)
					return
				}
				assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "%s: the row of the change", name)
				assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry(), "%s: the settings of the change", name)
			}

			var err error
			f.beside(t, tc.read, arg, func() {
				err = tc.lookup(f, row, profile)
			}, func() {
				if tc.profile {
					f.profile(f.org, noProject, responderDef(ocspProfile, changedExpiry))
					f.registry.InvalidateProfile(f.org, noProject, ocspProfile)
					return
				}
				changed = f.changeSettings(row)
			})
			require.NoError(t, err, "the lookup answers its request")

			// a hash finds an issuer in memory only: none, or the one of the
			// change
			hashes := f.byHashes(t, row)
			for _, h := range hashes {
				issuer, found, err := h.lookup()
				if err != nil {
					require.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
					continue
				}
				current(h.name, issuer, found)
			}
			issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			require.NoError(t, err)
			current("IssuerBySKID", issuer, found)
			for _, h := range hashes {
				again, found, err := h.lookup()
				require.NoError(t, err, h.name)
				current(h.name, again, found)
				assert.Same(t, issuer, again, "%s: the issuer in memory", h.name)
			}
		})
	}
}

// TestRegistry_BuiltBesideStatus covers the issuer that a lookup builds from
// a row that was read while the issuer was Active, when the issuer is
// archived or destroyed and invalidated before the build ends: the lookup by
// its key identifier answers with the row of the change afterwards, or
// refuses, and a request that names it by its row is refused
func TestRegistry_BuiltBesideStatus(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status pb.IssuerStatus_Enum
		// read names the read of the lookup that waits for the change; with
		// none the caller read the row before the change
		read   string
		lookup func(f *heldFixture, row *model.Issuer) error
		// refused is true when the lookup, which runs after the change with
		// the row of its caller, is refused
		refused bool
		// err is the error of the lookup by the key identifier afterwards
		err error
	}{
		{
			name:   "archived, Resolve by a label",
			status: pb.IssuerStatus_Archived,
			read:   readFindIssuer,
			lookup: func(f *heldFixture, _ *model.Issuer) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
				return err
			},
		},
		{
			name:   "destroyed, Resolve by a label",
			status: pb.IssuerStatus_Destroyed,
			read:   readFindIssuer,
			lookup: func(f *heldFixture, _ *model.Issuer) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
				return err
			},
			err: ca.ErrIssuerNotActive,
		},
		{
			name:   "destroyed, IssuerBySKID",
			status: pb.IssuerStatus_Destroyed,
			read:   readGetIssuerBySKID,
			lookup: func(f *heldFixture, row *model.Issuer) error {
				_, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
				return err
			},
			err: ca.ErrIssuerNotActive,
		},
		{
			name:   "archived, Resolve with the row",
			status: pb.IssuerStatus_Archived,
			lookup: func(f *heldFixture, row *model.Issuer) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:   f.org,
					Profile: peerProfile,
					Issuer:  row,
				})
				return err
			},
			refused: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row := f.h.issuer
			arg := row.Label
			if tc.read == readGetIssuerBySKID {
				arg = row.Skid
			}
			var changed *model.Issuer
			var err error
			f.beside(t, tc.read, arg, func() {
				err = tc.lookup(f, row)
			}, func() {
				changed = f.changeStatus(row, tc.status)
			})
			if tc.refused {
				require.ErrorIs(t, err, ca.ErrIssuerNotActive, "the issuer of the row is not Active any more")
			} else {
				require.NoError(t, err, "the lookup answers its request")
			}

			for _, h := range f.byHashes(t, row) {
				_, found, err := h.lookup()
				if err != nil {
					require.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
					continue
				}
				assert.Equal(t, tc.status, found.Status, "%s: the row of the change", h.name)
			}
			_, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
			assert.Equal(t, tc.status, found.Status)
		})
	}
}
