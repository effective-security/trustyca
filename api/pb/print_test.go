package pb_test

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	sync "sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/x/format"
	"github.com/effective-security/x/print"
	"github.com/stretchr/testify/require"
)

func TestPrintPb(t *testing.T) {
	t.Parallel()
	pb.RegisterPrintOnce()

	lock := sync.Mutex{}
	results := []struct {
		name string
		out  string
	}{}

	t.Cleanup(func() {
		sort.SliceStable(results, func(i, j int) bool {
			return results[i].name < results[j].name
		})
		var got bytes.Buffer
		for _, r := range results {
			got.WriteString("\n- " + r.name + ":\n\n" + r.out + "\n")
		}
		want, err := os.ReadFile(filepath.Join("testdata", "print.txt"))
		require.NoError(t, err)
		require.Equal(t, string(want), got.String())
	})

	capturePrint := func(val any) {
		w := bytes.NewBuffer([]byte{})
		print.Print(w, val)
		out := w.String()

		typ := reflect.TypeOf(val)
		name := ""
		if typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
			name = typ.Name()
		} else if typ.Kind() == reflect.Slice {
			elem := typ.Elem()
			if elem.Kind() == reflect.Pointer {
				elem = elem.Elem()
			}
			name = "[]" + elem.Name()
		} else {
			name = typ.Name()
		}

		lock.Lock()
		results = append(results, struct {
			name string
			out  string
		}{name: name, out: out})
		lock.Unlock()
	}
	format.NowFunc = func() time.Time {
		return time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	}
	defer func() {
		format.NowFunc = time.Now
	}()

	t.Run("KVPair", func(t *testing.T) {
		t.Parallel()
		kv := &pb.KVPair{
			Key:   "test",
			Value: "test",
		}
		capturePrint(kv)
	})

	t.Run("LoginInfo", func(t *testing.T) {
		t.Parallel()
		loginInfo := &pb.LoginInfo{
			ID:    "1",
			Name:  "Test User",
			Email: "test@example.com",
		}
		capturePrint(loginInfo)

		loginInfos := []*pb.LoginInfo{loginInfo}
		capturePrint(loginInfos)
	})

	t.Run("CallerStatusResponse", func(t *testing.T) {
		t.Parallel()
		callerStatusResponse := &pb.CallerStatusResponse{
			Subject: "test",
			Role:    "Admin",
			Claims: []*pb.KVPair{
				{
					Key:   "test",
					Value: "test",
				},
				{
					Key:   "test2",
					Value: "test2",
				},
			},
		}
		capturePrint(callerStatusResponse)
	})

	t.Run("IssuersResponse", func(t *testing.T) {
		t.Parallel()
		// an address that the deployment does not list
		old := &pb.Issuer{
			ID:           "10",
			OrgID:        "5",
			Label:        "old",
			Type:         pb.AuthorityType_Issuing,
			Status:       pb.IssuerStatus_Active,
			CrlSign:      true,
			Config:       &pb.IssuerConfig{AiaURL: "http://old.example.com/ca.crt"},
			UnlistedURLs: []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL, pb.IssuerURLField_CrlURL},
			// what a renewal starts from, and the address it does not take
			CAProfile: "issuing_ca",
			KeySpec: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 384,
			},
			UninheritedURLs: []pb.IssuerURLField_Enum{pb.IssuerURLField_AiaURL},
		}
		capturePrint(old)
		// a key the server does not make: the renewal has to choose one
		capturePrint(&pb.Issuer{
			ID:      "12",
			OrgID:   "5",
			Label:   "imported",
			Type:    pb.AuthorityType_Root,
			Status:  pb.IssuerStatus_Active,
			CrlSign: true,
			KeySpec: &pb.KeySpec{
				Algo: "ECDSA",
				Size: 521,
			},
			KeySpecUnsupported: true,
		})
		issuers := []*pb.Issuer{
			old,
			{
				ID:     "11",
				OrgID:  "5",
				Label:  "new",
				Type:   pb.AuthorityType_Issuing,
				Status: pb.IssuerStatus_Active,
			},
		}
		capturePrint(&pb.IssuersResponse{Issuers: issuers})
		capturePrint(&pb.IssuersResponse{
			Issuers:       issuers[1:],
			URLsUnchecked: true,
		})
	})

	t.Run("KeyProvidersResponse", func(t *testing.T) {
		t.Parallel()
		capturePrint(&pb.KeyProvidersResponse{
			Providers: []*pb.KeyProvider{
				{
					Name:           "root",
					Description:    "HSM of the root and intermediate authorities",
					Kind:           pb.KeyProviderKind_PKCS11,
					Manufacturer:   "SoftHSM",
					AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate},
				},
				{
					Name:           "issuing",
					Description:    "KMS of the issuing authorities",
					Kind:           pb.KeyProviderKind_KMS,
					Manufacturer:   "GCPKMS",
					AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_ShakenDelegated},
				},
				{
					Name:         "inmem",
					Kind:         pb.KeyProviderKind_Software,
					Manufacturer: "inmem",
				},
			},
		})
	})

	t.Run("OrgKeyProvider", func(t *testing.T) {
		t.Parallel()
		aws := &pb.OrgKeyProvider{
			ID:             "70",
			OrgID:          "5",
			Name:           "own-kms",
			Description:    "the KMS of the org",
			Cloud:          pb.KeyProviderCloud_AWS,
			Status:         pb.KeyProviderStatus_Active,
			AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing},
			Region:         "us-west-2",
			Identity:       "arn:aws:iam::123456789012:role/trustyca",
			ExternalID:     "0a1b2c3d",
			TrustPolicy:    "{\n  \"Version\": \"2012-10-17\"\n}",
			Manufacturer:   "AWSKMS",
			Model:          "kp-70",
			VerifiedAt:     "2026-01-02T00:00:00Z",
			CreatedAt:      "2026-01-01T00:00:00Z",
			UpdatedAt:      "2026-01-02T00:00:00Z",
		}
		capturePrint(aws)
		capturePrint(&pb.OrgKeyProvidersResponse{
			Providers: []*pb.OrgKeyProvider{
				aws,
				{
					ID:      "71",
					Name:    "google",
					Cloud:   pb.KeyProviderCloud_GCP,
					Status:  pb.KeyProviderStatus_Pending,
					KeyRing: "projects/acme/locations/global/keyRings/ca",
				},
			},
		})
		// a role that was checked after its verification
		open := &pb.OrgKeyProvider{
			ID:         "72",
			Name:       "open",
			Cloud:      pb.KeyProviderCloud_AWS,
			Status:     pb.KeyProviderStatus_Active,
			Region:     "us-west-2",
			Identity:   "arn:aws:iam::123456789012:role/trustyca",
			VerifiedAt: "2026-01-02T00:00:00Z",
			RoleCheck:  pb.KeyProviderCheck_Open,
			CheckedAt:  "2026-01-03T00:00:00Z",
		}
		capturePrint(open)
		capturePrint(&pb.OrgKeyProvidersResponse{Providers: []*pb.OrgKeyProvider{aws, open}})
	})

	t.Run("ServerMetadata", func(t *testing.T) {
		t.Parallel()
		capturePrint(&pb.ServerMetadata{
			IssuerURLs: &pb.IssuerURLs{
				AiaURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Restricted,
					Default: "http://aia.example.com/v1/cert/:ISSUER_ID",
					Allowed: []string{
						"http://aia.example.com/v1/cert/:ISSUER_ID",
						"http://pki.example.com/ca/:ISSUER_ID.crt",
					},
				},
				OcspURL: &pb.IssuerURLTemplates{
					Mode: pb.IssuerURLMode_Unconfigured,
				},
				CrlURL: &pb.IssuerURLTemplates{
					Mode:    pb.IssuerURLMode_Suggested,
					Default: "http://aia.example.com/v1/crl/:ISSUER_ID",
				},
			},
			OrgKeyProviders: &pb.OrgKeyProvidersMetadata{
				Enabled: true,
				Providers: []*pb.OrgKeyProviderOption{
					{
						Cloud:        pb.KeyProviderCloud_AWS,
						Manufacturer: "AWSKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_Role,
							pb.KeyProviderCredentialForm_AccessKey,
						},
					},
					{
						Cloud:        pb.KeyProviderCloud_GCP,
						Manufacturer: "GCPKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_ServiceAccountKey,
						},
					},
				},
			},
		})
		// a server without a principal for the roles, built without the
		// provider of a cloud
		capturePrint(&pb.ServerMetadata{
			OrgKeyProviders: &pb.OrgKeyProvidersMetadata{
				Enabled: true,
				Providers: []*pb.OrgKeyProviderOption{
					{
						Cloud:        pb.KeyProviderCloud_AWS,
						Manufacturer: "AWSKMS",
						Forms: []pb.KeyProviderCredentialForm_Enum{
							pb.KeyProviderCredentialForm_AccessKey,
						},
					},
				},
			},
		})
		// a server that takes no key providers of orgs says so, and one
		// that does not report them says nothing
		capturePrint(&pb.ServerMetadata{
			OrgKeyProviders: &pb.OrgKeyProvidersMetadata{},
		})
		capturePrint(&pb.ServerMetadata{})
	})

	t.Run("ProfileTemplatesResponse", func(t *testing.T) {
		t.Parallel()
		capturePrint(&pb.ProfileTemplatesResponse{
			Templates: []*pb.CertProfile{
				{
					Label:       "l1_ca",
					Description: "L1 CA, signs issuing CAs only",
					Usages:      []string{"cert sign", "crl sign"},
					Expiry:      "87600h0m0s",
					CAConstraint: &pb.CAConstraint{
						IsCA:       true,
						MaxPathLen: 1,
					},
				},
				{
					Label:       "ocsp",
					IssuerLabel: "*",
					Description: "Delegated OCSP responder certificate",
					Usages:      []string{"digital signature", "ocsp signing"},
					Expiry:      "168h0m0s",
				},
			},
		})
		capturePrint(&pb.ProfileTemplatesResponse{})
	})

	t.Run("CertProfile", func(t *testing.T) {
		t.Parallel()
		// the copy of a template names it
		capturePrint(&pb.CertProfile{
			ID:                "20",
			OrgID:             "5",
			Label:             "web",
			IssuerLabel:       "issuing",
			Description:       "TLS server certificate",
			Template:          "server",
			Usages:            []string{"signing", "server auth"},
			Expiry:            "2160h",
			Backdate:          "30m",
			AllowedExtensions: []string{"2.5.29.17"},
			Status:            pb.ItemStatus_Active,
			CreatedAt:         "2026-01-01T00:00:00Z",
		})
	})

	t.Run("SummaryResponse", func(t *testing.T) {
		t.Parallel()
		capturePrint(&pb.SummaryResponse{
			At: "2026-03-01T00:00:00Z",
			Issuers: []*pb.IssuerStatusCount{
				{Status: pb.IssuerStatus_Pending, Count: 1},
				{Status: pb.IssuerStatus_Active, Count: 3},
			},
			Certificates: []*pb.CertificateStatusCount{
				{Status: pb.CertificateStatus_Active, Count: 120},
				{Status: pb.CertificateStatus_Revoked, Count: 2},
			},
			Expiring: []*pb.ExpiryBucket{
				{Days: 7, Count: 1},
				{Days: 30, Count: 5},
			},
			Crls: &pb.CrlCounts{
				Issuers: 3,
				Current: 2,
				Missing: 1,
			},
		})
	})

	t.Run("Membership", func(t *testing.T) {
		t.Parallel()
		membership := &pb.Membership{
			ID:     "1",
			UserID: "3",
			Role:   pb.Role_Admin,
		}
		capturePrint(membership)

		invite := &pb.Invite{
			ID:    "2",
			Email: "test@example.com",
			Role:  pb.Role_Admin,
		}
		capturePrint(invite)

		value := &pb.MembersResponse{
			Memberships: []*pb.Membership{membership},
			Invites:     []*pb.Invite{invite},
		}
		capturePrint(value)

		value2 := &pb.UserMemberships{
			Memberships: []*pb.Membership{membership},
		}
		capturePrint(value2)
	})

	t.Run("AddMemberResponse", func(t *testing.T) {
		t.Parallel()

		invite := &pb.Invite{
			ID:    "2",
			Email: "test@example.com",
			Role:  pb.Role_Admin,
		}
		membership := &pb.Membership{
			ID:     "1",
			UserID: "3",
			Role:   pb.Role_Admin,
		}

		response := &pb.AddMemberResponse{
			Membership: membership,
			Invite:     invite,
		}
		capturePrint(response)
	})

	t.Run("Org", func(t *testing.T) {
		t.Parallel()
		org := &pb.Org{
			ID:     "1",
			Name:   "Test Org",
			Status: pb.ItemStatus_Active,
		}
		capturePrint(org)

		value := &pb.OrgsResponse{
			Orgs: []*pb.Org{org},
		}
		capturePrint(value)
	})

	t.Run("UserOrgsResponse", func(t *testing.T) {
		t.Parallel()
		userOrgsResponse := &pb.UserOrgsResponse{
			Orgs: []*pb.OrgAccess{
				{
					OrgID:        "1",
					OrgAlias:     "test-org",
					OrgName:      "Test Org",
					Role:         pb.Role_Admin,
					RoleSource:   pb.RoleSource_Direct,
					ExplicitRole: pb.Role_Admin,
				},
			},
		}
		capturePrint(userOrgsResponse)
	})

	t.Run("Project", func(t *testing.T) {
		t.Parallel()
		project := &pb.Project{
			ID:     "1",
			Alias:  "test-project",
			Name:   "Test Project",
			Status: pb.ItemStatus_Active,
		}
		capturePrint(project)
	})

	t.Run("ProjectsResponse", func(t *testing.T) {
		t.Parallel()
		project := &pb.Project{
			ID:     "1",
			Alias:  "test-project",
			Name:   "Test Project",
			Status: pb.ItemStatus_Active,
		}
		projectsResponse := &pb.ProjectsResponse{
			Projects: []*pb.Project{project},
		}
		capturePrint(projectsResponse)
	})

	t.Run("Token", func(t *testing.T) {
		t.Parallel()
		token := &pb.Token{
			AccessToken: "test-token",
			Jkt:         "test-jkt",
			Issuer:      "test-issuer",
			Audience:    "test-audience",
		}
		capturePrint(token)
	})

	t.Run("UserInfo", func(t *testing.T) {
		t.Parallel()
		userInfo := &pb.UserInfo{
			Email: "test@example.com",
		}
		capturePrint(userInfo)
	})

	t.Run("UserTokenResponse", func(t *testing.T) {
		t.Parallel()
		userTokenResponse := &pb.UserTokenResponse{
			Token: &pb.Token{
				AccessToken: "test-token",
			},
			UserInfo: &pb.UserInfo{
				Email: "test@example.com",
				Orgs: map[string]string{
					"1": "Admin",
				},
			},
		}
		capturePrint(userTokenResponse)
	})

	t.Run("Ceremony", func(t *testing.T) {
		t.Parallel()
		const digest = "9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f"
		// a signing step that waits for its second approval
		pending := &pb.Ceremony{
			ID:          "60",
			OrgID:       "5",
			ProjectID:   "7",
			Type:        pb.CeremonyType_IssuerCertificate,
			Status:      pb.CeremonyStatus_Pending,
			Label:       "l1",
			Description: "the issuing CA of the dev org",
			Digest:      digest,
			Required:    2,
			Approvals: []*pb.CeremonyApproval{
				{
					Principal: "user:42",
					Email:     "admin@example.com",
					Decision:  pb.ApprovalDecision_Approved,
					Digest:    digest,
					CreatedAt: "2026-03-01T10:00:00Z",
				},
			},
			RequestedBy: "42",
			Requester:   "admin@example.com",
			Preview: &pb.CeremonyPreview{
				Subject:            "CN=Corp Issuing CA",
				Issuer:             "CN=Corp L1 CA",
				NotBefore:          "2026-03-01T09:30:00Z",
				NotAfter:           "2031-03-01T10:00:00Z",
				KeyUsages:          []string{"cert sign", "crl sign"},
				IsCA:               true,
				IssuerURLs:         []string{"http://aia.example.com/v1/cert/0a1b"},
				CrlURLs:            []string{"http://aia.example.com/v1/crl/0a1b"},
				KeyAlgorithm:       "ECDSA 256",
				SignatureAlgorithm: "ECDSA-SHA384",
				SignerID:           "10",
				SignerLabel:        "l1",
				Profile:            "issuing_ca",
				RequestSha256:      "5e9d11a0",
			},
			Request:   `{"OrgID":"5","ProjectID":"7","IssuerID":"10","Profile":"issuing_ca"}`,
			ExpiresAt: "2026-03-08T10:00:00Z",
			CreatedAt: "2026-03-01T10:00:00Z",
			UpdatedAt: "2026-03-01T10:00:00Z",
		}
		capturePrint(pending)

		// a ceremony whose execution failed, without a certificate to show
		failed := &pb.Ceremony{
			ID:       "61",
			OrgID:    "5",
			Type:     pb.CeremonyType_PolicyChange,
			Status:   pb.CeremonyStatus_Failed,
			Label:    "approval policy",
			Digest:   digest,
			Required: 2,
			Approvals: []*pb.CeremonyApproval{
				{Principal: "user:42", Email: "owner@example.com", Decision: pb.ApprovalDecision_Approved},
				{Principal: "user:44", Email: "security@example.com", Decision: pb.ApprovalDecision_Approved, Comment: "agreed"},
				{Principal: "user:45", Email: "admin@example.com", Decision: pb.ApprovalDecision_Rejected},
			},
			Requester:  "owner@example.com",
			Preview:    &pb.CeremonyPreview{},
			Error:      "the policy asks for 4 approvals and 3 members can approve at the scope",
			ExecutedAt: "2026-03-02T10:00:00Z",
			ExecutedBy: "owner@example.com",
			ExpiresAt:  "2026-03-08T10:00:00Z",
			CreatedAt:  "2026-03-01T10:00:00Z",
			UpdatedAt:  "2026-03-02T10:00:00Z",
		}
		capturePrint(&pb.CeremoniesResponse{
			Ceremonies: []*pb.Ceremony{failed, pending},
			NextPage:   &pb.NextPage{Cursor: "next-cursor"},
		})

		// an activation shows the digest of the certificate it installs
		capturePrint(&pb.CeremonyPreview{
			Subject:     "CN=Corp Issuing CA",
			IsCA:        true,
			PathLen:     0,
			IssuerID:    "11",
			IssuerLabel: "issuing",
			KeyProvider: "issuing",
			Sha256:      "ab12cd34",
		})

		// a renewal shows the issuer it archives
		capturePrint(&pb.CeremonyPreview{
			Subject:       "CN=Corp Issuing CA 2",
			IsCA:          true,
			IssuerID:      "102",
			IssuerLabel:   "issuing",
			Sha256:        "ab12cd35",
			ReplaceID:     "101",
			ReplaceSha256: "ab12cd34",
		})

		// the key of a Pending issuer shows the Active issuer of its label
		capturePrint(&pb.CeremonyPreview{
			Subject:      "CN=Corp Issuing CA 3",
			IsCA:         true,
			PathLen:      -1,
			KeyAlgorithm: "ECDSA 384",
			IssuerLabel:  "issuing",
			KeyProvider:  "issuing",
			ActiveID:     "102",
			ActiveSha256: "ab12cd35",
		})

		policy := &pb.ApprovalPolicy{
			OrgID:       "5",
			ProjectID:   "7",
			Approvals:   2,
			CeremonyTTL: "168h0m0s",
			UpdatedAt:   "2026-03-01T00:00:00Z",
		}
		capturePrint(policy)
		capturePrint(&pb.ExecuteCeremonyResponse{
			Ceremony: failed,
			Policy: &pb.ApprovalPolicy{
				OrgID:       "5",
				Approvals:   1,
				CeremonyTTL: "168h0m0s",
			},
		})
	})

	t.Run("APIKey", func(t *testing.T) {
		t.Parallel()
		apiKey := &pb.APIKey{
			ID:        "1",
			OrgID:     "1",
			ProjectID: "1",
			Label:     "Test API Key",
		}
		capturePrint(apiKey)

		apiKeysResponse := &pb.APIKeysResponse{
			APIKeys: []*pb.APIKey{apiKey},
		}
		capturePrint(apiKeysResponse)
	})
}
