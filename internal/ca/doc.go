// Package ca is the core of the Certification Authority: it resolves the
// issuer and the profile that serve a tenant request, builds authority
// issuers from the issuer rows and their keys, creates and imports issuers,
// signs the certificate of a CA of another tier, and publishes CRLs. Every
// issuer, trust anchor and profile belongs to an org: a deployment starts
// with none, and the orgs make theirs (DESIGN.md section 5).
//
// The Registry is the entry point of the signing services. Every lookup
// names its tenant scope and the built issuers are cached by row ID, so the
// labels of different orgs and projects never collide (DESIGN.md sections
// 5 and 6):
//
//	kms, err := ca.NewKeyProvider("issuing", "KMS of the issuing authorities",
//		cryptoProvider, []string{"Issuing"}, nil)
//	keys, err := ca.NewKeys([]*ca.KeyProvider{kms}, dataProtection)
//	registry := ca.NewRegistry(caDb, keys, ca.Options{TTL: 5 * time.Minute})
//
//	res, err := registry.Resolve(ctx, &ca.ResolveRequest{
//		OrgID:     orgID,
//		ProjectID: projectID,
//		Profile:   "server",
//	})
//	if err != nil {
//		// errors.Is(err, ca.ErrProfileNotFound), ca.ErrIssuerNotFound, ...
//	}
//	rec := &ca.CertificateRecord{
//		OrgID:     orgID,
//		ProjectID: projectID,
//		Profile:   "server",
//	}
//	req := csr.SignRequest{
//		Request: csrPEM,
//		Profile: res.ProfileName,
//	}
//	checked, err := ca.PreviewCertificate(res, rec, req)
//	if err != nil {
//		// the issuer or the row of the certificate refuses the request:
//		// nothing was signed
//		return nil, err
//	}
//	row, err := checked.Sign(ctx)
//
// PreviewCertificate builds the certificate the issuer would sign, without a
// signature, and validates the row that would be stored for it; Sign signs
// that certificate, with the validity that was checked, and the caller
// stores the row it returns with its issue event
// (db.CaDb.RegisterCertificate).
//
// What builds a registry closes it, after it stopped what uses it: Close
// ends the goroutines of the caches, drops what they hold and closes the key
// providers of the orgs that the lookups loaded. It waits for those providers
// for a limit (OrgKeyProvidersConfig.CloseTimeout, DefaultCloseTimeout
// without one) and leaves one that has not closed by then behind, with
// ErrCloseTimeout for it in its error: the end of a process does not wait for
// a provider that gets no answer. A lookup then fails with
// ErrRegistryClosed, and nothing is built again. The key providers given to
// NewKeys are not closed by the registry: what loaded them closes them
// after it:
//
//	err = registry.Close()
//	if closer, ok := cryptoProvider.(io.Closer); ok {
//		err = errors.Join(err, closer.Close())
//	}
//
// Keys holds the key providers of the authorities, in their order of
// preference: Keys.Provider returns the one an issuer of an org and an
// authority type keeps its key in, by name or the first that admits them. It
// generates the key of a new issuer in that provider, or wraps a software
// key with the data protection provider, and loads the key of a row;
// NewRootIssuer, NewSignedIssuer, NewPendingIssuer, ImportIssuer and
// ActivatedIssuer build the rows the service registers, and SignSubordinate
// signs the request of a CA whose key is in another tier. The first three
// make the key before the certificate request, and return a row that the
// registry validates when it stores it: PreviewRootIssuer,
// PreviewSignedIssuer and PreviewPendingIssuer build the same request,
// certificate and row without a key in the provider, and validate the row,
// so a caller runs the preview first and makes no key for a request that it
// refuses:
//
//	if _, err := ca.PreviewPendingIssuer(ctx, req); err != nil {
//		// an invalid SAN, extension or subject: no key was made
//		return nil, err
//	}
//	row, err := keys.NewPendingIssuer(ctx, req)
//
// The previews of an issuer that a parent signs and of a Pending issuer sign
// their request with a throwaway key of the process, one for each key
// algorithm and size, which is in no provider and which no issuer gets.
//
// OrgKeyProviders are the key providers the orgs bring, each an account of a
// cloud KMS that is signed in to with the credentials of the org. A provider
// is selected by the ID of its row in the org of the issuer, never by a key
// URI (Documentation/design/authorities.md section 6.3):
//
//	own, err := ca.NewOrgKeyProviders(caDb, dataProtection, ca.OrgKeyProvidersConfig{Enabled: true})
//	keys.SetOrgProviders(own)
//	providers, err := keys.Providers(ctx, orgID, pb.AuthorityType_Issuing) // those of the org first
//
// The registry of the keys closes them (Registry.Close); without a registry
// their owner calls OrgKeyProviders.Close.
//
// Catalog is the profile catalog of a deployment: the templates an org
// copies its profiles from. A template signs nothing, and the registry never
// resolves one; Catalog.Profile returns the definition of a copy, which the
// service registers as a profile of the org:
//
//	catalog, err := ca.LoadCatalog("/etc/trustyca/profiles")
//	registry := ca.NewRegistry(caDb, keys, ca.Options{Catalog: catalog})
//
//	def, err := registry.Catalog().Profile("server", &pb.CertProfile{
//		Label:       "web",
//		IssuerLabel: "issuing",
//	})
//	if err != nil {
//		// errors.Is(err, ca.ErrTemplateNotFound)
//	}
//
// IssuerURLs are the public addresses the issuers of a deployment put in
// the certificates they sign: for each of the AIA issuer certificate, the
// OCSP responder and the CRL distribution point, the URL template the
// deployment offers and the ones the settings of an issuer may name. They
// come from the configuration only, and the service refuses the settings of
// an issuer that name another address (DESIGN.md section 5.6):
//
//	urls, err := ca.NewIssuerURLs(ca.IssuerURLsConfig{
//		AIA: ca.URLTemplates{
//			Default: "http://aia.example.com/v1/cert/:ISSUER_ID",
//			Allowed: []string{"http://aia.example.com/v1/cert/:ISSUER_ID"},
//		},
//	})
//	registry := ca.NewRegistry(caDb, keys, ca.Options{IssuerURLs: urls})
//
//	metadata := registry.IssuerURLs().Pb() // what GetServerMetadata answers
//	err = registry.IssuerURLs().Check(req.Config, nil)
//	if err != nil {
//		// errors.Is(err, ca.ErrURLNotAllowed)
//	}
//
// CrlPublisher signs and stores the CRLs of the issuers that sign CRLs: an
// issuer whose certificate has no cRLSign key usage publishes none
// (ErrIssuerNoCRLSign), as the CAs of a STIR/SHAKEN authority.
package ca
