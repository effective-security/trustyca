// Package backend implements the backend service (privpb.Backend): the CA
// of the service identities and the signing plane (DESIGN.md section 2.1).
// It serves every method of pb.CA with the org of the request named
// explicitly (the privpb copies of the pb.CA requests), owns the issuer
// registry and the CRL publisher of internal/ca, and is served by the
// backend listener only, to service identities over mTLS.
//
// The CA service of the tenants (server/service/ca) forwards every call
// here with the org of the caller's token and the caller's context: in
// process when both run in one process, else over gRPC, where the backend
// interceptor authorizes the forwarded caller again. Admin forwards operator
// requests with their explicit scope and the identity of the person.
// The RA calls directly with an explicit org. AIA calls SignOCSP.
// A method runs as its caller and checks the tenant scope of the request and of the rows it reaches (tenantScope).
//
// GetServerMetadata answers the public addresses the deployment configures
// for its issuers (`ca.issuer_urls`) and whether it takes key providers of
// orgs (`ca.org_key_providers`), and the settings of an issuer name one of
// the listed URL templates when the deployment lists them: the same check
// for a direct call and for a ceremony (DESIGN.md section 5.6). An issuer
// reports the addresses that the deployment does not list and those that a
// renewal does not inherit, the CA profile that signed its certificate and
// its key.
//
// The service is built by its Factory from the app container; a test calls
// it directly:
//
//	svc := backend.New(caDb, orgsDb, authorizer, registry)
//	res, err := svc.SignCertificate(ctx, &privpb.SignCertificateRequest{
//		OrgID:   orgID,
//		Profile: "server",
//		Request: csrPEM,
//	})
package backend
