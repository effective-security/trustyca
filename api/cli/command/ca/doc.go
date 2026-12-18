// Package ca holds the `trustyca ca` commands: the CA of the org of the
// login (pb.CA on the wfe). A request carries no org: the server takes it
// from the token, so a user selects the org first with `trustyca auth org`
// and names a project, when the rows belong to one, with --project. The
// roles of the methods apply: an Admin of the org or of the project makes
// its issuers and profiles, a Security officer approves its ceremonies,
// and a User signs and revokes its certificates.
//
// `trustycactl ca` has the same commands for an operator, with --org to
// name any org. The two trees share their flags (internal/cliflags).
//
//	trustyca auth org <org ID>
//	trustyca ca profile register --project <ID> --template root_ca
//	trustyca ca issuer register --project <ID> --label root --type Root \
//	    --cn "Example Root CA" --profile root_ca --ceremony
//	trustyca ca ceremony execute --project <ID> <ceremony ID>
package ca
