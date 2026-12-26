// Package orgs implements the Orgs service (pb.Orgs) of the wfe listener:
// the orgs, projects, members, invitations, API keys and audit events of
// the org selected in the caller's token. The requests carry no OrgID.
//
// The service is built by its Factory from the app container. It tells the
// auth services of its process, which it finds in the discovery of the
// server as a LoginAdmission, when an invitation admits an address to the
// login by email.
package orgs
