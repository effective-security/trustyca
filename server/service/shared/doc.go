// Package shared contains the helpers that several services use.
//
// BackendLocator returns the backend service (privpb.Backend) that the CA
// and Admin services forward requests to and the AIA its OCSP requests: the one of
// the same process when porto discovery has a privpb.BackendServer, else a
// client of the backend listener created on the first call with the named
// service client.
//
//	backend := shared.NewBackendLocator(server.Discovery, factory, client.ClientNameCA, config.BackendServerName)
//	srv, err := backend.Backend()
//	if err != nil {
//		return err
//	}
//	res, err := srv.SignCertificate(ctx, req)
//
// CallError returns the answer of a service for a call that failed, of the DB
// above all: the type of the error decides the status, never its text, and
// the client gets a fixed message.
//
//	org, err := s.db.GetOrg(ctx, orgID.UInt64())
//	if err != nil {
//		return nil, shared.CallError(ctx, err, "failed to get org")
//	}
package shared
