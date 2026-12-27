// Package appcontainer builds the dependency container of a process: the
// configuration, the DB, the cache, the token parser and signer, the
// authorizer, the clients of the other services and the issuer registry of the
// CA. A dependency is created when it is first asked for, and kept; one that
// could not be created is tried again when it is asked for again, and the last
// error of the token parser is kept for the start (ParserFailure). One that
// holds resources is registered with the closer, which closes them in the
// reverse order: the DB, the cache, the crypto providers of the service, and
// the issuer registry before the key providers of the authorities, which the
// container loads and so closes. The closer waits for the crypto providers of
// a setting to close for a limit only (the longest timeout.shutdown of the
// listeners that are not disabled): one that does not close in time is an
// error of the closer and is left behind, and what is closed after it is
// still closed. The owner of the closer stops what uses them first:
//
//	closer := appcontainer.NewCloser(4)
//	defer closer.Close()
//	container, err := appcontainer.NewContainerFactory(closer).
//		WithConfigurationProvider(func() (*config.Configuration, error) {
//			return cfg, nil
//		}).
//		CreateContainerWithDependencies()
//	if err != nil {
//		return err
//	}
//	return container.Invoke(func(p db.Provider) error {
//		return run(p)
//	})
package appcontainer
