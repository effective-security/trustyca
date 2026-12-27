// Package appcontainer builds the dependency container of a process: the
// configuration, the DB, the cache, the token parser and signer, the
// authorizer, the clients of the other services and the issuer registry of the
// CA. A dependency is created when it is first asked for, and one that holds
// resources is registered with the closer, which closes them in the reverse
// order: the DB, the cache, the crypto providers of the service, and the
// issuer registry before the key providers of the authorities, which the
// container loads and so closes. The owner of the closer stops what uses
// them first:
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
