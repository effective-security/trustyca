// Package service lists the services of the listeners by the names that the
// configuration gives them: Factories has the factory of each one, which
// gserver.Start of porto calls for the `services` of a listener.
//
//	server, err := gserver.Start(name, cfg, container, service.Factories, opts...)
//
// A factory does nothing but return the function that the container invokes with
// what the service takes. A dry run of the app calls the factory and not that
// function, so a setting that the function refuses itself has a check in Checks,
// which both run.
package service
