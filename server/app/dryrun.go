package app

import (
	"cmp"
	"reflect"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/appinit"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/appcontainer"
	"github.com/effective-security/trustyca/server/service"
	"github.com/effective-security/xpki/v2/jwt"
	"go.uber.org/dig"
)

// serviceNotRegistered is the error of gserver.Start (porto, newServer) for a
// service of a listener without a factory. The dry run looks the services up
// itself, since Start opens the addresses of the listener, and refuses one
// with the text of Start: Test_App_DryRun_Start compares the two.
const serviceNotRegistered = "service factory is not registered: %q"

// dryRun checks what a start does after the configuration, as far as that
// starts nothing. In the order of the start it checks the metrics
// (appinit.CheckMetrics), and takes every enabled listener, with the
// functions of its options (serverOptions) and of its services
// (checkServices), and then the tasks (scheduleTasks): a service or a task
// without a factory is refused with the error of the start, and the container
// builds what each of these functions takes, while none is called (checker).
// So a constructor that the start would call there is called, in the same
// order, and what it refuses ends the dry run with the cause of the start:
// dig.RootCause returns the same error for both. The text before the cause
// differs: the start names the listener, the service and its function, and
// the dry run the service, the listener and the function that stands for
// that one, which the container calls "reflect".makeFuncStub.
//
// A constructor that connects when it is called, that loads a crypto provider
// or that changes the process is not called (appcontainer.DryRun): the
// crypto providers of the service, which register PKCS#11 loaders, and the
// token parser and signer over them; the client of a Redis and the
// authorizer over it; the issuer registry, which loads the key providers of
// the authorities. What such a constructor takes is
// built, so a missing seed of the data protection provider is refused, and
// what needs no provider and no connection is checked with the function that
// the constructor runs: the list of the crypto providers and their token
// configuration files, the file of the token provider, the settings of the
// Redis, and the settings of the registry with the list and the files of its
// key providers. Last the dry run opens the DB, when nothing needed it, which
// runs the migrations.
//
// What the function of a factory refuses itself is checked beside it, with
// the function that it runs too: the schedule of a task (scheduleTasks) and
// the size of the cache of the aia service (service.Checks).
//
// After the services of a listener it checks what gserver.Start does then: the
// addresses, the files of its TLS, the identity map and the authz rules
// (checkListener), and asks for the token parser of a listener with a token
// method (checkParser).
//
// It creates no service and no task, and opens no address, and it changes
// nothing of the process: not its environment and not the loaders of xpki. It
// does not check what the loader of a crypto provider refuses, and whether a
// provider has the key that a setting names; whether an address is free; and
// the file of `--cpu-profile`. What the container opened is closed by Close.
func (a *App) dryRun() error {
	err := appinit.CheckMetrics(&a.cfg.Metrics)
	if err != nil {
		return err
	}
	check, err := newChecker(a.container, appcontainer.DryRun(a.cfg))
	if err != nil {
		return err
	}
	for _, name := range serverNames(a.cfg) {
		svcCfg := a.cfg.HTTPServers[name]
		if svcCfg.Disabled {
			continue
		}
		opts, err := a.serverOptions(name, svcCfg, check.invoke)
		if err != nil {
			return err
		}
		err = checkServices(a.cfg, name, svcCfg, check.invoke)
		if err != nil {
			return err
		}
		err = checkListener(name, svcCfg, opts)
		if err != nil {
			return err
		}
		err = checkParser(name, svcCfg, check.invoke)
		if err != nil {
			return err
		}
	}
	err = a.scheduleTasks(check.invoke)
	if err != nil {
		return err
	}
	return a.container.Invoke(func(_ db.Provider) {
		// this will force schema migration check
	})
}

// noServer stands for the server of a listener that a dry run does not
// start. A factory of service.Factories keeps its server for the function it
// returns, which a dry run does not call.
type noServer struct {
	gserver.GServer
}

// checkServices looks up the services of a listener in service.Factories, in
// their order, as gserver.Start does, and gives invoke the function that the
// factory of each returns for the container. After it, where the start calls
// the function, it runs the check of the settings that the function refuses
// itself (service.Checks).
func checkServices(cfg *config.Configuration, name string, svcCfg *gserver.Config, invoke func(fn any) error) error {
	for _, svc := range svcCfg.Services {
		factory := service.Factories[svc]
		if factory == nil {
			return errors.Errorf(serviceNotRegistered, svc)
		}
		err := invoke(factory(noServer{}))
		if err == nil {
			check := service.Checks[svc]
			if check != nil {
				err = check(cfg)
			}
		}
		if err != nil {
			return errors.WithMessagef(err, "service %s of the %s server", svc, name)
		}
	}
	return nil
}

// noParser stands for the token parser, which a dry run does not build:
// gserver.Check only looks whether there is one
type noParser struct {
	jwt.Parser
}

// parserOf returns noParser for a listener with a token method, and nil for
// another one, which gets no parser from gserver.Start either
func parserOf(idm *roles.IdentityMap) jwt.Parser {
	if !parsesTokens(idm) {
		return nil
	}
	return noParser{}
}

// checkListener checks what gserver.Start refuses after the services of a
// listener were made, with the options of the start that need nothing of the
// container (serverOptions). The error is the one of the start, which Run
// returns in the same way: a file that cannot be read has its setting and not
// its path.
//
// The parser is another check (checkParser). gserver.Start asks for it between
// the files of the TLS and the identity map, so of a listener with both an
// invalid identity map and a parser that fails, the start names the parser and
// the dry run the map.
func checkListener(name string, svcCfg *gserver.Config, opts []gserver.Option) error {
	err := gserver.Check(svcCfg, parserOf(svcCfg.IdentityMap), opts...)
	return config.UnreadPathError(serverTLSFiles(name, svcCfg.ServerTLS), err)
}

// checker takes the place of the container in a dry run: it has the
// container build what a function takes, and does not call the function.
// The types with a stand-in (appcontainer.DryRun) are not built: the check of
// the stand-in is a constructor of a scope of the container, of a type that
// stands for the one that is not built, so the container calls it once, after
// it built what the check takes, as it would call the constructor of the type,
// and its error is one of the container, with the cause that dig.RootCause
// returns.
//
// The checker sees the parameters of the functions it is given. It does not
// see what a constructor of the container takes: one that takes a type with
// a stand-in has a stand-in itself (appcontainer.DryRun, where TestDryRun
// checks it).
type checker struct {
	// scope has the constructors of the stand-ins; what else they take is
	// built by the container, which keeps it
	scope *dig.Scope
	// standIns has, by a type that is not built, the type that stands for it
	standIns map[reflect.Type]reflect.Type
}

// dryRunScope is the name of the scope of the container with the stand-ins
const dryRunScope = "dry-run"

// errorType is the type of the last result of a constructor
var errorType = reflect.TypeFor[error]()

// newChecker returns a checker over the container that builds every type but
// those of the stand-ins
func newChecker(container *dig.Container, standIns []appcontainer.StandIn) (*checker, error) {
	c := &checker{
		scope:    container.Scope(dryRunScope),
		standIns: make(map[reflect.Type]reflect.Type),
	}
	for _, s := range standIns {
		for _, typ := range s.Types {
			// a type of its own, which names the one it stands for
			c.standIns[typ] = reflect.StructOf([]reflect.StructField{
				{
					Name: "NotBuilt",
					Type: typ,
				},
			})
		}
	}
	for _, s := range standIns {
		check := reflect.ValueOf(s.Check)
		if check.Kind() != reflect.Func || check.Type().IsVariadic() {
			return nil, errors.Errorf("the check of the stand-in of %v is not a function of the container", s.Types)
		}
		constructor, err := c.constructor(s.Types, check)
		if err != nil {
			return nil, errors.WithMessagef(err, "the stand-in of %v", s.Types)
		}
		err = c.scope.Provide(constructor)
		if err != nil {
			return nil, errors.Wrapf(err, "the stand-in of %v", s.Types)
		}
	}
	return c, nil
}

// constructor returns the constructor of what stands for the types: the
// container gives it what check takes, and it calls check, with the zero
// value of a type that is not built
func (c *checker) constructor(types []reflect.Type, check reflect.Value) (any, error) {
	checkType := check.Type()
	params, err := c.parameters(checkType)
	if err != nil {
		return nil, err
	}
	out := make([]reflect.Type, 0, len(types)+1)
	for _, typ := range types {
		out = append(out, c.standIns[typ])
	}
	out = append(out, errorType)

	fn := reflect.MakeFunc(
		reflect.FuncOf(params, out, false),
		func(in []reflect.Value) []reflect.Value {
			args := make([]reflect.Value, len(in))
			for i, arg := range in {
				args[i] = arg
				if param := checkType.In(i); param != arg.Type() {
					args[i] = reflect.Zero(param)
				}
			}
			results := make([]reflect.Value, len(out))
			for i, typ := range out {
				results[i] = reflect.Zero(typ)
			}
			returned := check.Call(args)
			if count := len(returned); count > 0 && returned[count-1].Type() == errorType {
				results[len(out)-1] = returned[count-1]
			}
			return results
		},
	)
	return fn.Interface(), nil
}

// invoke has the container build what fn takes, the function that a factory
// of a service or of a task returns for the container, and does not call fn.
// It is the Invoke of the container for a dry run.
func (c *checker) invoke(fn any) error {
	stub, err := c.dependencies(fn)
	if err != nil {
		return err
	}
	return c.scope.Invoke(stub)
}

// dependencies returns a function for the Invoke of the container in the
// place of fn: it does nothing, and it takes what fn takes, so the container
// builds that, in the same order. What is no function is returned as it is,
// for the container to refuse.
func (c *checker) dependencies(fn any) (any, error) {
	typ := reflect.TypeOf(fn)
	if typ == nil || typ.Kind() != reflect.Func {
		return fn, nil
	}
	params, err := c.parameters(typ)
	if err != nil {
		return nil, err
	}
	stub := reflect.MakeFunc(
		reflect.FuncOf(params, nil, false),
		func([]reflect.Value) []reflect.Value {
			return nil
		},
	)
	return stub.Interface(), nil
}

// parameters returns the types of what the container gives a function when
// it invokes it, with the type that stands for one that is not built: its
// parameters, less a variadic one, which the container gives nothing. A
// parameter object (dig.In) is refused: the container would build its
// fields, a type that is not to be built among them.
func (c *checker) parameters(fn reflect.Type) ([]reflect.Type, error) {
	count := fn.NumIn()
	if fn.IsVariadic() {
		count--
	}
	params := make([]reflect.Type, count)
	for i := range count {
		param := fn.In(i)
		if dig.IsIn(param) {
			return nil, errors.Errorf("the dry run does not take the parameter object %v (dig.In) of %v: list its fields as parameters", param, fn)
		}
		params[i] = cmp.Or(c.standIns[param], param)
	}
	return params, nil
}
