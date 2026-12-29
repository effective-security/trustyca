package app

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/appinit"
	appinitCfg "github.com/effective-security/porto/pkg/appinit/config"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/api/version"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/trustyca/server/appcontainer"
	"github.com/effective-security/trustyca/server/service"
	"github.com/effective-security/trustyca/server/service/auth"
	trustyTasks "github.com/effective-security/trustyca/server/tasks"
	"github.com/effective-security/x/netutil"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"go.uber.org/dig"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server", "app")

const (
	// tasksStopTimeout is how long the shutdown waits for the task runs in
	// flight, once the servers are closed
	tasksStopTimeout = 10 * time.Second
	// tasksPollInterval is how often the shutdown checks these runs
	tasksPollInterval = 10 * time.Millisecond
	// stopGrace is how long the process stays after the servers are closed,
	// the wait for the tasks included
	stopGrace = 3 * time.Second

	// settingServerTLS is the `server_tls` of a listener, by its name, for
	// the names of its settings in an error
	settingServerTLS = "servers.%s.server_tls."
)

// appFlags specifies application flags
type appFlags struct {
	appinit.LogConfig
	appinit.Flags

	PromAddr           string   `help:"Address for Prometheus metrics end point"`
	HostName           []string `help:"hostname to use for the service certificate"`
	WfeListenURL       []string `help:"URL for the WFE listening end-point"`
	AdminListenURL     []string `help:"URL for the optional Admin listener"`
	BackendListenURL   []string `help:"URL for the Backend listening end-point"`
	AiaListenURL       []string `help:"URL for the AIA listening end-point"`
	HttpsCertFile      string   `help:"HTTPS server certificate file"`
	HttpsKeyFile       string   `help:"HTTPS server key file"`
	HttpsTrustedCAFile string   `help:"HTTPS server trusted CA file"`
	OnlyServer         string   `help:"Only start the specified server"`
}

// App provides application container
type App struct {
	sigs      chan os.Signal
	container *dig.Container
	closers   []io.Closer
	closed    bool
	lock      sync.RWMutex
	hostname  string

	args  []string
	flags appFlags
	// logsReady is set when the logs are set up: a load that is repeated
	// after one that failed does not set them up again
	logsReady bool
	// cfg is the configuration that passed its checks, nil until then
	cfg *config.Configuration
	// customCfg is the configuration of WithConfiguration, not checked yet
	customCfg        *config.Configuration
	scheduler        tasks.Scheduler
	containerFactory appcontainer.ContainerFactoryFn
	servers          map[string]gserver.GServer
}

// NewApp returns new App
func NewApp(args []string) *App {
	app := &App{
		container: nil,
		args:      args,
		closers:   make([]io.Closer, 0, 8),
		servers:   make(map[string]gserver.GServer),
	}

	f := appcontainer.NewContainerFactory(app).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return app.Configuration()
		})

	// use default Container Factory
	return app.WithContainerFactory(f.CreateContainerWithDependencies)
}

// WithConfiguration allows to specify a custom configuration, used mainly for
// testing purposes. It takes the place of the configuration file and of its
// override, and of nothing else: the first call of Configuration, by Run or by
// the container, applies the other arguments of the App to cfg and checks it,
// and returns the error of a configuration that is refused.
//
// The container keeps what it built from the configuration it resolved, so the
// App drops it: Container builds another one from cfg. What the former one
// opened stays open until Close, which runs the closers of every container
// that was built, each with the limits of its own configuration: the waits
// of the former one add to those of the next. Call it before Run, not while
// the App runs.
func (a *App) WithConfiguration(cfg *config.Configuration) *App {
	a.customCfg = cfg
	a.cfg = nil
	a.container = nil
	return a
}

// WithContainerFactory allows to specify an app container factory,
// used mainly for testing purposes
func (a *App) WithContainerFactory(f appcontainer.ContainerFactoryFn) *App {
	a.containerFactory = f
	return a
}

// WithSignal adds cusom signal channel
func (a *App) WithSignal(sigs chan os.Signal) *App {
	a.sigs = sigs
	return a
}

// OnClose adds a closer to be called when application exists
func (a *App) OnClose(closer io.Closer) {
	if closer == nil {
		return
	}

	a.lock.Lock()
	defer a.lock.Unlock()

	a.closers = append(a.closers, closer)
}

// Close implements Closer interface to clean up resources
func (a *App) Close() error {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.closed {
		return errors.New("already closed")
	}

	a.closed = true
	// close in reverse order
	for i := len(a.closers) - 1; i >= 0; i-- {
		closer := a.closers[i]
		if closer != nil {
			err := closer.Close()
			if err != nil {
				logger.KV(xlog.ERROR, "err", err)
			}
		}
	}
	logger.KV(xlog.WARNING, "status", "closed")

	return nil
}

// Container returns the current app container populater with dependencies
func (a *App) Container() (*dig.Container, error) {
	var err error
	if a.container == nil {
		a.container, err = a.containerFactory()
		if err != nil {
			return nil, err
		}
	}
	return a.container, nil
}

// Configuration returns the current app configuration, which the first call
// loads and checks. A configuration that is refused is not kept: the next call
// loads it again.
func (a *App) Configuration() (*config.Configuration, error) {
	var err error
	if a.cfg == nil {
		err = a.loadConfig()
		if err != nil {
			return nil, err
		}
	}
	return a.cfg, nil
}

// Run the application
func (a *App) Run(startedCh chan<- bool) error {
	if a.sigs == nil {
		a.WithSignal(make(chan os.Signal, 2))
	}

	ipaddr, err := netutil.WaitForNetwork(30 * time.Second)
	if err != nil {
		return errors.WithMessage(err, "unable to resolve local IP")
	}

	a.hostname, err = os.Hostname()
	if err != nil {
		return errors.WithMessage(err, "unable to resolve hostname")
	}

	_, err = a.Configuration()
	if err != nil {
		return err
	}

	ver := version.Current().String()
	logger.KV(xlog.INFO, "hostname", a.hostname, "ip", ipaddr, "version", ver)

	_, err = a.Container()
	if err != nil {
		return err
	}

	// a dry run starts nothing: it ends before the CPU profile, the metrics,
	// the listeners and the tasks, which a running instance with the same
	// arguments and configuration has
	if a.flags.DryRun {
		err = a.dryRun()
		logger.KV(xlog.INFO, "status", "exit_on_dry_run")
		return err
	}

	if a.flags.CPUProfile != "" {
		closer, err := appinit.CPUProfiler(a.flags.CPUProfile)
		if err != nil {
			return err
		}
		a.OnClose(closer)
	}

	if !a.cfg.Metrics.GetDisabled() {
		ver := version.Current()
		closer, err := appinit.Metrics(
			&a.cfg.Metrics,
			a.cfg.Service.Name,
			a.cfg.Service.ClusterName,
			ver.String(),
			int(ver.Commit),
			metricskey.Metrics,
		)
		if err != nil {
			return err
		}
		a.OnClose(closer)
	} else {
		logger.KV(xlog.NOTICE, "status", "metrics_disabled")
	}

	// err = a.genCert()
	// if err != nil {
	// 	return err
	// }

	for _, name := range serverNames(a.cfg) {
		svcCfg := a.cfg.HTTPServers[name]
		if svcCfg.Disabled {
			logger.KV(xlog.INFO, "reason", "skip_disabled", "server", name)
			continue
		}
		opts, err := a.serverOptions(name, svcCfg, a.invoke)
		if err != nil {
			a.stopServers()
			return err
		}
		httpServer, err := gserver.Start(name, svcCfg, a.container, service.Factories, opts...)
		if err != nil {
			a.stopServers()
			err = a.parserError(name, err)
			// the key is the setting of a secret: the error of a file that
			// cannot be read has the setting and not its value
			return config.UnreadPathError(serverTLSFiles(name, svcCfg.ServerTLS), err)
		}
		a.servers[httpServer.Name()] = httpServer
	}

	err = a.scheduleTasks(nil)
	if err != nil {
		a.stopServers()
		return err
	}
	_ = a.scheduler.Start()

	// Notify services
	err = a.container.Invoke(func(disco discovery.Discovery) error {
		var svc gserver.Service
		return disco.ForEach(&svc, func(key string) error {
			if onstarted, ok := svc.(gserver.StartSubcriber); ok {
				logger.KV(xlog.INFO, "src", "Run", "onstarted", "running", "key", key, "service", svc.Name())
				return onstarted.OnStarted()
			}
			logger.KV(xlog.INFO, "src", "Run", "onstarted", "skipped", "key", key, "service", svc.Name())
			return nil
		})
	})
	if err != nil {
		a.stopServers()
		return err
	}

	if startedCh != nil {
		// notify
		startedCh <- true
	}

	// register for signals, and wait to be shutdown
	signal.Notify(a.sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGUSR2, syscall.SIGABRT)

	// Block until a signal is received.
	sig := <-a.sigs
	logger.KV(xlog.WARNING, "status", "shuting_down", "sig", sig)

	waited := a.stopServers()

	// let to stop
	time.Sleep(stopGrace - waited)

	// SIGUSR2 is triggered by the upstart pre-stop script, we don't want
	// to actually exit the process in that case until upstart sends SIGTERM
	if sig == syscall.SIGUSR2 {
		select {
		case <-time.After(time.Second * 15):
			logger.KV(xlog.INFO, "status", "SIGUSR2", "waiting", "SIGTERM")
		case sig = <-a.sigs:
			logger.KV(xlog.INFO, "status", "exiting", "reason", "received_signal", "sig", sig)
		}
	}

	return nil
}

// serverNames returns the names of the listeners of the configuration in the
// order the start and the dry run take them, so that both report the same one
// of two that are refused
func serverNames(cfg *config.Configuration) []string {
	return slices.Sorted(maps.Keys(cfg.HTTPServers))
}

// invoke is the Invoke of the container: it calls fn with what the container
// builds for its parameters
func (a *App) invoke(fn any) error {
	return a.container.Invoke(fn)
}

// serverOptions returns the options of an enabled listener. They are made by
// functions that take what the container gives for them, the cache for the
// DPoP proofs and the authorizer, and that invoke calls: the Invoke of the
// container in a start. A dry run gives its own (checker.invoke), which has
// the container build what these functions take and does not call them, so
// it gets no options.
func (a *App) serverOptions(name string, svcCfg *gserver.Config, invoke func(fn any) error) ([]gserver.Option, error) {
	var opts []gserver.Option

	if idm := svcCfg.IdentityMap; idm != nil && idm.DPoP.Enabled {
		// a proof is accepted once by the instances that share the
		// cache, the login endpoint included (auth.Factory)
		err := invoke(func(c cache.Provider) error {
			replay, err := dpop.NewSharedReplayCache(c, dpop.SharedReplayCacheConfig{})
			if err != nil {
				return err
			}
			opts = append(opts, gserver.WithDPoPReplayCache(replay))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	switch name {
	case config.WFEServerName, config.AdminServerName:
		// Build the authenticated caller context on either front end.
		err := invoke(func(authorizer authctx.Authorizer) {
			opts = append(opts,
				gserver.MaxRecvMsgSize(cmp.Or(svcCfg.MaxRecvMsgSize, 10*1024*1024)),
				gserver.MaxSendMsgSize(cmp.Or(svcCfg.MaxSendMsgSize, 5*1024*1024)),
				gserver.WithMiddleware(authctx.Handler),
				gserver.WithUnaryServerInterceptor(authctx.NewAuthUnaryInterceptor(authorizer, svcCfg.SkipLogPaths)),
				//gserver.WithStreamServerInterceptor(authctx.NewAuthStreamInterceptor(authorizer, svcCfg.SkipLogPaths)),
			)
		})
		if err != nil {
			return nil, err
		}
	case config.BackendServerName:
		// service identities over mTLS, and the callers the WFE
		// forwards, authorized again (DESIGN.md section 2.1)
		err := invoke(func(authorizer authctx.Authorizer) {
			opts = append(opts,
				gserver.MaxRecvMsgSize(cmp.Or(svcCfg.MaxRecvMsgSize, 10*1024*1024)),
				gserver.MaxSendMsgSize(cmp.Or(svcCfg.MaxSendMsgSize, 5*1024*1024)),
				gserver.WithUnaryServerInterceptor(authctx.NewAuthUnaryBackendInterceptor(authorizer)),
			)
		})
		if err != nil {
			return nil, err
		}
	}
	return opts, nil
}

// noParser is the end of the error of gserver.Start for a listener with a token
// method when the container gave no token parser
const noParser = ": JWT parser is required"

// parserOfServer is said of the error of the token parser, with the listener
// that needs it
const parserOfServer = "token parser of the %s server"

// checkParser asks the container for the token parser, when the listener parses
// tokens, and returns the error of its constructor. It does not ask for a
// listener without a token method, whose process may have no cache and no token
// provider.
//
// gserver.Start asks for the parser itself, after the services of the listener
// were made and its addresses opened, but logs the error of the constructor and
// goes on without a parser, and then fails with an error that does not have the
// cause. So a start does not ask here: it builds what gserver.Start does and no
// more, and reads the error that the container kept (parserError). A dry run
// asks where gserver.Start does, after the services.
func checkParser(name string, svcCfg *gserver.Config, invoke func(fn any) error) error {
	if !parsesTokens(svcCfg.IdentityMap) {
		return nil
	}
	err := invoke(func(jwt.Parser) {})
	if err != nil {
		return errors.WithMessagef(err, parserOfServer, name)
	}
	return nil
}

// parserError returns the error of the token parser in the place of the one of
// gserver.Start that says only that there is none (noParser), and any other
// error of it as it is. The error is the one of the build that gserver.Start
// made: the container keeps it (appcontainer.ParserFailure), and nothing is
// built here. Without one, as from a container of another factory, the error of
// gserver.Start stands.
func (a *App) parserError(name string, err error) error {
	if !strings.HasSuffix(err.Error(), noParser) {
		return err
	}
	var parserErr error
	recordErr := a.container.Invoke(func(failure *appcontainer.ParserFailure) {
		parserErr = failure.Err()
	})
	if recordErr != nil || parserErr == nil {
		return err
	}
	return errors.WithMessagef(parserErr, parserOfServer, name)
}

// parsesTokens reports whether an identity map has a token method, which
// needs the token parser of the container (roles.New of porto)
func parsesTokens(idm *roles.IdentityMap) bool {
	return idm != nil && (idm.JWT.Enabled || idm.DPoP.Enabled)
}

// servesAuth reports whether an enabled listener has the auth service, the
// only one that uses the settings of the logins
func servesAuth(cfg *config.Configuration) bool {
	for _, svcCfg := range cfg.HTTPServers {
		if !svcCfg.Disabled && slices.Contains(svcCfg.Services, auth.ServiceName) {
			return true
		}
	}
	return false
}

// Server returns a running TrustyServer by name
func (a *App) Server(name string) gserver.GServer {
	return a.servers[name]
}

// stopServers stops the scheduler and the servers, then waits for the task runs
// in flight. It returns how long it waited for them.
func (a *App) stopServers() time.Duration {
	if a.scheduler != nil {
		_ = a.scheduler.Stop()
	}
	for _, running := range a.servers {
		running.Close()
	}
	if a.scheduler == nil {
		return 0
	}
	start := time.Now()
	waitTasks(a.scheduler, tasksStopTimeout)
	return time.Since(start)
}

// waitTasks waits, at most for the timeout, until the runs in flight of a
// stopped scheduler end: Stop does not wait for them, and they use what the
// closers of the app close. A task factory starts one run when it schedules its
// task (server/tasks.Factory), so a task that has not run yet is about to.
func waitTasks(scheduler tasks.Scheduler, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for _, task := range scheduler.List() {
		// the count first: a run that starts between the two is running
		for task.RunCount() == 0 || task.IsRunning() {
			if time.Now().After(deadline) {
				reason := "task_running"
				if task.RunCount() == 0 {
					reason = "task_not_started"
				}
				logger.KV(xlog.WARNING, "reason", reason, "task", task.Name(), "timeout", timeout.String())
				break
			}
			time.Sleep(tasksPollInterval)
		}
	}
}

// serverTLSFiles returns the files of the `server_tls` of a listener that
// porto reads as the listener starts, in its order; porto does not read the
// `crl` and `ocsp` of the section
func serverTLSFiles(server string, tls *gserver.TLSInfo) []config.PathSetting {
	if tls == nil {
		return nil
	}
	prefix := fmt.Sprintf(settingServerTLS, server)
	return []config.PathSetting{
		{
			Name: prefix + "cert",
			Path: tls.CertFile,
		},
		{
			Name: prefix + "key",
			Path: tls.KeyFile,
		},
		{
			Name: prefix + "trusted_ca",
			Path: tls.TrustedCAFile,
		},
		{
			Name: prefix + "client_ca",
			Path: tls.ClientCAFile,
		},
	}
}

// loadConfig parses the arguments, loads the configuration, applies the
// arguments to it and checks it. The App has the configuration only when every
// check passed.
func (a *App) loadConfig() error {
	parser, err := kong.New(&a.flags,
		kong.Name("trustycasvc"),
		kong.Description("Trusty CA service"),
		kong.ConfigureHelp(kong.HelpOptions{
			Compact: true,
		}),
		kong.Vars{
			"version": version.Current().String(),
		},
	)
	if err != nil {
		return errors.WithMessagef(err, "failed to parse arguments: %v", a.args)
	}
	_, err = parser.Parse(a.args)
	if err != nil {
		return errors.WithMessagef(err, "failed to parse arguments: %v", a.args)
	}

	if !a.logsReady {
		closer, err := appinit.Logs(&a.flags.LogConfig, "trusty")
		if err != nil {
			return err
		}
		a.OnClose(closer)
		a.logsReady = true
	}

	cfg := a.customCfg
	if cfg == nil {
		cfg = new(config.Configuration)
		err = config.LoadWithOverride(
			cmp.Or(a.flags.Cfg, config.ConfigFileName),
			a.flags.CfgOverride,
			cfg,
			nil,
		)
		if err != nil {
			return err
		}
	}

	if a.flags.PromAddr != "" {
		if cfg.Metrics.Prometheus == nil {
			cfg.Metrics.Prometheus = &appinitCfg.Prometheus{
				Addr: a.flags.PromAddr,
			}
		} else {
			cfg.Metrics.Prometheus.Addr = a.flags.PromAddr
		}
	}

	// a process dials with several named clients, each with its own
	// certificate, so a single client certificate has nothing to override
	if a.flags.ClientCert != "" || a.flags.ClientKey != "" || a.flags.ClientTrustedCA != "" {
		return errors.New("--client-cert, --client-key and --client-trusted-ca are not supported: set client_tls of the clients in the configuration")
	}

	overrideStrings := []struct {
		to   *string
		from *string
	}{
		{&cfg.Service.Environment, &a.flags.Env},
		{&cfg.Service.Name, &a.flags.ServiceName},
		{&cfg.Service.Region, &a.flags.Region},
		{&cfg.Service.ClusterName, &a.flags.Cluster},
	}
	for _, o := range overrideStrings {
		if *o.from != "" {
			*o.to = *o.from
		}
	}

	for _, name := range serverNames(cfg) {
		httpCfg := cfg.HTTPServers[name]
		// a key of the configuration without a value
		if httpCfg == nil {
			return errors.Errorf("invalid configuration of the %s server: it has no settings", name)
		}
		if httpCfg.ServerTLS != nil {
			if a.flags.HttpsCertFile != "" {
				httpCfg.ServerTLS.CertFile = a.flags.HttpsCertFile
			}
			if a.flags.HttpsKeyFile != "" {
				httpCfg.ServerTLS.KeyFile = a.flags.HttpsKeyFile
			}
			if a.flags.HttpsTrustedCAFile != "" {
				httpCfg.ServerTLS.TrustedCAFile = a.flags.HttpsTrustedCAFile
			}
		}

		if a.flags.OnlyServer != "" {
			httpCfg.Disabled = name != a.flags.OnlyServer
		} else {
			switch name {
			case config.WFEServerName:
				if len(a.flags.WfeListenURL) > 0 {
					httpCfg.ListenURLs = a.flags.WfeListenURL
					httpCfg.Disabled = len(httpCfg.ListenURLs) == 1 && httpCfg.ListenURLs[0] == "none"
				}
			case config.AdminServerName:
				if len(a.flags.AdminListenURL) > 0 {
					httpCfg.ListenURLs = a.flags.AdminListenURL
					httpCfg.Disabled = len(httpCfg.ListenURLs) == 1 && httpCfg.ListenURLs[0] == "none"
				}
			case config.BackendServerName:
				if len(a.flags.BackendListenURL) > 0 {
					httpCfg.ListenURLs = a.flags.BackendListenURL
					httpCfg.Disabled = len(httpCfg.ListenURLs) == 1 && httpCfg.ListenURLs[0] == "none"
				}

			case config.AIAServerName:
				if len(a.flags.AiaListenURL) > 0 {
					httpCfg.ListenURLs = a.flags.AiaListenURL
					httpCfg.Disabled = len(httpCfg.ListenURLs) == 1 && httpCfg.ListenURLs[0] == "none"
				}

			default:
				return errors.Errorf("unknows server name in configuration: %s", name)
			}
		}

		// what gserver.Start refuses, before anything runs and in a dry run
		// too: an override merged over the base file may be valid on its own.
		// And an identity map that does not give the roles it lists, which
		// nothing else reports.
		if !httpCfg.Disabled {
			err = httpCfg.Validate()
			if err == nil {
				err = config.CheckRoles(httpCfg.IdentityMap)
			}
			if err != nil {
				return errors.WithMessagef(err, "invalid configuration of the %s server", name)
			}
			// before porto reads the files by their names as the listener
			// starts, which a dry run does not do: a pipe would be waited for
			files := serverTLSFiles(name, httpCfg.ServerTLS)
			err = config.CheckPaths(files)
			if err != nil {
				return err
			}
			err = config.CheckFiles(files, config.MaxFile)
			if err != nil {
				return err
			}
		}
	}

	if servesAuth(cfg) {
		err = config.CheckRedirectDomains(cfg.Auth.AllowedRedirectDomains)
		if err != nil {
			return err
		}
	}

	// the levels are of the process: a configuration that is refused does not
	// change them
	xlog.SetRepoLevels(cfg.LogLevels)
	a.cfg = cfg
	return nil
}

// scheduleTasks adds the tasks of the configuration to the scheduler of the
// container: a factory of server/tasks.Factories returns the function of a
// task, which the container invokes with what the task needs. A name without
// a factory is refused, and so is a schedule that the scheduler does not take
// (server/tasks.CheckSchedule).
//
// A dry run gives check (checker.invoke), which has the container build what
// the function of a task takes and does not call it: no task is created then,
// and the App has no scheduler.
func (a *App) scheduleTasks(check func(fn any) error) error {
	var scheduler tasks.Scheduler
	err := a.container.Invoke(func(s tasks.Scheduler) {
		scheduler = s
	})
	if err != nil {
		return errors.WithMessagef(err, "failed to create scheduler")
	}
	invoke := check
	if check == nil {
		invoke = a.invoke
		a.scheduler = scheduler
	}
	for i, task := range a.cfg.Tasks {
		tf := trustyTasks.Factories[task.Name]
		if tf == nil {
			return errors.Errorf("task not registered: %s", task.Name)
		}

		err := invoke(tf(scheduler, task.Name, task.Schedule, task.Args...))
		// the schedule is what the function refuses itself, after the container
		// built what it takes: a dry run does not call it, and in a start its
		// error does not have the setting. An error of the container is kept.
		refused := trustyTasks.CheckSchedule(task.Schedule)
		if refused != nil && (err == nil || errors.UnwrapAll(err).Error() == errors.UnwrapAll(refused).Error()) {
			err = errors.WithMessagef(refused, "tasks[%d].schedule", i)
		}
		if err != nil {
			return errors.WithMessagef(err, "failed to create a task: %s", task.Name)
		}
		if check == nil {
			logger.KV(xlog.INFO, "task", task.Name, "schedule", task.Schedule)
		}
	}
	return nil
}
