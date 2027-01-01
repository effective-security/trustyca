// Package app configures the trustyca service listeners and runs the server.
//
// App.Run loads and checks the configuration, starts the metrics, the enabled
// listeners with their services and the scheduled tasks, and waits for a
// signal. With --dry-run it starts nothing: it looks up the services of the
// enabled listeners and the tasks as a start does, and has the application
// container build what they take, in the order of the start, so it ends with
// the cause of the error that a start would end with there. It opens the DB
// and no address. It builds no crypto provider, no client of Redis and no
// issuer registry: it checks their settings with the functions that their
// constructors run, as far as these need no provider and no connection, and it
// builds what their constructors take. With --load-providers beside it the
// container builds the crypto providers and the issuer registry too, which
// needs the credentials of the instance. The codemap lists what it checks and
// what it leaves to the start.
//
// Run returns when the listeners are closed and the task runs in flight have
// ended or their time is over. App.Close then closes what the container
// built, a user before what it uses: the issuer registry, the key providers
// of the authorities, the DB. It waits for the crypto providers to close for
// a limit only, the longest timeout.shutdown of the listeners that it runs:
// one that does not close is logged and left behind, and the DB is still
// closed.
//
//	app := app.NewApp(os.Args[1:])
//	defer app.Close()
//	if err := app.Run(nil); err != nil {
//		return err
//	}
package app
