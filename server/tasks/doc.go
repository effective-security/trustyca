// Package tasks registers the scheduled tasks of the service. The `tasks:`
// section of the configuration names a task, its schedule and its
// arguments; App.scheduleTasks looks the name up in Factories and invokes
// the function the factory returns through the application container, so a
// task declares the dependencies it needs as the parameters of that
// function:
//
//	tasks:
//	  - name: crl_renewal
//	    schedule: "every 10 minutes"
//	  - name: cert_status
//	    schedule: "every 1 hour"
//	  - name: key_provider_check
//	    schedule: "every 1 hour"
//
// A factory does nothing but return that function. A dry run of the app looks
// the name up, calls the factory, asks the container for the parameters of the
// function without calling it, and checks the schedule (CheckSchedule, as a start
// does): it creates no task.
//
// Every task runs once when it is scheduled, then on its schedule: a factory
// must start that first run, since the shutdown of the app waits for the runs in
// flight and takes a task that never ran for one that is about to (server/app).
// A run that outlasts that wait finds the DB closed. The scheduler of
// porto/pkg/tasks recovers a panic of a run and never runs a task concurrently
// with itself. A task is multi-instance safe by design: the CRL renewal relies on the CRL number of the DB, the certificate
// status on idempotent batches, the check of the key providers on the version
// of the row it stores its result with.
package tasks
