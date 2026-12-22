package crlrenewal

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/xhttp/correlation"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/xlog"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/tasks", "crlrenewal")

// TaskName is the name of the task in the tasks configuration
const TaskName = "crl_renewal"

// Task publishes the CRLs that are due, and reports the issuers that the
// CRLs of the upstream CAs revoke
type Task struct {
	name      string
	schedule  string
	publisher *core.CrlPublisher
	reporter  *core.RevocationReporter
	events    events.Recorder
}

// New returns the task over the publisher and the reporter; the recorder
// stores the CrlPublished events
func New(name, schedule string, publisher *core.CrlPublisher, reporter *core.RevocationReporter, recorder events.Recorder) *Task {
	return &Task{
		name:      name,
		schedule:  schedule,
		publisher: publisher,
		reporter:  reporter,
		events:    recorder,
	}
}

// Result is the outcome of a run
type Result struct {
	// Published is the outcome of the publishing of the due CRLs
	Published *core.PublishCrlsResult
	// Revoked counts the issuers that were reported as revoked
	Revoked *core.ReportResult
}

// Run publishes the due CRLs of every org once and then reports the issuers
// that the CRLs of the upstream CAs revoke and that no import reported, under
// a new correlation ID. It returns the outcome of both: a failure of one is
// logged and returned, and does not stop the other
func (t *Task) Run(ctx context.Context) (*Result, error) {
	ctx = correlation.WithID(ctx)
	defer metricskey.PerfTaskRun.MeasureSince(time.Now(), TaskName)

	published, publishErr := t.publish(ctx)
	revoked, reportErr := t.report(ctx)
	return &Result{
		Published: published,
		Revoked:   revoked,
	}, errors.Join(publishErr, reportErr)
}

// report tells the orgs of the issuers that a stored CRL of an upstream CA
// revokes, when the import of that CRL did not
func (t *Task) report(ctx context.Context) (*core.ReportResult, error) {
	res, err := t.reporter.ReportAll(ctx)
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"task", TaskName,
			"reason", "revoked_issuers",
			"reported", res.Reported,
			"err", err.Error())
		return res, err
	}
	logger.ContextKV(ctx, xlog.INFO,
		"task", TaskName,
		"reported", res.Reported,
		"failed", res.Failed)
	return res, nil
}

// publish publishes the due CRLs of every org; a failure to list the issuers
// is returned after the events of the CRLs published before it
func (t *Task) publish(ctx context.Context) (*core.PublishCrlsResult, error) {
	res, err := t.publisher.PublishCrls(ctx, &core.PublishCrlsRequest{AllOrgs: true})
	for _, crl := range res.Crls {
		events.New(ctx, TaskName, pb.EventType_CrlPublished, "CRL published").
			Org(crl.OrgID).
			Project(crl.ProjectID).
			Reference(crl.ID).
			Description("CRL %d of issuer %q published", crl.CrlNumber, crl.Issuer).
			Emit(t.events)
	}
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"task", TaskName,
			"reason", "publish_crls",
			"published", len(res.Crls),
			"err", err.Error())
		return res, err
	}
	logger.ContextKV(ctx, xlog.INFO,
		"task", TaskName,
		"published", len(res.Crls),
		"skipped", res.Skipped,
		"failed", res.Failed)
	return res, nil
}

// run is the scheduled callback
func (t *Task) run() {
	_, _ = t.Run(context.Background())
}

// Factory returns the task factory: the function it returns is invoked by
// the application container with the CA DB, the orgs DB that records the
// events and the issuer registry, schedules the task and runs it at once
func Factory(
	s tasks.Scheduler,
	name string,
	schedule string,
	args ...string,
) any {
	return func(caDb db.CaDb, orgsDb db.OrgsDb, registry *core.Registry) error {
		task := New(name, schedule, core.NewCrlPublisher(caDb, registry), core.NewRevocationReporter(caDb, TaskName), orgsDb)
		job, err := tasks.NewTask(task.schedule)
		if err != nil {
			return errors.WithMessagef(err, "unable to schedule task %q: %s", task.name, task.schedule)
		}
		t := job.Do(task.name, task.run)
		s.Add(t)
		// serve CRLs at once, without waiting for the first tick
		go t.Run()
		return nil
	}
}
