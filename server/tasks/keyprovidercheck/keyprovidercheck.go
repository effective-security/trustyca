package keyprovidercheck

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/porto/xhttp/correlation"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/xlog"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/tasks", "keyprovidercheck")

// TaskName is the name of the task in the tasks configuration
const TaskName = "key_provider_check"

// Task repeats the check of the roles of the key providers of the orgs
type Task struct {
	name     string
	schedule string
	checker  *core.KeyProviderChecker
}

// New returns the task over the checker
func New(name, schedule string, checker *core.KeyProviderChecker) *Task {
	return &Task{
		name:     name,
		schedule: schedule,
		checker:  checker,
	}
}

// Run checks the roles once, under a new correlation ID; a failure is logged
// and returned with what was checked before it
func (t *Task) Run(ctx context.Context) (*core.KeyProviderCheckResult, error) {
	ctx = correlation.WithID(ctx)
	defer metricskey.PerfTaskRun.MeasureSince(time.Now(), TaskName)

	res, err := t.checker.CheckAll(ctx)
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"task", TaskName,
			"reason", "check_key_providers",
			"err", err.Error())
		return res, err
	}
	logger.ContextKV(ctx, xlog.INFO,
		"task", TaskName,
		"passed", res.Passed,
		"open", res.Open,
		"denied", res.Denied,
		"failed", res.Failed,
		"incomplete", res.Incomplete)
	return res, nil
}

// run is the scheduled callback
func (t *Task) run() {
	_, _ = t.Run(context.Background())
}

// Factory returns the task factory: the function it returns is invoked by
// the application container with the CA DB and the issuer registry, whose
// key providers of the orgs it checks, schedules the task and runs it at once
func Factory(
	s tasks.Scheduler,
	name string,
	schedule string,
	args ...string,
) any {
	return func(caDb db.CaDb, registry *core.Registry) error {
		checker := core.NewKeyProviderChecker(caDb, registry.Keys().OrgProviders(), TaskName)
		task := New(name, schedule, checker)
		job, err := tasks.NewTask(task.schedule)
		if err != nil {
			return errors.WithMessagef(err, "unable to schedule task %q: %s", task.name, task.schedule)
		}
		t := job.Do(task.name, task.run)
		s.Add(t)
		// a role that was opened while no instance ran is found at the start
		go t.Run()
		return nil
	}
}
