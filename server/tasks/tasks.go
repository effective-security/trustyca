package tasks

import (
	"github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/server/tasks/certstatus"
	"github.com/effective-security/trustyca/server/tasks/crlrenewal"
	"github.com/effective-security/trustyca/server/tasks/keyprovidercheck"
)

// Status indicates whether the task failed or succeeded
type Status int

const (
	// FAILURE indicates that the task failed
	FAILURE Status = 0

	// SUCCESS indicates that the task succeeded
	SUCCESS Status = 1
)

// Factory creates tasks: it returns the function the application
// container invokes with the dependencies of the task. That function adds the
// task to the scheduler and starts one run of it at once (`go task.Run()`): the
// shutdown waits for that run, and until its timeout when there is none.
// The factory itself does nothing else: a dry run calls it for the parameters
// of the function, which it does not call.
type Factory func(
	scheduler tasks.Scheduler,
	name string,
	schedule string,
	args ...string,
) any

// CheckSchedule checks the schedule of a task: it is refused when
// tasks.NewTask of porto refuses it, which is what the function of a factory
// calls with it. It creates no task that runs. App.scheduleTasks checks each
// schedule after the container was given that function, which a dry run does
// not call, and tells the setting in both runs. The error is the one of porto as
// it is: the caller adds the setting, and tells by its text whether the function
// of the factory failed for the schedule.
func CheckSchedule(schedule string) error {
	_, err := tasks.NewTask(schedule)
	return err
}

// Factories provides map of Factory by task name
var Factories = map[string]Factory{
	crlrenewal.TaskName:       crlrenewal.Factory,
	certstatus.TaskName:       certstatus.Factory,
	keyprovidercheck.TaskName: keyprovidercheck.Factory,
}
