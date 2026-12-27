package tasks_test

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/cockroachdb/errors"
	scheduled "github.com/effective-security/porto/pkg/tasks"
	"github.com/effective-security/trustyca/server/tasks"
	"github.com/effective-security/trustyca/server/tasks/certstatus"
	"github.com/effective-security/trustyca/server/tasks/crlrenewal"
	"github.com/effective-security/trustyca/server/tasks/keyprovidercheck"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Factories(t *testing.T) {
	assert.Len(t, tasks.Factories, 3)
	for _, name := range []string{crlrenewal.TaskName, certstatus.TaskName, keyprovidercheck.TaskName} {
		f := tasks.Factories[name]
		require.NotNil(t, f, name)
		fact := f(nil, "", "")
		require.NotNil(t, fact, name)
	}
	assert.Nil(t, tasks.Factories["unknown"])
}

// Test_CheckSchedule covers the schedules that are refused, and that the
// function of every factory refuses each of them with the same cause and adds
// no task: the check, which a dry run makes in its place, is not another rule
func Test_CheckSchedule(t *testing.T) {
	for _, schedule := range []string{
		"every 1 hour", "every 10 minutes", "every day 23:59", "Monday 10:00", "10:00", "hour",
	} {
		assert.NoError(t, tasks.CheckSchedule(schedule), schedule)
	}
	for _, schedule := range []string{
		"", " ", "every", "every nope", "every 0 hours", "every -1 hour", "every 1 hour 10:00", "24:00", "10:60", "1h", "* * * * *",
	} {
		err := tasks.CheckSchedule(schedule)
		require.Error(t, err, schedule)
		assert.EqualError(t, err, fmt.Sprintf("task format not valid: %q", schedule))
		for name, factory := range tasks.Factories {
			scheduler := scheduled.NewScheduler()
			fn := reflect.ValueOf(factory(scheduler, name, schedule))
			var args []reflect.Value
			for param := range fn.Type().Ins() {
				if param.Kind() == reflect.Pointer {
					args = append(args, reflect.New(param.Elem()))
				} else {
					args = append(args, reflect.Zero(param))
				}
			}
			refused, ok := fn.Call(args)[0].Interface().(error)
			require.True(t, ok, "%s: %q", name, schedule)
			assert.EqualError(t, errors.UnwrapAll(refused), errors.UnwrapAll(err).Error(), name)
			assert.Zero(t, scheduler.Count(), name)
		}
	}
}
