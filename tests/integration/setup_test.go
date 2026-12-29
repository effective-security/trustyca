package integration_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	setupScript = "setup.sh"
	// the names that setup.sh has for the token of the suite and for the
	// compose project of the development stack
	suiteToken = "trustyca-citest"
	devToken   = "trustyca-dev"
	devProject = "trustyca"
	// the description of a token that hsm-tool writes into its folder
	tokenFile = "token.json"
	// the stub of a tool records its name and its arguments in the file of
	// this variable
	callsEnv = "ITEST_STUB_CALLS"
	stub     = "#!/bin/sh\necho \"$(basename \"$0\") $*\" >>\"$" + callsEnv + "\"\n"
)

// setupRun is a run of a copy of setup.sh in a folder of the test, with a
// home directory of the test and with stubs for docker and hsm-tool: nothing
// of the checkout, of the user or of Docker is reached
type setupRun struct {
	t     *testing.T
	home  string
	calls string
	// script is the copy of setup.sh
	script string
	// path has the stubs before the tools of the host
	path string
}

func newSetupRun(t *testing.T) *setupRun {
	t.Helper()
	dir := t.TempDir()
	r := &setupRun{
		t:      t,
		home:   filepath.Join(dir, "home"),
		calls:  filepath.Join(dir, "calls"),
		script: filepath.Join(dir, "root", "tests", "integration", setupScript),
	}
	stubs := filepath.Join(dir, "stubs")
	for _, folder := range []string{r.home, stubs, filepath.Dir(r.script)} {
		require.NoError(t, os.MkdirAll(folder, 0o755))
	}
	script, err := os.ReadFile(setupScript)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(r.script, script, 0o755))
	for _, tool := range []string{"docker", "hsm-tool"} {
		require.NoError(t, os.WriteFile(filepath.Join(stubs, tool), []byte(stub), 0o755))
	}
	r.path = stubs + string(os.PathListSeparator) + os.Getenv("PATH")
	return r
}

// softhsm returns the folder of the token of a compose project
func (r *setupRun) softhsm(project string) string {
	return filepath.Join(r.home, "."+project, "softhsm")
}

// token writes the description of a token with the label into the folder of
// the project and returns its path
func (r *setupRun) token(project, label string) string {
	r.t.Helper()
	folder := r.softhsm(project)
	require.NoError(r.t, os.MkdirAll(folder, 0o755))
	js, err := json.Marshal(map[string]string{
		"Manufacturer": "SoftHSM",
		"TokenLabel":   label,
	})
	require.NoError(r.t, err)
	name := filepath.Join(folder, tokenFile)
	require.NoError(r.t, os.WriteFile(name, js, 0o644))
	return name
}

// run runs the script for the compose project and returns its output, the
// calls of the stubs and the error of the script
func (r *setupRun) run(project string) (string, string, error) {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "bash", r.script)
	cmd.Env = []string{
		"HOME=" + r.home,
		"PATH=" + r.path,
		"ITEST_PROJECT=" + project,
		callsEnv + "=" + r.calls,
	}
	out, err := cmd.CombinedOutput()
	calls, rerr := os.ReadFile(r.calls)
	if !os.IsNotExist(rerr) {
		require.NoError(r.t, rerr)
	}
	return string(out), string(calls), err
}

// TestSetup_DevelopmentProject covers the compose project of the development
// stack: the suite takes its project down with its volumes and replaces the
// token of its folder, so it does neither for that project
func TestSetup_DevelopmentProject(t *testing.T) {
	t.Parallel()
	r := newSetupRun(t)
	name := r.token(devProject, devToken)
	before, err := os.ReadFile(name)
	require.NoError(t, err)

	out, calls, err := r.run(devProject)
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit, out)
	assert.Equal(t, 1, exit.ExitCode())
	assert.Contains(t, out, "ITEST_PROJECT="+devProject+" is the compose project of the development stack")
	assert.Empty(t, calls, "neither docker nor hsm-tool is run")
	after, err := os.ReadFile(name)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// TestSetup_TokenOfAnotherOwner covers a folder that has anything but the
// token of an earlier run of the suite: it is not replaced, whatever the
// compose project is
func TestSetup_TokenOfAnotherOwner(t *testing.T) {
	t.Parallel()
	const project = "trustyca-other"
	for _, tc := range []struct {
		name string
		// prepare returns a file of the folder that must stay as it is
		prepare func(r *setupRun) string
	}{
		{
			name: "another token",
			prepare: func(r *setupRun) string {
				return r.token(project, devToken)
			},
		},
		{
			name: "a token whose label starts with the one of the suite",
			prepare: func(r *setupRun) string {
				return r.token(project, suiteToken+"-2")
			},
		},
		{
			name: "files and no description of a token",
			prepare: func(r *setupRun) string {
				name := filepath.Join(r.softhsm(project), "tokens", "key.object")
				require.NoError(r.t, os.MkdirAll(filepath.Dir(name), 0o755))
				require.NoError(r.t, os.WriteFile(name, []byte("key"), 0o600))
				return name
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSetupRun(t)
			name := tc.prepare(r)
			before, err := os.ReadFile(name)
			require.NoError(t, err)

			out, calls, err := r.run(project)
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, out)
			assert.Equal(t, 1, exit.ExitCode())
			assert.Contains(t, out, r.softhsm(project)+" does not have the token "+suiteToken+" of this suite")
			assert.Empty(t, calls, "neither docker nor hsm-tool is run")
			after, err := os.ReadFile(name)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

// TestSetup_TokenOfTheSuite covers the folders that the suite does replace:
// one that is not there, an empty one and the token of an earlier run. The
// script goes on to Docker, and stops where the copy has no checkout around.
func TestSetup_TokenOfTheSuite(t *testing.T) {
	t.Parallel()
	const project = "trustyca-ci"
	for _, tc := range []struct {
		name    string
		prepare func(r *setupRun)
	}{
		{
			name:    "no folder",
			prepare: func(*setupRun) {},
		},
		{
			name: "an empty folder",
			prepare: func(r *setupRun) {
				require.NoError(r.t, os.MkdirAll(r.softhsm(project), 0o755))
			},
		},
		{
			name: "the token of an earlier run",
			prepare: func(r *setupRun) {
				r.token(project, suiteToken)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSetupRun(t)
			tc.prepare(r)

			out, calls, err := r.run(project)
			require.Error(t, err, "the copy has no checkout around it")
			assert.NotContains(t, out, "of this suite")
			assert.Contains(t, calls, "docker compose -f docker-compose.tester.yml -p "+project+" down", out)
		})
	}
}
