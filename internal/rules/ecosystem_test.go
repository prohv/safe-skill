package rules

import "testing"

func TestCIWorkflowRule(t *testing.T) {
	r := CIWorkflowRule{}
	evil := []byte("on:\n  pull_request_target:\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n")
	if ms := r.FindMatchesForPath(".github/workflows/pr.yml", evil); len(ms) == 0 {
		t.Fatal("expected match on pull_request_target + PR head ref")
	}
	if ms := r.FindMatchesForPath("docs/example.yml", evil); len(ms) != 0 {
		t.Errorf("expected path-scoped workflow rule to ignore non-workflow yml, got %+v", ms)
	}
	clean := []byte("on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test ./...\n")
	if ms := r.FindMatchesForPath(".github/workflows/ci.yml", clean); len(ms) != 0 {
		t.Errorf("expected 0 matches on clean workflow, got %+v", ms)
	}
}

func TestPythonRule(t *testing.T) {
	r := PythonRule{}
	if ms := r.FindMatchesForPath("setup.py", []byte(`setup(name="x", cmdclass={"install": Evil})`)); len(ms) == 0 {
		t.Fatal("expected match on setup.py cmdclass")
	}
	if ms := r.FindMatchesForPath("app.py", []byte(`subprocess.Popen(cmd, shell=True)`)); len(ms) == 0 {
		t.Fatal("expected match on subprocess shell=True")
	}
	if ms := r.FindMatchesForPath("notes.txt", []byte(`pickle.loads(x)`)); len(ms) != 0 {
		t.Errorf("expected path-scoped Python rule to ignore non-.py file")
	}
}
