package transform

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPreOptStages(t *testing.T) {
	stages := preOptStages(Options{})
	checkStages(t, stages, "### Pre-opt stages")

	// Every pass file is a stage of one list or the other.
	files, err := filepath.Glob("pass_*.go")
	if err != nil {
		t.Fatal(err)
	}
	names := append(stageNames(stages), stageNames(postOptStages(Options{}))...)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		if name := strings.ReplaceAll(strings.TrimSuffix(strings.TrimPrefix(f, "pass_"), ".go"), "_", "-"); !slices.Contains(names, name) {
			t.Errorf("%s is no stage's file: a stage is declared in stages.go, and other code goes in a file not named pass_*", f)
		}
	}
}

func TestPostOptStages(t *testing.T) {
	checkStages(t, postOptStages(Options{}), "### Post-opt stages")
}

// reStageRow matches a row of a stage table in docs/architecture.md, capturing the stage's name.
var reStageRow = regexp.MustCompile(`^\| \d+ \| \*\*([a-z-]+)\*\* \|`)

// checkStages fails unless stages are, in order, those of the table under heading in docs/architecture.md, and each is
// the file pass_<name>.go.
func checkStages(t *testing.T, stages []moduleStage, heading string) {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "architecture.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(doc), "\n"+heading+"\n")
	if !ok {
		t.Fatalf("docs/architecture.md has no %q", heading)
	}
	table, _, _ = strings.Cut(table, "\n#")
	var documented []string
	for _, line := range strings.Split(table, "\n") {
		if m := reStageRow.FindStringSubmatch(line); m != nil {
			documented = append(documented, m[1])
		}
	}
	names := stageNames(stages)
	if !slices.Equal(names, documented) {
		t.Errorf("stages = %q, but docs/architecture.md's %q lists %q", names, heading, documented)
	}
	for _, name := range names {
		if _, err := os.Stat("pass_" + strings.ReplaceAll(name, "-", "_") + ".go"); err != nil {
			t.Errorf("stage %s has no file: %v", name, err)
		}
	}
}

// stageNames returns the names of stages, in order.
func stageNames(stages []moduleStage) []string {
	names := make([]string, len(stages))
	for i, s := range stages {
		names[i] = s.name
	}
	return names
}
