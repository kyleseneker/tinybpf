package llvm

import (
	"slices"
	"strings"
	"testing"
)

func TestOptProfiles(t *testing.T) {
	tests := []struct {
		name  string
		check func(t *testing.T)
	}{
		{
			name: "default pipeline is the one clang -O2 runs",
			check: func(t *testing.T) {
				t.Helper()
				if DefaultPassPipeline != "default<O2>" {
					t.Fatalf("DefaultPassPipeline should be O2, got %q", DefaultPassPipeline)
				}
			},
		},
		{
			name: "all profiles resolvable",
			check: func(t *testing.T) {
				t.Helper()
				for name, pipeline := range profiles {
					if pipeline == "" {
						t.Errorf("profile %q has empty pipeline", name)
					}
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t)
		})
	}
}

func TestValidateProfile(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		wantErr string
	}{
		{"named profile", "verifier-safe", ""},
		{"case and space are ignored", " Aggressive ", ""},
		{"unknown profile", "fastest", `"fastest" is not an optimization profile; the profiles are aggressive, conservative, default, verifier-safe`},
		{"no profile", "", `"" is not an optimization profile; the profiles are aggressive, conservative, default, verifier-safe`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateProfile(tt.profile)
			if got := errString(err); got != tt.wantErr {
				t.Errorf("ValidateProfile(%q) = %q, want %q", tt.profile, got, tt.wantErr)
			}
		})
	}
}

// errString returns err's message, or "" for nil.
func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestVerifierSafePipeline(t *testing.T) {
	tests := []struct {
		name    string
		pass    string
		present bool
	}{
		{"excludes loop-unroll", "loop-unroll", false},
		{"excludes loop-vectorize", "loop-vectorize", false},
		{"excludes slp-vectorize", "slp-vectorize", false},
		{"excludes loop-idiom", "loop-idiom", false},
		{"lowers CO-RE and inlines what the transform marks", "default<O0>", true},
		{"inlines by cost", "cgscc(inline)", true},
		{"includes loop-rotate", "loop-rotate", true},
		{"includes sroa", "sroa", true},
		{"includes instcombine", "instcombine", true},
		{"includes simplifycfg", "simplifycfg", true},
		{"includes gvn", "gvn", true},
		{"includes dse", "dse", true},
		{"includes adce", "adce", true},
		{"includes sccp", "sccp", true},
		{"includes mem2reg", "mem2reg", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if strings.Contains(VerifierSafePipeline, tt.pass) != tt.present {
				if tt.present {
					t.Errorf("should contain %q", tt.pass)
				} else {
					t.Errorf("should not contain %q", tt.pass)
				}
			}
		})
	}
}

func TestResolvePassPipeline(t *testing.T) {
	tests := []struct {
		name      string
		pipeline  string
		profile   string
		want      string
		wantFlags []string
	}{
		{"explicit pipeline wins", "function(dce)", "aggressive", "function(dce)", nil},
		{"explicit default<O2> keeps its unroll threshold", "default<O2>", "", "default<O2>", nil},
		{"conservative profile", "", "conservative", "default<O1>", nil},
		{"default profile", "", "default", DefaultPassPipeline, []string{unrollFlag}},
		{"aggressive profile", "", "aggressive", "default<O3>", nil},
		{"verifier-safe profile", "", "verifier-safe", VerifierSafePipeline, targetFlags},
		{"case insensitive profile", "", "AGGRESSIVE", "default<O3>", nil},
		{"whitespace trimmed from pipeline", "  function(dce)  ", "", "function(dce)", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, flags := resolvePassPipeline(tt.pipeline, tt.profile)
			if got != tt.want || !slices.Equal(flags, tt.wantFlags) {
				t.Errorf("resolvePassPipeline(%q, %q) = %q, %q; want %q, %q",
					tt.pipeline, tt.profile, got, flags, tt.want, tt.wantFlags)
			}
		})
	}
}

func TestFunctionPasses(t *testing.T) {
	tests := []struct {
		name   string
		custom []string
		want   string
	}{
		{name: "one pass", custom: []string{"dse"}, want: "function(dse)"},
		{name: "passes in order, with parameters", custom: []string{"instcombine", "simplifycfg<bonus-inst-threshold=4>"},
			want: "function(instcombine,simplifycfg<bonus-inst-threshold=4>)"},
		{name: "legacy flag and space dropped", custom: []string{"-inline", " dse "}, want: "function(inline,dse)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FunctionPasses(tt.custom); got != tt.want {
				t.Errorf("FunctionPasses(%q) = %q, want %q", tt.custom, got, tt.want)
			}
		})
	}
}

func TestOptRuns(t *testing.T) {
	targetRun := []string{"-passes=default<O0>", "-passes-ep-pipeline-start=always-inline", "-bpf-disable-serialize-icmp",
		"-bpf-disable-avoid-speculation"}
	tests := []struct {
		name     string
		pipeline string
		profile  string
		custom   []string
		want     [][]string // the last without loopFlags, which it always ends with
	}{
		{name: "default profile", profile: "default", want: [][]string{{"-passes=default<O2>", unrollFlag}}},
		{name: "conservative profile", profile: "conservative", want: [][]string{{"-passes=default<O1>"}}},
		{name: "aggressive profile", profile: "aggressive", want: [][]string{{"-passes=default<O3>"}}},
		{name: "verifier-safe profile", profile: "verifier-safe",
			want: [][]string{slices.Concat([]string{"-passes=" + VerifierSafePipeline}, targetFlags)}},
		{name: "explicit pipeline overrides profile", pipeline: "default<O1>", profile: "aggressive",
			want: [][]string{{"-passes=default<O1>"}}},
		{name: "explicit pipeline that runs before LTO", pipeline: "thinlto-pre-link<O2>",
			want: [][]string{{"-passes=thinlto-pre-link<O2>"}}},
		{name: "explicit pipeline without a default one, after the passes a build needs", pipeline: "sroa,loop(loop-rotate)",
			want: [][]string{targetRun, {"-passes=sroa,loop(loop-rotate)"}}},
		{name: "custom passes after the profile's", profile: "default", custom: []string{"-inline", " instcombine "},
			want: [][]string{{"-passes=default<O2>,function(inline,instcombine)", unrollFlag}}},
		{name: "custom passes after the pipeline", pipeline: "function(dce)", profile: "default", custom: []string{"dse"},
			want: [][]string{targetRun, {"-passes=function(dce),function(dse)"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			last := len(tt.want) - 1
			tt.want[last] = append(tt.want[last], loopFlags...)
			if got := OptRuns(tt.pipeline, tt.profile, tt.custom); !slices.EqualFunc(got, tt.want, slices.Equal) {
				t.Errorf("OptRuns(%q, %q, %q) = %q, want %q", tt.pipeline, tt.profile, tt.custom, got, tt.want)
			}
		})
	}
}
