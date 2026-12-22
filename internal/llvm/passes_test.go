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
		{"inlines what the transform marks", "always-inline", true},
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
		name       string
		pipeline   string
		profile    string
		want       string
		wantUnroll bool
	}{
		{"explicit pipeline wins", "function(dce)", "aggressive", "function(dce)", false},
		{"explicit default<O2> keeps its unroll threshold", "default<O2>", "", "default<O2>", false},
		{"conservative profile", "", "conservative", "default<O1>", false},
		{"default profile", "", "default", DefaultPassPipeline, true},
		{"aggressive profile", "", "aggressive", "default<O3>", false},
		{"verifier-safe profile", "", "verifier-safe", VerifierSafePipeline, false},
		{"case insensitive profile", "", "AGGRESSIVE", "default<O3>", false},
		{"whitespace trimmed from pipeline", "  function(dce)  ", "", "function(dce)", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, unroll := resolvePassPipeline(tt.pipeline, tt.profile)
			if got != tt.want || unroll != tt.wantUnroll {
				t.Errorf("resolvePassPipeline(%q, %q) = %q, %v; want %q, %v",
					tt.pipeline, tt.profile, got, unroll, tt.want, tt.wantUnroll)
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

func TestOptArgs(t *testing.T) {
	tests := []struct {
		name     string
		pipeline string
		profile  string
		custom   []string
		want     []string
	}{
		{name: "default profile", profile: "default", want: []string{"-passes=default<O2>", unrollFlag}},
		{name: "conservative profile", profile: "conservative", want: []string{"-passes=default<O1>"}},
		{name: "aggressive profile", profile: "aggressive", want: []string{"-passes=default<O3>"}},
		{name: "verifier-safe profile", profile: "verifier-safe", want: []string{"-passes=" + VerifierSafePipeline}},
		{name: "explicit pipeline overrides profile", pipeline: "function(dce)", profile: "aggressive",
			want: []string{"-passes=function(dce)"}},
		{name: "custom passes after the profile's", profile: "default", custom: []string{"-inline", " instcombine "},
			want: []string{"-passes=default<O2>,function(inline,instcombine)", unrollFlag}},
		{name: "custom passes after the pipeline", pipeline: "function(dce)", profile: "default", custom: []string{"dse"},
			want: []string{"-passes=function(dce),function(dse)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := OptArgs(tt.pipeline, tt.profile, tt.custom); !slices.Equal(got, tt.want) {
				t.Errorf("OptArgs(%q, %q, %q) = %q, want %q", tt.pipeline, tt.profile, tt.custom, got, tt.want)
			}
		})
	}
}
