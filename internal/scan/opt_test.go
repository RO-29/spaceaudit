package scan

import (
	"testing"

	"github.com/RO-29/spaceaudit/internal/model"
)

func TestIsExcludedBySpotlight(t *testing.T) {
	ex := []string{"/Users/u/go", "/Users/u/.claude", "/Users/u/ghl-mac"}
	cases := []struct {
		path string
		want bool
	}{
		{"/Users/u/go", true},
		{"/Users/u/go/pkg/mod", true},
		{"/Users/u/google-cloud-sdk", false},
		{"/Users/u/.claude/projects", true},
		{"/Users/u/work/builds.noindex/app", true},
		{"/Users/u/Developer/app", false},
	}
	for _, tc := range cases {
		if got := isExcludedBySpotlight(tc.path, ex); got != tc.want {
			t.Errorf("isExcludedBySpotlight(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestAnalyzeSpotlightExclusions(t *testing.T) {
	ex := []string{
		"/Users/u/.claude",
		"/Users/u/.claude/plugins/cache/node_modules",
		"/Users/u/deleted-worktree",
		"/Users/u/ghl-mac",
	}
	existing := map[string]bool{
		"/Users/u/.claude": true,
		"/Users/u/ghl-mac": true,
	}
	st := analyzeSpotlightExclusions(ex, func(p string) bool { return existing[p] })
	if st.total != 4 || len(st.redundant) != 1 || len(st.stale) != 1 {
		t.Fatalf("unexpected exclusion stats: %+v", st)
	}
}

func TestParseCargoConfig(t *testing.T) {
	cfg := parseCargoConfig(`
[build]
rustc-wrapper = "kache"
# build-dir = "/tmp/shared"
[target.aarch64-apple-darwin]
linker = "clang"
`)
	if cfg.rustcWrapper != "kache" || cfg.sharedTarget != "" || cfg.sharedBuildDir != "" {
		t.Fatalf("unexpected cargo config: %+v", cfg)
	}
	bad := parseCargoConfig("[build]\ntarget-dir = \"/tmp/shared-target\"\n")
	if bad.sharedTarget != "/tmp/shared-target" {
		t.Fatalf("want sharedTarget, got %+v", bad)
	}
}

func TestTotalsKeepDoesNotShadowReclaimable(t *testing.T) {
	in := []model.Finding{
		{ID: "keep-parent", Safety: model.Keep, Paths: []string{"/Users/u/ghl-mac"}, Bytes: 10 << 30},
		{ID: "safe-child", Safety: model.Safe, Paths: []string{"/Users/u/ghl-mac/wt/node_modules"}, Bytes: 2 << 30},
	}
	got := totals(in)
	if got.Safe != 2<<30 || got.Keep != 10<<30 {
		t.Fatalf("Keep finding shadowed Safe child: got %+v", got)
	}
}
