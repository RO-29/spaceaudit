package scan

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
	"github.com/RO-29/spaceaudit/internal/probe"
)

const catSpotlight = "Spotlight and search"

type spotlightTarget struct {
	rel   string
	label string
	kind  string // "ai" or "cache"
}

var spotlightTargets = []spotlightTarget{
	{".claude", "Claude Code sessions, transcripts and worktrees", "ai"},
	{".codex", "Codex sessions and worktrees", "ai"},
	{".cursor", "Cursor extensions and agent state", "ai"},
	{"Library/Application Support/Cursor", "Cursor workspace storage and caches", "ai"},
	{".local/share/opencode", "OpenCode session database and logs", "ai"},
	{".cache/opencode", "OpenCode cache", "ai"},
	{".gemini", "Gemini CLI checkpoints and worktrees", "ai"},
	{".copilot", "GitHub Copilot CLI logs", "ai"},
	{".paseo", "Paseo agent worktrees", "ai"},
	{".codepanel", "CodePanel agent runner state", "ai"},
	{".npm", "npm cache and npx packages", "cache"},
	{".pnpm-store", "pnpm package store", "cache"},
	{"Library/pnpm", "pnpm global store and virtual store", "cache"},
	{".bun", "Bun install cache", "cache"},
	{".cargo", "Cargo crate registry and git checkouts", "cache"},
	{".rustup", "Rustup toolchains and docs", "cache"},
	{"go/pkg/mod", "Go module cache", "cache"},
	{"Library/Caches/go-build", "Go compiled build cache", "cache"},
	{"Library/Caches/uv", "uv Python package cache", "cache"},
	{"Library/Caches/ms-playwright", "Playwright browser binaries", "cache"},
	{"Library/Developer", "Xcode DerivedData and simulator images", "cache"},
}

// isExcludedBySpotlight reports whether p is covered by a Search Privacy entry or a .noindex ancestor.
func isExcludedBySpotlight(p string, exclusions []string) bool {
	clean := filepath.Clean(p)
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if strings.HasSuffix(seg, ".noindex") {
			return true
		}
	}
	for _, ex := range exclusions {
		ex = filepath.Clean(ex)
		if ex == "" || ex == "/" {
			continue
		}
		if clean == ex || fsx.Under(clean, ex) {
			return true
		}
	}
	return false
}

type exclusionStats struct {
	total     int
	stale     []string
	redundant []string
}

func analyzeSpotlightExclusions(exclusions []string, exists func(string) bool) exclusionStats {
	st := exclusionStats{total: len(exclusions)}
	clean := make([]string, 0, len(exclusions))
	seen := map[string]bool{}
	for _, raw := range exclusions {
		p := filepath.Clean(raw)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		clean = append(clean, p)
	}
	sort.Slice(clean, func(i, j int) bool {
		if len(clean[i]) != len(clean[j]) {
			return len(clean[i]) < len(clean[j])
		}
		return clean[i] < clean[j]
	})
	var kept []string
	for _, p := range clean {
		covered := false
		for _, parent := range kept {
			if fsx.Under(p, parent) {
				covered = true
				break
			}
		}
		if covered {
			st.redundant = append(st.redundant, p)
			continue
		}
		if !exists(p) {
			st.stale = append(st.stale, p)
			continue
		}
		kept = append(kept, p)
	}
	return st
}

// spotlightAudit checks Spotlight indexing state, Search Privacy exclusions, and unexcluded dev/AI roots.
func (e *Env) spotlightAudit(worktrees []string, cands []candidate) []model.Finding {
	out, err := probe.Run(5*time.Second, "mdutil", "-s", "/System/Volumes/Data")
	if err != nil {
		out, err = probe.Run(5*time.Second, "mdutil", "-s", "/")
	}
	if err != nil {
		return nil
	}
	if strings.Contains(strings.ToLower(out), "disabled") {
		e.fact("spotlight indexing", "disabled", "Spotlight indexing is turned off on the Data volume.")
		return nil
	}
	e.fact("spotlight indexing", "enabled", "Spotlight indexes changes in real time unless paths are in Search Privacy.")

	exclusions, err := probe.SpotlightExclusions(5 * time.Second)
	if err != nil {
		e.fact("spotlight exclusions", "unknown", "Could not read Search Privacy exclusions via Metadata.framework.")
		return nil
	}
	stats := analyzeSpotlightExclusions(exclusions, fsx.Exists)
	note := "Read from System Settings > Spotlight > Search Privacy."
	if len(stats.stale) > 0 || len(stats.redundant) > 0 {
		note = strconv.Itoa(len(stats.redundant)) + " redundant nested entries and " + strconv.Itoa(len(stats.stale)) + " missing paths."
	}
	e.fact("spotlight exclusions", strconv.Itoa(stats.total)+" paths", note)

	var findings []model.Finding

	skipTop := map[string]bool{"Desktop": true, "Documents": true, "Downloads": true, "Library": true, "Applications": true, "Pictures": true, "Movies": true, "Music": true, "Public": true}
	rootHits := map[string]int{}
	addHit := func(p string) {
		rel, err := filepath.Rel(e.Home, p)
		if err != nil || strings.HasPrefix(rel, "..") || rel == "." {
			return
		}
		top := strings.SplitN(rel, string(filepath.Separator), 2)[0]
		if top == "" || strings.HasPrefix(top, ".") || skipTop[top] {
			return
		}
		rootHits[filepath.Join(e.Home, top)]++
	}
	for _, wt := range worktrees {
		addHit(wt)
	}
	for _, c := range cands {
		if c.kind == "node_modules" || c.kind == "target" || c.kind == ".next" || c.kind == ".venv" {
			addHit(c.path)
		}
	}

	type unexcluded struct {
		path    string
		label   string
		kind    string
		bytes   int64
		indexed int
	}
	var missing []unexcluded
	seenMissing := map[string]bool{}

	for root, count := range rootHits {
		if count < 2 || isExcludedBySpotlight(root, exclusions) || !fsx.Exists(root) {
			continue
		}
		seenMissing[root] = true
		idx := countSpotlightMatches(root, "package.json") + countSpotlightMatches(root, "Cargo.toml")
		missing = append(missing, unexcluded{
			path:    root,
			label:   "workspace root (" + strconv.Itoa(count) + " worktrees/build folders)",
			kind:    "workspace",
			bytes:   e.measure(root).Bytes,
			indexed: idx,
		})
	}

	for _, t := range spotlightTargets {
		full := filepath.Join(e.Home, t.rel)
		if seenMissing[full] || !fsx.Exists(full) || isExcludedBySpotlight(full, exclusions) {
			continue
		}
		u := e.measure(full)
		if u.Bytes < 10<<20 {
			continue
		}
		seenMissing[full] = true
		missing = append(missing, unexcluded{
			path:  full,
			label: t.label,
			kind:  t.kind,
			bytes: u.Bytes,
		})
	}

	if len(missing) > 0 {
		sort.Slice(missing, func(i, j int) bool {
			if missing[i].kind != missing[j].kind && (missing[i].kind == "workspace" || missing[j].kind == "workspace") {
				return missing[i].kind == "workspace"
			}
			return missing[i].bytes > missing[j].bytes
		})
		var totalBytes int64
		var paths []string
		var summary []string
		var excludeCmds []string
		var verifyCmds []string
		totalIndexed := 0
		for _, m := range missing {
			totalBytes += m.bytes
			totalIndexed += m.indexed
			paths = append(paths, m.path)
			line := e.Pretty(m.path) + " (" + fsx.Human(m.bytes) + ", " + m.label + ")"
			if m.indexed > 0 {
				line += ", " + strconv.Itoa(m.indexed) + " indexed manifests"
			}
			summary = append(summary, line)
			excludeCmds = append(excludeCmds, spotlightExcludeCmd(m.path))
			if len(verifyCmds) < 3 {
				verifyCmds = append(verifyCmds, "mdfind -onlyin "+e.Q(m.path)+" 'kMDItemFSName == \"*\"' | wc -l")
			}
		}
		reasons := []string{
			strconv.Itoa(len(missing)) + " high-churn AI, cache or workspace folders (" + fsx.Human(totalBytes) + ") are not in Spotlight Search Privacy.",
			"Unexcluded folders: " + strings.Join(limit(summary, 8), "; ") + ".",
			"Spotlight re-indexes file churn in worktrees, node_modules, Rust target/ folders and AI transcripts, burning mds_stores CPU and growing .Spotlight-V100.",
		}
		if totalIndexed > 0 {
			reasons = append(reasons, "Spotlight currently indexes "+strconv.Itoa(totalIndexed)+" package.json/Cargo.toml manifests inside these workspace folders.")
		}
		findings = append(findings, model.Finding{
			ID:         id("spotlight-unexcluded", strings.Join(paths, "|")),
			Rule:       "spotlight-unexcluded",
			Category:   catSpotlight,
			Title:      "Spotlight indexes " + strconv.Itoa(len(missing)) + " high-churn AI, cache or workspace folders",
			Paths:      paths,
			Bytes:      totalBytes,
			Safety:     model.Keep,
			Confidence: "high",
			Reasons:    reasons,
			Risks: []string{
				"Spotlight, Finder search and mdfind will not return files inside excluded folders. Exclude only folders you search with rg/git instead of Spotlight.",
			},
			Verify:   verifyCmds,
			Commands: excludeCmds,
			Notes: []string{
				".metadata_never_index files inside subfolders no longer stop Spotlight on modern macOS, and editing VolumeConfiguration.plist directly does not reliably apply. Use System Settings > Spotlight > Search Privacy or the _MDSetExclusion commands above.",
				"To reclaim old .Spotlight-V100 index space after excluding folders, rebuild the index once with: sudo mdutil -E /System/Volumes/Data",
			},
			Restore: "Remove the folder in System Settings > Spotlight > Search Privacy (or run _MDSetExclusion(path, 0)).",
		})
	}

	if len(stats.stale)+len(stats.redundant) >= 50 {
		totalNoise := len(stats.stale) + len(stats.redundant)
		findings = append(findings, model.Finding{
			ID:         id("spotlight-stale-exclusions", e.Home),
			Rule:       "spotlight-stale-exclusions",
			Category:   catSpotlight,
			Title:      "Spotlight Search Privacy list holds " + strconv.Itoa(totalNoise) + " stale or redundant entries",
			Paths:      []string{},
			Bytes:      0,
			Safety:     model.Keep,
			Confidence: "high",
			Reasons: []string{
				"Your Search Privacy list has " + strconv.Itoa(stats.total) + " entries: " + strconv.Itoa(len(stats.redundant)) + " child paths already covered by an excluded parent and " + strconv.Itoa(len(stats.stale)) + " paths that no longer exist on disk.",
				"Excluding parent folders (such as ~/google-cloud-sdk or ~/.vscode) instead of individual __pycache__ or deleted worktree leaves keeps Search Privacy fast and readable.",
			},
			Verify: []string{
				`osascript -l JavaScript -e 'ObjC.import("CoreServices");ObjC.bindFunction("_MDCopyExclusionList",["id",[]]);console.log(ObjC.unwrap($._MDCopyExclusionList()).length)'`,
			},
			Commands: []string{
				`osascript -l JavaScript -e 'ObjC.import("CoreServices");ObjC.import("Foundation");ObjC.bindFunction("_MDCopyExclusionList",["id",[]]);ObjC.bindFunction("_MDSetExclusion",["int",["id","int"]]);var fm=$.NSFileManager.defaultManager,xs=ObjC.unwrap($._MDCopyExclusionList()).map(function(x){return ObjC.unwrap(x)}).sort(function(a,b){return a.length-b.length}),kept=[],rm=0;xs.forEach(function(p){var cov=kept.some(function(k){return p===k||p.indexOf(k+"/")===0});if(cov||!fm.fileExistsAtPath(p)){if($._MDSetExclusion($(p),0)===0)rm++}else{kept.push(p)}});console.log("Removed "+rm+" stale/redundant entries; kept "+kept.length)'`,
			},
			Notes: []string{
				"This command removes only missing paths and child entries already covered by an excluded parent folder. Every active parent exclusion stays in place.",
			},
			Restore: "Re-add any path in System Settings > Spotlight > Search Privacy.",
		})
	}

	return findings
}

func countSpotlightMatches(dir, name string) int {
	out, err := probe.Run(4*time.Second, "mdfind", "-onlyin", dir, "-name", name)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

func spotlightExcludeCmd(p string) string {
	escaped := strings.ReplaceAll(p, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	escaped = strings.ReplaceAll(escaped, `'`, `'"'"'`)
	return `osascript -l JavaScript -e 'ObjC.import("CoreServices");ObjC.bindFunction("_MDSetExclusion",["int",["id","int"]]);var st=$._MDSetExclusion($("` + escaped + `"),1);console.log(st===0?"Excluded: ` + escaped + `":"Status "+st)'`
}
