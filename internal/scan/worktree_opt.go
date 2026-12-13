package scan

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
	"github.com/RO-29/spaceaudit/internal/probe"
)

type cargoConfigInfo struct {
	rustcWrapper   string
	sharedTarget   string
	sharedBuildDir string
}

func parseCargoConfig(text string) cargoConfigInfo {
	var info cargoConfigInfo
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "build" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.Trim(strings.TrimSpace(parts[1]), `"'` + "`")
		switch k {
		case "rustc-wrapper":
			info.rustcWrapper = v
		case "target-dir":
			info.sharedTarget = v
		case "build-dir":
			info.sharedBuildDir = v
		}
	}
	return info
}

// worktreeOptFindings audits Node, Rust, and Go worktree space and build cache optimizations.
func (e *Env) worktreeOptFindings(worktrees []string, cands []candidate) []model.Finding {
	var out []model.Finding
	if f := e.nodeWorktreeOpt(worktrees, cands); f != nil {
		out = append(out, *f)
	}
	if f := e.rustWorktreeOpt(worktrees, cands); f != nil {
		out = append(out, *f)
	}
	if f := e.goWorktreeOpt(worktrees, cands); f != nil {
		out = append(out, *f)
	}
	return out
}

func (e *Env) nodeWorktreeOpt(worktrees []string, cands []candidate) *model.Finding {
	var nmPaths []string
	seen := map[string]bool{}
	for _, wt := range worktrees {
		nm := filepath.Join(wt, "node_modules")
		if fsx.Exists(nm) && !seen[nm] {
			seen[nm] = true
			nmPaths = append(nmPaths, nm)
		}
	}
	for _, c := range cands {
		if c.kind == "node_modules" && !seen[c.path] {
			for _, wt := range worktrees {
				if fsx.Under(c.path, wt) {
					seen[c.path] = true
					nmPaths = append(nmPaths, c.path)
					break
				}
			}
		}
	}

	havePnpm := probe.Have("pnpm")
	pnpmGVS := ""
	pnpmImport := ""
	if havePnpm {
		if out, err := probe.Run(4*time.Second, "pnpm", "config", "get", "enable-global-virtual-store"); err == nil {
			pnpmGVS = strings.TrimSpace(out)
		}
		if out, err := probe.Run(4*time.Second, "pnpm", "config", "get", "package-import-method"); err == nil {
			pnpmImport = strings.TrimSpace(out)
		}
	}
	haveCow := probe.Have("git-cow-worktree")

	var apparent, cloned, physical int64
	for _, p := range nmPaths {
		u := e.measure(p)
		apparent += u.Bytes
		cloned += u.Cloned
		if u.Cloned > 0 && u.Freeable >= 0 {
			physical += u.Freeable
		} else {
			physical += u.Bytes
		}
	}

	pnpmNeedsOpt := havePnpm && pnpmGVS != "true"
	unsharedCopies := len(nmPaths) >= 2 && physical >= 200<<20 && cloned*2 < apparent
	if !unsharedCopies && !(pnpmNeedsOpt && (len(nmPaths) >= 1 || (havePnpm && fsx.Exists(filepath.Join(e.Home, "Library/pnpm/store"))))) {
		switch {
		case havePnpm && pnpmGVS == "true" && haveCow:
			e.fact("node worktree cache", "pnpm global store + git cow-worktree", "Worktrees share node_modules via APFS copy-on-write and pnpm's global virtual store.")
		case havePnpm && pnpmGVS == "true":
			e.fact("node worktree cache", "pnpm global virtual store", "Fresh pnpm installs share one global virtual store across worktrees.")
		case haveCow && (len(nmPaths) > 0 || len(worktrees) > 0):
			e.fact("node worktree cache", "git cow-worktree enabled", "APFS copy-on-write worktrees share node_modules disk blocks.")
		}
		return nil
	}

	var reasons, cmds, verify []string
	if len(nmPaths) > 0 {
		reasons = append(reasons, strconv.Itoa(len(nmPaths))+" git worktrees contain node_modules totaling "+fsx.Human(apparent)+" apparent ("+fsx.Human(physical)+" unique physical, "+fsx.Human(cloned)+" shared by APFS clones).")
	}
	if unsharedCopies {
		if haveCow {
			reasons = append(reasons, "Several worktree node_modules folders hold unshared copies. Create worktrees with git cow-worktree (APFS cp -cRp clones) so node_modules adds near-zero physical disk space.")
		} else {
			reasons = append(reasons, "Worktrees hold full unshared copies of node_modules. Use APFS copy-on-write worktrees (cp -cRp) or pnpm global virtual store to avoid duplicating dependencies.")
		}
	}
	if pnpmNeedsOpt {
		reasons = append(reasons, "pnpm global virtual store is off (enable-global-virtual-store="+orDefault(pnpmGVS, "unset")+", package-import-method="+orDefault(pnpmImport, "auto")+"). Turning it on makes fresh pnpm installs inside worktrees link into one shared store.")
		verify = append(verify, "pnpm config get enable-global-virtual-store && pnpm config get package-import-method")
		cmds = append(cmds, "pnpm config set enable-global-virtual-store true", "pnpm config set package-import-method clone-or-copy")
	}
	if len(verify) == 0 && len(nmPaths) > 0 {
		verify = append(verify, "du -sh "+e.Q(nmPaths[0]))
	}
	if len(cmds) == 0 {
		cmds = append(cmds, "git cow-worktree <path> -b <branch>")
	}

	return &model.Finding{
		ID:         id("worktree-opt-node", e.Home),
		Rule:       "worktree-opt-node",
		Category:   catDev,
		Title:      "Node worktree disk optimization (" + strconv.Itoa(len(nmPaths)) + " worktree node_modules)",
		Paths:      nmPaths,
		Bytes:      physical,
		Safety:     model.Keep,
		Confidence: "high",
		Reasons:    reasons,
		Verify:     verify,
		Commands:   cmds,
		Notes: []string{
			"APFS copy-on-write clones show full apparent size in du and Finder while sharing disk blocks. Measure real free space with df -h.",
		},
		Restore: "pnpm config delete enable-global-virtual-store",
	}
}

func (e *Env) rustWorktreeOpt(worktrees []string, cands []candidate) *model.Finding {
	haveCargo := probe.Have("cargo")
	var targetPaths []string
	var rustProjects []string
	seenTarget := map[string]bool{}
	seenProj := map[string]bool{}

	for _, wt := range worktrees {
		if fsx.Exists(filepath.Join(wt, "Cargo.toml")) {
			seenProj[wt] = true
			rustProjects = append(rustProjects, wt)
			t := filepath.Join(wt, "target")
			if fsx.Exists(t) && !seenTarget[t] {
				seenTarget[t] = true
				targetPaths = append(targetPaths, t)
			}
		}
	}
	for _, c := range cands {
		if c.kind == "target" && fsx.Exists(filepath.Join(filepath.Dir(c.path), "Cargo.toml")) {
			proj := filepath.Dir(c.path)
			if !seenProj[proj] {
				seenProj[proj] = true
				rustProjects = append(rustProjects, proj)
			}
			if !seenTarget[c.path] {
				seenTarget[c.path] = true
				targetPaths = append(targetPaths, c.path)
			}
		}
	}
	if !haveCargo && len(rustProjects) == 0 && len(targetPaths) == 0 {
		return nil
	}

	cfgBytes, _ := os.ReadFile(filepath.Join(e.Home, ".cargo/config.toml"))
	cfg := parseCargoConfig(string(cfgBytes))
	envWrapper := os.Getenv("RUSTC_WRAPPER")
	envTarget := os.Getenv("CARGO_TARGET_DIR")

	wrapper := cfg.rustcWrapper
	if envWrapper != "" {
		wrapper = envWrapper
	}
	sharedDir := cfg.sharedTarget
	if cfg.sharedBuildDir != "" {
		sharedDir = cfg.sharedBuildDir
	}
	if envTarget != "" {
		sharedDir = envTarget
	}

	hasKache := strings.Contains(strings.ToLower(wrapper), "kache") && probe.Have("kache")
	hasUnsafeShared := sharedDir != ""

	var apparent, cloned, physical int64
	for _, p := range targetPaths {
		u := e.measure(p)
		apparent += u.Bytes
		cloned += u.Cloned
		if u.Cloned > 0 && u.Freeable >= 0 {
			physical += u.Freeable
		} else {
			physical += u.Bytes
		}
	}

	if hasKache && !hasUnsafeShared {
		e.fact("rust worktree cache", "kache enabled", "Per-worktree target/ with APFS clonefile restore via kache.")
		return nil
	}

	cargoHome := filepath.Join(e.Home, ".cargo")
	if len(rustProjects) == 0 && len(targetPaths) == 0 && !hasUnsafeShared && e.measure(cargoHome).Bytes < 100<<20 {
		return nil
	}

	var reasons, risks, cmds, verify []string
	if hasUnsafeShared {
		reasons = append(reasons, "A shared Cargo target/build directory is configured ("+sharedDir+").")
		risks = append(risks, "Sharing one CARGO_TARGET_DIR or build.build-dir across git worktrees serializes parallel builds on one lock and can silently run another worktree's compiled binary due to Cargo fingerprint collisions.")
	}
	if len(targetPaths) > 0 {
		reasons = append(reasons, strconv.Itoa(len(targetPaths))+" Rust target/ folders use "+fsx.Human(apparent)+" apparent ("+fsx.Human(physical)+" unique physical, "+fsx.Human(cloned)+" shared by APFS clones).")
	} else {
		reasons = append(reasons, "Cargo is installed without an APFS clonefile compiler cache (kache). Each Rust worktree will recompile and duplicate third-party crates in its own target/ folder.")
	}
	if !hasKache {
		reasons = append(reasons, "Use kache with a separate target/ per worktree: kache stores compiled crates once and restores hits as APFS copy-on-write clones with zero lock contention. (sccache copies outputs into each target/ and does not save disk space.)")
		cmds = append(cmds,
			"cargo install kache --locked",
			"kache init -y --no-shell",
			"kache doctor --probe",
		)
	}
	verify = append(verify, "cat ~/.cargo/config.toml 2>/dev/null; echo CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset}")

	title := "Rust worktree cache optimization (kache not configured)"
	if hasUnsafeShared {
		title = "Rust worktree warning: shared CARGO_TARGET_DIR / build-dir detected"
	}
	return &model.Finding{
		ID:         id("worktree-opt-rust", e.Home),
		Rule:       "worktree-opt-rust",
		Category:   catDev,
		Title:      title,
		Paths:      targetPaths,
		Bytes:      physical,
		Safety:     model.Keep,
		Confidence: "high",
		Reasons:    reasons,
		Risks:      risks,
		Verify:     verify,
		Commands:   cmds,
		Notes: []string{
			"Pass --no-shell to kache init so it configures Cargo rustc-wrapper without adding global C/C++ shims on PATH.",
			"Keep target/ private per worktree so git worktree remove cleans it up automatically.",
		},
		Restore: "Remove rustc-wrapper from ~/.cargo/config.toml or run builds with KACHE_DISABLED=1.",
	}
}

func (e *Env) goWorktreeOpt(worktrees []string, cands []candidate) *model.Finding {
	if !probe.Have("go") {
		return nil
	}
	out, err := probe.Run(5*time.Second, "go", "env", "GOFLAGS", "GOCACHE", "GOMODCACHE", "GOCACHEPROG")
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	get := func(i int) string {
		if i < len(lines) {
			return strings.TrimSpace(lines[i])
		}
		return ""
	}
	goflags := get(0)
	gocache := get(1)
	gomodcache := get(2)
	gocacheprog := get(3)

	hasTrimpath := strings.Contains(goflags, "-trimpath")
	hasLRU := gocacheprog != "" || probe.Have("go-cache-cleanup")

	var cacheBytes int64
	var paths []string
	if gocache != "" && fsx.Exists(gocache) {
		cacheBytes += e.measure(gocache).Bytes
		paths = append(paths, gocache)
	}
	if gomodcache != "" && fsx.Exists(gomodcache) {
		cacheBytes += e.measure(gomodcache).Bytes
		paths = append(paths, gomodcache)
	}

	if hasTrimpath && hasLRU {
		e.fact("go worktree cache", "optimized (-trimpath + LRU cap)", "Worktrees share GOCACHE entries and keep build cache size bounded.")
		return nil
	}

	goWorktrees := 0
	for _, wt := range worktrees {
		if fsx.Exists(filepath.Join(wt, "go.mod")) {
			goWorktrees++
		}
	}
	if goWorktrees == 0 && cacheBytes < 50<<20 {
		return nil
	}

	var reasons, cmds []string
	if !hasTrimpath {
		reasons = append(reasons, "go env GOFLAGS does not include -trimpath. Without -trimpath, Go hashes each worktree's absolute directory path into GOCACHE keys, causing every new git worktree to recompile in-module packages and duplicate cache entries.")
		cmds = append(cmds, "go env -w GOFLAGS=-trimpath")
	}
	if !hasLRU {
		reasons = append(reasons, "Stock Go trims GOCACHE only after 5 days with no size cap. Under parallel worktrees and agents, GOCACHE ("+fsx.Human(e.measure(gocache).Bytes)+" now) can grow to tens of gigabytes.")
		cmds = append(cmds,
			"go install github.com/ajbeck/go-cache-cleanup@latest",
			"go-cache-cleanup agent install --max 20GB --target 15GB --min-age 2h --interval 1h",
		)
	}
	if goWorktrees > 0 {
		reasons = append(reasons, strconv.Itoa(goWorktrees)+" Go git worktrees detected; GOCACHE and GOMODCACHE ("+fsx.Human(cacheBytes)+" combined) are concurrent-safe and should stay shared across worktrees.")
	}

	sort.Strings(paths)
	return &model.Finding{
		ID:         id("worktree-opt-go", e.Home),
		Rule:       "worktree-opt-go",
		Category:   catDev,
		Title:      "Go worktree build cache optimization (" + fsx.Human(cacheBytes) + " in Go caches)",
		Paths:      paths,
		Bytes:      cacheBytes,
		Safety:     model.Keep,
		Confidence: "high",
		Reasons:    reasons,
		Verify:     []string{"go env GOFLAGS GOCACHE GOMODCACHE GOCACHEPROG"},
		Commands:   cmds,
		Notes: []string{
			"Do not give each worktree or agent an isolated GOCACHE/GOMODCACHE: Go caches are content-addressed and concurrent-safe, so sharing one cache avoids N cold downloads and builds.",
			"-trimpath makes file paths in stack traces and debug info module-relative.",
		},
		Restore: "go env -u GOFLAGS",
	}
}
