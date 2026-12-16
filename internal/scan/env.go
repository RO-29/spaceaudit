package scan

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
	"github.com/RO-29/spaceaudit/internal/probe"
)

// Options control one scan.
type Options struct {
	Home        string
	MinBytes    int64         // findings smaller than this are dropped
	LargeBytes  int64         // single files or bundles at or above this are listed
	ActiveFor   time.Duration // a project edited within this window counts as active
	StaleAfter  time.Duration // a project untouched for this long counts as stale
	Quick       bool          // skip the full home walk
	NoDocker    bool
	Jobs        int
	LowPriority bool // throttle CPU and worker count for background/live scans
	Progress    func(string)
	Events      func(model.Event)
	AskAccess   bool // let macOS show privacy prompts instead of skipping protected folders
	Remotes     []string
	NoTailscale bool
	NoRemote    bool
}

type sizeEntry struct {
	done     chan struct{}
	u        fsx.Usage
	children map[string]fsx.Usage
	hasChild bool
}

// Env is the shared, read-only state for every rule.
type Env struct {
	Opt     Options
	Home    string
	Now      time.Time
	fullDisk bool
	open    []openFile // sorted by path
	procs   map[int]string
	gitMu   sync.Mutex
	git     map[string]*repoInfo
	actMu   sync.Mutex
	act     map[string]time.Time
	Facts   []model.Fact
	Warn    []string
	sizesMu sync.Mutex
	sizeMap map[string]*sizeEntry
	onWalk  func(files, bytes int64, where string)
	skipMu  sync.Mutex
	skipped map[string]string // protected folders that were not opened, with the reason
	warnMu  sync.Mutex
}

type openFile struct {
	path string
	pid  int
}

type repoInfo struct {
	done       chan struct{}
	top        string
	lastCommit time.Time
	dirty      int
	err        error // git could not read the repo, so nothing about it is known
}

func newEnv(o Options) *Env {
	e := &Env{
		Opt: o, Home: o.Home, Now: time.Now(),
		procs: map[int]string{}, git: map[string]*repoInfo{},
		act: map[string]time.Time{}, sizeMap: map[string]*sizeEntry{},
	}
	e.loadOpenFiles()
	return e
}

func (e *Env) skip(p, why string) {
	e.skipMu.Lock()
	if e.skipped == nil {
		e.skipped = map[string]string{}
	}
	e.skipped[p] = why
	e.skipMu.Unlock()
}

func (e *Env) warn(s string) {
	e.warnMu.Lock()
	e.Warn = append(e.Warn, s)
	e.warnMu.Unlock()
}

func (e *Env) fact(k, v, note string) {
	e.warnMu.Lock()
	e.Facts = append(e.Facts, model.Fact{Key: k, Value: v, Note: note})
	e.warnMu.Unlock()
}

func skipOpenPath(p string) bool {
	return strings.HasPrefix(p, "/dev/") ||
		strings.HasPrefix(p, "/usr/lib/") ||
		strings.HasPrefix(p, "/System/Library/Frameworks/") ||
		strings.HasPrefix(p, "/System/Library/PrivateFrameworks/") ||
		strings.HasPrefix(p, "/System/Library/Dyld/") ||
		strings.HasPrefix(p, "/System/Library/CoreServices/")
}

// loadOpenFiles streams one lsof snapshot of open files for this user while discarding system library noise.
func (e *Env) loadOpenFiles() {
	pid := 0
	var seenForPID map[string]struct{}
	lines := 0
	err := probe.Stream(90*time.Second, func(line string) {
		if line == "" {
			return
		}
		lines++
		switch line[0] {
		case 'p':
			pid, _ = strconv.Atoi(line[1:])
			seenForPID = map[string]struct{}{}
		case 'c':
			e.procs[pid] = line[1:]
		case 'n':
			p := line[1:]
			if !strings.HasPrefix(p, "/") || skipOpenPath(p) {
				return
			}
			if _, dup := seenForPID[p]; dup {
				return
			}
			seenForPID[p] = struct{}{}
			e.open = append(e.open, openFile{path: p, pid: pid})
		}
	}, "lsof", "-nP", "-u", strconv.Itoa(os.Getuid()), "-Fpcn")
	if err != nil && lines == 0 {
		e.warn("lsof failed, so the scan cannot see which folders running programs use: " + err.Error())
		return
	}
	sort.Slice(e.open, func(i, j int) bool { return e.open[i].path < e.open[j].path })
}

func (e *Env) ensureSizeMap() {
	if e.sizeMap == nil {
		e.sizeMap = map[string]*sizeEntry{}
	}
}

// storeSize records a measurement made during walkHome so later steps reuse it.
func (e *Env) storeSize(p string, u fsx.Usage) {
	p = filepath.Clean(p)
	e.sizesMu.Lock()
	e.ensureSizeMap()
	if _, exists := e.sizeMap[p]; !exists {
		ch := make(chan struct{})
		close(ch)
		e.sizeMap[p] = &sizeEntry{done: ch, u: u}
	}
	e.sizesMu.Unlock()
}

// cachedSize returns a completed measurement without starting a walk.
func (e *Env) cachedSize(p string) (fsx.Usage, bool) {
	p = filepath.Clean(p)
	e.sizesMu.Lock()
	ent := e.sizeMap[p]
	e.sizesMu.Unlock()
	if ent == nil {
		return fsx.Usage{}, false
	}
	select {
	case <-ent.done:
		return ent.u, true
	default:
		return fsx.Usage{}, false
	}
}

// measure caches and deduplicates concurrent folder measurements within one scan.
func (e *Env) measure(p string) fsx.Usage {
	p = filepath.Clean(p)
	e.sizesMu.Lock()
	e.ensureSizeMap()
	if ent, ok := e.sizeMap[p]; ok {
		e.sizesMu.Unlock()
		<-ent.done
		return ent.u
	}
	ent := &sizeEntry{done: make(chan struct{})}
	e.sizeMap[p] = ent
	e.sizesMu.Unlock()

	ent.u = fsx.MeasureWithin(p, measureLimit)
	close(ent.done)
	return ent.u
}

// measureWithChildren walks p once and caches both p and every direct child.
func (e *Env) measureWithChildren(p string) (fsx.Usage, map[string]fsx.Usage) {
	p = filepath.Clean(p)
	e.sizesMu.Lock()
	e.ensureSizeMap()
	if ent, ok := e.sizeMap[p]; ok && ent.hasChild {
		e.sizesMu.Unlock()
		<-ent.done
		return ent.u, ent.children
	}
	ent := &sizeEntry{done: make(chan struct{}), hasChild: true}
	e.sizeMap[p] = ent
	e.sizesMu.Unlock()

	u, children := fsx.MeasureWithChildren(p, measureLimit)
	ent.u = u
	ent.children = children
	close(ent.done)
	if len(children) > 0 {
		e.sizesMu.Lock()
		for name, cu := range children {
			cp := filepath.Join(p, name)
			if _, exists := e.sizeMap[cp]; !exists {
				ch := make(chan struct{})
				close(ch)
				e.sizeMap[cp] = &sizeEntry{done: ch, u: cu}
			}
		}
		e.sizesMu.Unlock()
	}
	return u, children
}

// measureAll sums cached stall-safe measurements across paths.
func (e *Env) measureAll(paths []string) fsx.Usage {
	var t fsx.Usage
	for _, p := range paths {
		u := e.measure(p)
		t.TimedOut = t.TimedOut || u.TimedOut
		t.Skipped = t.Skipped || u.Skipped
		t.Exists = t.Exists || u.Exists
		t.Bytes += u.Bytes
		t.Files += u.Files
		t.Denied += u.Denied
		t.Dataless += u.Dataless
		t.Shared += u.Shared
		t.Symlinks += u.Symlinks
		t.Cloned += u.Cloned
		t.Freeable += u.Freeable
		if u.Newest.After(t.Newest) {
			t.Newest = u.Newest
		}
	}
	return t
}

// projectActivity caches newest non-artifact file modification time per project folder.
func (e *Env) projectActivity(proj string) time.Time {
	e.actMu.Lock()
	if e.act == nil {
		e.act = map[string]time.Time{}
	}
	if t, ok := e.act[proj]; ok {
		e.actMu.Unlock()
		return t
	}
	e.actMu.Unlock()
	t := projectActivity(proj)
	e.actMu.Lock()
	e.act[proj] = t
	e.actMu.Unlock()
	return t
}

// UsersOf returns the programs that hold a file open at or below path.
func (e *Env) UsersOf(path string) []string {
	path = strings.TrimSuffix(path, "/")
	roots := []string{path}
	if r, err := filepath.EvalSymlinks(path); err == nil && r != path {
		roots = append(roots, r) // lsof reports /private/var for /var
	}
	seen := map[int]bool{}
	var names []string
	add := func(i int) {
		pid := e.open[i].pid
		if pid == os.Getpid() || seen[pid] {
			return
		}
		seen[pid] = true
		names = append(names, e.procs[pid]+" (pid "+strconv.Itoa(pid)+")")
	}
	for _, root := range roots {
		// Siblings such as "Foo.bar" sort between "Foo" and "Foo/", so search the two ranges separately.
		for i := sort.Search(len(e.open), func(i int) bool { return e.open[i].path >= root }); i < len(e.open) && e.open[i].path == root; i++ {
			add(i)
		}
		pre := root + "/"
		for i := sort.Search(len(e.open), func(i int) bool { return e.open[i].path >= pre }); i < len(e.open) && strings.HasPrefix(e.open[i].path, pre); i++ {
			add(i)
		}
	}
	return names
}

// AppRunning reports whether a process with one of these command names runs.
func (e *Env) AppRunning(names ...string) string {
	for _, c := range e.procs {
		for _, n := range names {
			if strings.EqualFold(c, n) || (len(n) > 4 && strings.HasPrefix(strings.ToLower(c), strings.ToLower(n))) {
				return c
			}
		}
	}
	return ""
}

// GitTop finds the repository root that contains dir, stopping at the home folder.
func GitTop(dir, home string) string {
	for d := dir; len(d) >= len(home) && d != "/"; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if d == home {
			break
		}
	}
	return ""
}

// repo caches git status and last commit per repository, blocking concurrent callers until populated.
func (e *Env) repo(top string) *repoInfo {
	e.gitMu.Lock()
	if e.git == nil {
		e.git = map[string]*repoInfo{}
	}
	if r, ok := e.git[top]; ok {
		e.gitMu.Unlock()
		<-r.done
		return r
	}
	r := &repoInfo{done: make(chan struct{}), top: top}
	e.git[top] = r
	e.gitMu.Unlock()

	if out, err := probe.Run(15*time.Second, "git", "-C", top, "log", "-1", "--format=%ct"); err == nil {
		if ts, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil {
			r.lastCommit = time.Unix(ts, 0)
		}
	}
	out, err := probe.Run(60*time.Second, "git", "-C", top, "status", "--porcelain", "--untracked-files=normal")
	if err != nil {
		r.err = err
	} else {
		r.dirty = strings.Count(out, "\n")
	}
	close(r.done)
	return r
}

// Tracked reports whether git tracks any file under path. An error means git could not answer.
func Tracked(top, path string) (bool, error) {
	out, err := probe.Run(30*time.Second, "git", "-C", top, "ls-files", "--", path)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) != "", nil
}

// Ignored reports whether git ignores path. check-ignore exits 1 for "not ignored" and 128 for an error.
func Ignored(top, path string) (bool, error) {
	_, err := probe.Run(15*time.Second, "git", "-C", top, "check-ignore", "-q", "--", path)
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), "exit status 1:") || strings.HasSuffix(err.Error(), "exit status 1: ") {
		return false, nil
	}
	return false, err
}

// Q quotes a path for a shell command. Paths in the home folder use "$HOME" so the line stays portable.
func (e *Env) Q(p string) string {
	if real, _ := os.UserHomeDir(); real == e.Home {
		if rel, ok := strings.CutPrefix(p, e.Home+"/"); ok {
			return `"$HOME"/` + shq(rel)
		}
	}
	return shq(p)
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Trash returns a Finder command that moves a path to the Trash, or "" when the path cannot be quoted safely.
func Trash(p string) string {
	if strings.ContainsAny(p, "\"\\'\n") {
		return ""
	}
	return `osascript -e 'tell application "Finder" to delete POSIX file "` + p + `"'`
}

// Pretty shortens a path for display.
func (e *Env) Pretty(p string) string {
	if rel, ok := strings.CutPrefix(p, e.Home+"/"); ok {
		return "~/" + rel
	}
	return p
}

func id(parts ...string) string {
	h := sha1.Sum([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:6])
}

// Ago writes a duration in days or hours.
func Ago(now, t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "in the future (clock skew)"
	case d < time.Hour:
		return "less than 1 hour ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d.Hours())) + " hours ago"
	}
	return strconv.Itoa(int(d.Hours()/24)) + " days ago (" + t.Format("2006-01-02") + ")"
}
