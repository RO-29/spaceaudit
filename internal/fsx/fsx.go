// Package fsx measures disk usage the way APFS allocates it, without following links.
package fsx

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const sfDataless = 0x40000000 // iCloud placeholder: the file content is not on this disk

// Usage is the measured size of one path.
type Usage struct {
	Bytes    int64 // allocated bytes (st_blocks*512), so sparse VM images count as used, not as apparent size
	Files    int64
	Newest   time.Time // newest modification time inside
	Denied   int       // folders the scan could not read (TCC or root-only)
	Dataless int       // iCloud files that use no local space
	Shared   int64     // bytes in files with more than one hard link
	Symlinks int
	Exists   bool
	Skipped  bool // a File Provider folder that the scan must not open
	TimedOut bool
	Cloned   int64 // bytes in large files that share blocks with an APFS clone
	Freeable int64 // what deleting everything would free: Bytes minus clone-shared blocks
}

var providerRoots = []string{"Library/Mobile Documents", "Library/CloudStorage", "Library/Containers/com.apple.CloudDocs.MobileDocumentsFileProvider"}

// Provider reports whether p is a File Provider folder or is inside one.
func Provider(p, home string) bool {
	for _, r := range providerRoots {
		if Under(p, filepath.Join(home, r)) {
			return true
		}
	}
	return false
}

// Home is the folder that Provider checks against. The scanner sets it once.
var Home string

// NoPrompt is true when the scan must not touch folders that make macOS show a privacy prompt.
var NoPrompt bool

var promptRoots = []string{"Desktop", "Documents", "Downloads"}
var containerRoots = []string{"Library/Containers", "Library/Group Containers"}

// Blocked reports why the scan must not open p: "cloud", "privacy", or "".
func Blocked(p string) string {
	if Home == "" {
		return ""
	}
	if Provider(p, Home) {
		return "cloud"
	}
	if !NoPrompt {
		return ""
	}
	for _, r := range promptRoots {
		if Under(p, filepath.Join(Home, r)) {
			return "privacy"
		}
	}
	for _, r := range containerRoots {
		root := filepath.Join(Home, r)
		if p != root && Under(p, root) {
			return "privacy"
		}
	}
	return ""
}

// FullDiskAccess reports whether this process has Full Disk Access without showing a prompt.
func FullDiskAccess() bool {
	for _, p := range []string{"/Library/Application Support/com.apple.TCC/TCC.db", filepath.Join(Home, "Library/Application Support/com.apple.TCC/TCC.db")} {
		if f, err := os.Open(p); err == nil {
			f.Close()
			return true
		}
	}
	return false
}

// MeasureWithin gives up only when a walk stalls (no new entry for stall).
func MeasureWithin(root string, stall time.Duration) Usage {
	u, _ := measureWithStall(root, stall, time.Time{}, false)
	return u
}

// MeasureOlderWithin measures only files older than cutoff, with the same guards as MeasureWithin.
func MeasureOlderWithin(root string, cutoff time.Time, stall time.Duration) Usage {
	u, _ := measureWithStall(root, stall, cutoff, false)
	return u
}

// MeasureWithChildren walks root once and returns both root usage and each direct child's usage.
func MeasureWithChildren(root string, stall time.Duration) (Usage, map[string]Usage) {
	return measureWithStall(root, stall, time.Time{}, true)
}

func measureWithStall(root string, stall time.Duration, olderThan time.Time, withChildren bool) (Usage, map[string]Usage) {
	if Blocked(root) != "" {
		return Usage{Skipped: true}, nil
	}
	st, err := os.Lstat(root)
	if err != nil {
		return Usage{}, nil
	}
	rootSys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return Usage{Exists: true}, nil
	}
	futureLimit := time.Now().Add(24 * time.Hour)
	if !st.IsDir() {
		var u Usage
		u.Exists = true
		if olderThan.IsZero() || st.ModTime().Before(olderThan) {
			add(&u, root, st, rootSys, nil, futureLimit)
		}
		return u, nil
	}
	type result struct {
		u        Usage
		children map[string]Usage
	}
	done := make(chan result, 1)
	var seen, bytes atomic.Int64
	var stop atomic.Bool
	go func() {
		u, ch := walkDir(root, rootSys.Dev, olderThan, withChildren, futureLimit, &seen, &bytes, &stop)
		done <- result{u, ch}
	}()
	interval := time.Second
	if stall > 0 && stall/2 < interval {
		interval = max(50*time.Millisecond, stall/2)
	}
	last, lastAt := int64(-1), time.Now()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case r := <-done:
			return r.u, r.children
		case <-tick.C:
			if n := seen.Load(); n != last {
				last, lastAt = n, time.Now()
			} else if time.Since(lastAt) > stall {
				stop.Store(true)
				b := bytes.Load()
				return Usage{Exists: true, TimedOut: true, Bytes: b, Freeable: b}, nil
			}
		}
	}
}

// Measure walks root on one device. Hard links are counted once.
func Measure(root string) Usage {
	if Blocked(root) != "" {
		return Usage{Skipped: true}
	}
	st, err := os.Lstat(root)
	if err != nil {
		return Usage{}
	}
	rootSys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return Usage{Exists: true}
	}
	futureLimit := time.Now().Add(24 * time.Hour)
	if !st.IsDir() {
		var u Usage
		u.Exists = true
		add(&u, root, st, rootSys, nil, futureLimit)
		return u
	}
	u, _ := walkDir(root, rootSys.Dev, time.Time{}, false, futureLimit, nil, nil, nil)
	return u
}

func walkDir(root string, rootDev int32, olderThan time.Time, withChildren bool, futureLimit time.Time, seenN, bytesN *atomic.Int64, stop *atomic.Bool) (Usage, map[string]Usage) {
	u := Usage{Exists: true}
	var children map[string]Usage
	var prefix string
	if withChildren {
		children = map[string]Usage{}
		prefix = strings.TrimSuffix(root, "/") + "/"
	}
	var seen map[uint64]bool
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if stop != nil && stop.Load() {
			return fs.SkipAll
		}
		if seenN != nil {
			seenN.Add(1)
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				u.Denied++
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		sys, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if d.IsDir() && (sys.Dev != rootDev || (p != root && Blocked(p) != "")) {
			return fs.SkipDir
		}
		if !olderThan.IsZero() && (d.IsDir() || !info.ModTime().Before(olderThan)) {
			return nil
		}
		if sys.Nlink > 1 && !info.IsDir() {
			if seen == nil {
				seen = map[uint64]bool{}
			}
		}
		beforeB, beforeF, beforeC := u.Bytes, u.Freeable, u.Cloned
		beforeFiles, beforeDenied, beforeDataless, beforeShared, beforeLinks := u.Files, u.Denied, u.Dataless, u.Shared, u.Symlinks
		add(&u, p, info, sys, seen, futureLimit)
		if bytesN != nil {
			bytesN.Add(u.Bytes - beforeB)
		}
		if withChildren && p != root {
			if rel, ok := strings.CutPrefix(p, prefix); ok {
				name := rel
				if idx := strings.IndexByte(rel, '/'); idx >= 0 {
					name = rel[:idx]
				}
				cu := children[name]
				cu.Exists = true
				cu.Bytes += u.Bytes - beforeB
				cu.Freeable += u.Freeable - beforeF
				cu.Cloned += u.Cloned - beforeC
				cu.Files += u.Files - beforeFiles
				cu.Denied += u.Denied - beforeDenied
				cu.Dataless += u.Dataless - beforeDataless
				cu.Shared += u.Shared - beforeShared
				cu.Symlinks += u.Symlinks - beforeLinks
				if m := info.ModTime(); m.After(cu.Newest) && !m.After(futureLimit) {
					cu.Newest = m
				}
				children[name] = cu
			}
		}
		return nil
	})
	return u, children
}

func add(u *Usage, p string, info fs.FileInfo, sys *syscall.Stat_t, seen map[uint64]bool, futureLimit time.Time) {
	if info.Mode()&fs.ModeSymlink != 0 {
		u.Symlinks++
	}
	if !info.IsDir() {
		u.Files++
		if sys.Flags&sfDataless != 0 {
			u.Dataless++
		}
		if sys.Nlink > 1 && seen != nil {
			if seen[sys.Ino] {
				return
			}
			seen[sys.Ino] = true
			u.Shared += sys.Blocks * 512
		}
	}
	b := sys.Blocks * 512
	u.Bytes += b
	u.Freeable += b
	if !info.IsDir() && b >= 1<<20 {
		if priv, ok := PrivateSize(p); ok && priv < b {
			u.Cloned += b - priv
			u.Freeable -= b - priv
		}
	}
	if m := info.ModTime(); m.After(u.Newest) && !m.After(futureLimit) {
		u.Newest = m
	}
}

// Under reports whether p is root or inside root.
func Under(p, root string) bool {
	return p == root || strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/")
}

// Expand turns a leading ~ into the home folder.
func Expand(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// Glob expands ~ and wildcards and returns only paths that exist and may be read.
func Glob(pattern, home string) []string {
	pattern = Expand(pattern, home)
	wild := strings.ContainsAny(pattern, "*?[")
	static := pattern
	if wild {
		static = filepath.Dir(pattern[:strings.IndexAny(pattern, "*?[")] + "x")
	}
	if Blocked(static) != "" || (wild && Blocked(filepath.Join(static, "x")) != "") {
		return nil
	}
	if !wild {
		if _, err := os.Lstat(pattern); err == nil {
			return []string{pattern}
		}
		return nil
	}
	m, _ := filepath.Glob(pattern)
	var out []string
	for _, p := range m {
		if Blocked(p) == "" {
			out = append(out, p)
		}
	}
	return out
}

// Exists reports whether a path exists without following a final symlink. A blocked path reports false.
func Exists(p string) bool {
	if Blocked(p) != "" {
		return false
	}
	_, err := os.Lstat(p)
	return err == nil
}

// Human formats bytes with binary units.
func Human(b int64) string {
	if b < 1024 {
		return strconv.FormatInt(b, 10) + " B"
	}
	units := []string{"KB", "MB", "GB", "TB"}
	f := float64(b) / 1024
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if f >= 100 {
		return strconv.FormatFloat(f, 'f', 0, 64) + " " + units[i]
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + units[i]
}
