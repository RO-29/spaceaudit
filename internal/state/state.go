// Package state keeps the last scan so a recheck can compare against it. It writes only in its own folder.
package state

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/RO-29/spaceaudit/internal/model"
)

// RemoteConfig defines an optional user-configured remote Mac in remotes.json.
type RemoteConfig struct {
	Name   string `json:"name,omitempty"`
	Target string `json:"target"`
}

// Dir is spaceaudit's own folder. Nothing outside it is ever written by this package.
func Dir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Application Support", "spaceaudit")
}

// LastPath is where the most recent full report is kept.
func LastPath() string { return filepath.Join(Dir(), "last-scan.json") }

// HistoryPath holds one line per full scan.
func HistoryPath() string { return filepath.Join(Dir(), "history.jsonl") }

// RemotesPath holds optional user-configured remote Macs (JSON array of strings or {name,target}).
func RemotesPath() string { return filepath.Join(Dir(), "remotes.json") }

// LoadRemotes reads optional remote targets from RemotesPath without modifying disk.
func LoadRemotes() []RemoteConfig {
	b, err := os.ReadFile(RemotesPath())
	if err != nil || len(b) == 0 {
		return nil
	}
	var objs []RemoteConfig
	if json.Unmarshal(b, &objs) == nil {
		var out []RemoteConfig
		for _, o := range objs {
			if t := strings.TrimSpace(o.Target); t != "" {
				out = append(out, RemoteConfig{Name: strings.TrimSpace(o.Name), Target: t})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	var strs []string
	if json.Unmarshal(b, &strs) == nil {
		var out []RemoteConfig
		for _, s := range strs {
			if t := strings.TrimSpace(s); t != "" {
				out = append(out, RemoteConfig{Target: t})
			}
		}
		return out
	}
	return nil
}

// lock coordinates concurrent readers and writers in Dir without needing file rename or remove.
func lock(exclusive bool) func() {
	if err := os.MkdirAll(Dir(), 0o700); err != nil {
		return func() {}
	}
	f, err := os.OpenFile(filepath.Join(Dir(), ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if unix.Flock(int(f.Fd()), how) != nil {
		f.Close()
		return func() {}
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		f.Close()
	}
}

// Save stores r as the last scan.
func Save(r model.Report) error {
	unlock := lock(true)
	defer unlock()
	f, err := os.Create(LastPath())
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(r)
}

// AppendHistory adds r to the history and returns its run number.
func AppendHistory(r model.Report) (int, error) {
	unlock := lock(true)
	defer unlock()
	prev := loadHistoryUnlocked(0)
	run := 1
	if len(prev) > 0 {
		run = prev[len(prev)-1].Run + 1
	}
	f, err := os.OpenFile(HistoryPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return run, err
	}
	defer f.Close()
	p := model.HistoryPoint{Run: run, At: r.GeneratedAt, Version: r.Version, Total: r.Volume.Total, Used: r.Volume.Used, Available: r.Volume.Available,
		Safe: r.Totals.Safe, Review: r.Totals.Review, Risky: r.Totals.Risky, Findings: len(r.Findings), Seconds: r.DurationSec}
	b, _ := json.Marshal(p)
	_, err = f.Write(append(b, '\n'))
	return run, err
}

// LoadHistory returns the last n points (all when n is 0), oldest first.
func LoadHistory(n int) []model.HistoryPoint {
	unlock := lock(false)
	defer unlock()
	return loadHistoryUnlocked(n)
}

func loadHistoryUnlocked(n int) []model.HistoryPoint {
	f, err := os.Open(HistoryPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []model.HistoryPoint
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 16*1024), 1024*1024)
	for sc.Scan() {
		var p model.HistoryPoint
		if json.Unmarshal(sc.Bytes(), &p) == nil && p.Run > 0 {
			out = append(out, p)
		}
	}
	if n > 0 && len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

var htmlData = regexp.MustCompile(`(?s)<script id="data" type="application/json">(.*?)</script>`)

// Load reads a report from a JSON file or from a spaceaudit HTML report.
func Load(path string) (model.Report, error) {
	if path == LastPath() {
		unlock := lock(false)
		defer unlock()
	}
	var r model.Report
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if m := htmlData.FindSubmatch(b); m != nil {
		b = m[1]
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Tool != "spaceaudit" {
		return r, errors.New(path + " is not a spaceaudit report")
	}
	return r, nil
}
