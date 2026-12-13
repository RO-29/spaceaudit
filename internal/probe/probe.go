// Package probe runs external commands, but only the read-only ones on an allowlist.
package probe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var allowed = map[string][][]string{
	"ps":           {{"-axo"}},
	"lsof":         {{"-nP", "-u"}, {"-nP", "+L1"}},
	"docker":       {{"system", "df"}, {"context", "ls"}, {"info"}},
	"brew":         {{"cleanup", "-n"}, {"--cache"}, {"--prefix"}, {"autoremove", "--dry-run"}},
	"tmutil":       {{"listlocalsnapshots"}},
	"mdls":         {{"-raw", "-name"}},
	"mdutil":       {{"-s"}},
	"mdfind":       {{"-onlyin"}},
	"xcode-select": {{"-p"}},
	"xcrun":        {{"simctl", "list"}, {"simctl", "runtime", "list"}},
	"diskutil":     {{"info"}},
	"df":           {{"-k"}},
	"go":           {{"env"}},
	"npm":          {{"config", "get", "cache"}},
	"yarn":         {{"cache", "dir"}},
	"pnpm":         {{"store", "path"}, {"config", "get"}},
	"sw_vers":      {{"-productVersion"}},
	"node":         {{"--version"}},
	"plutil":       {{"-extract", "CFBundleIdentifier", "raw", "-o", "-"}},
	"pbcopy":       {{}},
	"open":         {{"-R"}},
}

var gitAllowed = [][]string{
	{"rev-parse"}, {"check-ignore"}, {"ls-files"}, {"log"}, {"status", "--porcelain"},
	{"rev-list", "--count"}, {"branch", "-r", "--contains"}, {"worktree", "list"},
}

// ErrRefused is returned for a command that is not on the allowlist.
var ErrRefused = errors.New("probe: command is not on the read-only allowlist")

// Allowed reports whether name+args is a permitted read-only command.
func Allowed(name string, args []string) bool {
	if name == "git" {
		if len(args) < 3 || args[0] != "-C" {
			return false
		}
		return hasPrefix(args[2:], gitAllowed)
	}
	prefixes, ok := allowed[name]
	if !ok {
		return false
	}
	return hasPrefix(args, prefixes)
}

func hasPrefix(args []string, prefixes [][]string) bool {
	for _, p := range prefixes {
		if len(args) < len(p) {
			continue
		}
		match := true
		for i := range p {
			if args[i] != p[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// Look finds a binary. A Finder-launched app has a short PATH, so common tool folders are added.
func Look(name string) (string, bool) {
	if p, err := exec.LookPath(name); err == nil {
		return p, true
	}
	home, _ := os.UserHomeDir()
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
		filepath.Join(home, "go/bin"), "/usr/local/go/bin", filepath.Join(home, ".cargo/bin"), filepath.Join(home, ".local/bin")} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, true
		}
	}
	return "", false
}

// Have reports whether a tool is installed.
func Have(name string) bool { _, ok := Look(name); return ok }

// Run executes an allowlisted command with a timeout and returns stdout.
func Run(timeout time.Duration, name string, args ...string) (string, error) {
	return RunInput(timeout, nil, name, args...)
}

// RunInput is Run with stdin, used only for pbcopy.
func RunInput(timeout time.Duration, stdin []byte, name string, args ...string) (string, error) {
	if !Allowed(name, args) {
		return "", fmt.Errorf("%w: %s %s", ErrRefused, name, strings.Join(args, " "))
	}
	bin, ok := Look(name)
	if !ok {
		return "", fmt.Errorf("probe: %s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("probe: %s timed out after %s", name, timeout)
	}
	if err != nil {
		return out.String(), fmt.Errorf("probe: %s: %v: %s", name, err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Stream runs an allowlisted command and feeds stdout line by line to keep peak RAM low.
func Stream(timeout time.Duration, onLine func(string), name string, args ...string) error {
	if !Allowed(name, args) {
		return fmt.Errorf("%w: %s %s", ErrRefused, name, strings.Join(args, " "))
	}
	bin, ok := Look(name)
	if !ok {
		return fmt.Errorf("probe: %s is not installed", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		onLine(sc.Text())
	}
	waitErr := cmd.Wait()
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Errorf("probe: %s timed out after %s", name, timeout)
	}
	if waitErr != nil {
		return fmt.Errorf("probe: %s: %v: %s", name, waitErr, strings.TrimSpace(errb.String()))
	}
	return sc.Err()
}

const spotlightExclusionsJXA = `ObjC.import("CoreServices");ObjC.bindFunction("_MDCopyExclusionList",["id",[]]);var l=$._MDCopyExclusionList();console.log(l?ObjC.unwrap(l).map(function(x){return ObjC.unwrap(x)}).join("\n"):"");`

// SpotlightExclusions reads macOS Search Privacy exclusions read-only via Metadata.framework.
func SpotlightExclusions(timeout time.Duration) ([]string, error) {
	bin, ok := Look("osascript")
	if !ok {
		return nil, errors.New("probe: osascript is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-l", "JavaScript", "-e", spotlightExclusionsJXA)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("probe: osascript timed out after %s", timeout)
		}
		return nil, fmt.Errorf("probe: osascript: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	// JXA console.log writes to stderr on macOS; merge both streams cleanly.
	raw := out.String()
	if strings.TrimSpace(raw) == "" {
		raw = errb.String()
	}
	var res []string
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "/") && !seen[line] {
			seen[line] = true
			res = append(res, line)
		}
	}
	return res, nil
}
