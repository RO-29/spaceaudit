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
	"regexp"
	"strings"
	"time"
)

var allowed = map[string][][]string{
	"ps":              {{"-axo"}},
	"lsof":            {{"-nP", "-u"}, {"-nP", "+L1"}},
	"docker":          {{"system", "df"}, {"context", "ls"}, {"info"}},
	"brew":            {{"cleanup", "-n"}, {"--cache"}, {"--prefix"}, {"autoremove", "--dry-run"}},
	"tmutil":          {{"listlocalsnapshots"}},
	"mdls":            {{"-raw", "-name"}},
	"mdutil":          {{"-s"}},
	"mdfind":          {{"-onlyin"}},
	"xcode-select":    {{"-p"}},
	"xcrun":           {{"simctl", "list"}, {"simctl", "runtime", "list"}},
	"diskutil":        {{"info"}, {"apfs", "list"}},
	"df":              {{"-k"}},
	"go":              {{"env"}},
	"npm":             {{"config", "get", "cache"}},
	"yarn":            {{"cache", "dir"}},
	"pnpm":            {{"store", "path"}, {"config", "get"}},
	"sw_vers":         {{"-productVersion"}},
	"node":            {{"--version"}},
	"plutil":          {{"-extract", "CFBundleIdentifier", "raw", "-o", "-"}},
	"ioreg":           {{"-rw0", "-c", "AppleSmartBattery"}, {"-c", "IOBlockStorageDriver", "-r", "-w0"}},
	"pmset":           {{"-g", "batt"}, {"-g", "custom"}},
	"memory_pressure": {{"-Q"}},
	"system_profiler": {{"SPPowerDataType"}, {"SPNVMeDataType"}},
	"smartctl":        {{"-a", "-j"}},
	"batt":            {{"status", "--json"}},
	"tailscale":       {{"status", "--json"}},
	"pbcopy":          {{}},
	"open":            {{"-R"}},
}

var gitAllowed = [][]string{
	{"rev-parse"}, {"check-ignore"}, {"ls-files"}, {"log"}, {"status", "--porcelain"},
	{"rev-list", "--count"}, {"branch", "-r", "--contains"}, {"worktree", "list"},
}

var (
	sysctlKeyRe    = regexp.MustCompile(`^[A-Za-z0-9._]+$`)
	remoteTargetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]*$`)
)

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
	if name == "sysctl" {
		if len(args) < 2 || args[0] != "-n" {
			return false
		}
		for _, k := range args[1:] {
			if !sysctlKeyRe.MatchString(k) {
				return false
			}
		}
		return true
	}
	if name == "vm_stat" {
		return len(args) == 0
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
	if name == "tailscale" {
		p := "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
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

// Compile-time constant read-only probe script for connected remote Macs over SSH.
const remoteHealthScript = `export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export LC_ALL=C
sec() { printf '\n@@SEC:%s@@\n' "$1"; }
sec HOST
hostname 2>/dev/null || true
sec MACOS
sw_vers -productVersion 2>/dev/null || true
sec SYSCTL
for k in hw.model hw.memsize hw.ncpu kern.boottime vm.swapusage vm.loadavg; do
  printf "%s=%s\n" "$k" "$(sysctl -n "$k" 2>/dev/null || true)"
done
sec DF
df -k / 2>/dev/null || true
sec APFS
diskutil apfs list 2>/dev/null || true
sec BATT_IOREG
ioreg -rw0 -c AppleSmartBattery 2>/dev/null || true
sec BLOCK_IOREG
ioreg -c IOBlockStorageDriver -r -w0 2>/dev/null || true
sec SYSPROF
system_profiler SPPowerDataType SPNVMeDataType -json 2>/dev/null || true
sec SMARTCTL
if command -v smartctl >/dev/null 2>&1; then smartctl -a -j /dev/disk0 2>/dev/null || true; fi
sec BATT_CLI
if command -v batt >/dev/null 2>&1; then batt status --json 2>/dev/null || true; fi
sec PMSET_BATT
pmset -g batt 2>/dev/null || true
sec PMSET_CUSTOM
pmset -g custom 2>/dev/null || true
sec VM_STAT
vm_stat 2>/dev/null || true
sec MEMPRESS
memory_pressure -Q 2>/dev/null || true
sec SIMCTL
if command -v xcrun >/dev/null 2>&1; then xcrun simctl list devices booted -j 2>/dev/null || true; fi
sec PS
ps -axo pid,ppid,pcpu,rss,etime,comm,args 2>/dev/null || true
sec BDC_SMART
f=$(ls -t /var/db/Battery/BDC/BDC_SmartCharging_*.csv 2>/dev/null | head -n 1)
if [ -n "$f" ] && [ -r "$f" ]; then head -n 1 "$f"; tail -n 1 "$f"; fi
sec END
`

// ValidRemoteTarget reports whether target is a safe SSH host or user@host without options.
func ValidRemoteTarget(target string) bool {
	if len(target) == 0 || len(target) > 253 {
		return false
	}
	if strings.Contains(target, "..") || strings.Count(target, "@") > 1 {
		return false
	}
	if strings.HasPrefix(target, "@") || strings.HasSuffix(target, "@") {
		return false
	}
	return remoteTargetRe.MatchString(target)
}

// RunRemoteHealth executes only the fixed read-only health script on target over non-interactive SSH.
func RunRemoteHealth(timeout time.Duration, target string) (string, error) {
	if !ValidRemoteTarget(target) {
		return "", fmt.Errorf("%w: invalid remote target %q", ErrRefused, target)
	}
	bin, ok := Look("ssh")
	if !ok {
		return "", errors.New("probe: ssh is not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "LogLevel=ERROR",
		"-n",
		"--",
		target,
		remoteHealthScript,
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.String(), fmt.Errorf("ssh timed out after %s", timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errors.New(msg)
	}
	return out.String(), nil
}
