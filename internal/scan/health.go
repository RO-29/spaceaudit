package scan

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
	"github.com/RO-29/spaceaudit/internal/probe"
)

type rawHealthBundle struct {
	host         string
	macos        string
	sysctl       map[string]string
	dfOut        string
	apfsOut      string
	battIOReg    string
	blockIOReg   string
	sysProfJSON  string
	smartctlJSON string
	battCLIJSON  string
	pmsetBatt    string
	pmsetCustom  string
	vmStat       string
	memPress     string
	simctlJSON   string
	psOut        string
	bdcSmartCSV  string
}

// collectLocalHealth probes local hardware, storage, memory, battery and runtime signals read-only.
func collectLocalHealth(home string, vol model.Volume) model.MachineHealth {
	now := time.Now()
	b := collectLocalBundle()
	host := strings.TrimSpace(b.host)
	if host == "" {
		host, _ = os.Hostname()
	}
	m := buildMachineHealth(b, now, "local", host, host, "", "", "")
	if vol.Total > 0 {
		m.Volume = vol
	}
	if m.Disk.ContainerTotalBytes == 0 && m.Volume.Total > 0 {
		m.Disk.ContainerTotalBytes = m.Volume.Total
		m.Disk.ContainerUsedBytes = m.Volume.Used
		m.Disk.ContainerFreeBytes = m.Volume.Available
		m.Disk.ContainerFreePct = round1(100 * float64(m.Volume.Available) / float64(m.Volume.Total))
	}
	return m
}

func collectLocalBundle() rawHealthBundle {
	b := rawHealthBundle{sysctl: map[string]string{}}
	b.host, _ = os.Hostname()
	var mu sync.Mutex
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	run(func() {
		out, _ := probe.Run(5*time.Second, "sw_vers", "-productVersion")
		mu.Lock()
		b.macos = strings.TrimSpace(out)
		mu.Unlock()
	})
	run(func() {
		keys := []string{"hw.model", "hw.memsize", "hw.ncpu", "kern.boottime", "vm.swapusage", "vm.loadavg"}
		vals := map[string]string{}
		for _, k := range keys {
			if out, err := probe.Run(4*time.Second, "sysctl", "-n", k); err == nil {
				vals[k] = strings.TrimSpace(out)
			}
		}
		mu.Lock()
		b.sysctl = vals
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(5*time.Second, "df", "-k", "/")
		mu.Lock()
		b.dfOut = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(8*time.Second, "diskutil", "apfs", "list")
		mu.Lock()
		b.apfsOut = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(6*time.Second, "ioreg", "-rw0", "-c", "AppleSmartBattery")
		mu.Lock()
		b.battIOReg = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(6*time.Second, "ioreg", "-c", "IOBlockStorageDriver", "-r", "-w0")
		mu.Lock()
		b.blockIOReg = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(10*time.Second, "system_profiler", "SPPowerDataType", "SPNVMeDataType", "-json")
		mu.Lock()
		b.sysProfJSON = out
		mu.Unlock()
	})
	run(func() {
		// On Apple Silicon NVMe, smartctl exits 4 while still emitting full valid JSON to stdout.
		out, _ := probe.Run(8*time.Second, "smartctl", "-a", "-j", "/dev/disk0")
		if strings.Contains(out, "{") {
			mu.Lock()
			b.smartctlJSON = out
			mu.Unlock()
		}
	})
	run(func() {
		out, err := probe.Run(5*time.Second, "batt", "status", "--json")
		if err == nil && strings.Contains(out, "{") {
			mu.Lock()
			b.battCLIJSON = out
			mu.Unlock()
		}
	})
	run(func() {
		out, _ := probe.Run(4*time.Second, "pmset", "-g", "batt")
		mu.Lock()
		b.pmsetBatt = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(4*time.Second, "pmset", "-g", "custom")
		mu.Lock()
		b.pmsetCustom = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(4*time.Second, "vm_stat")
		mu.Lock()
		b.vmStat = out
		mu.Unlock()
	})
	run(func() {
		out, _ := probe.Run(5*time.Second, "memory_pressure", "-Q")
		mu.Lock()
		b.memPress = out
		mu.Unlock()
	})
	run(func() {
		out, err := probe.Run(6*time.Second, "xcrun", "simctl", "list", "devices", "booted", "-j")
		if err == nil && strings.Contains(out, "{") {
			mu.Lock()
			b.simctlJSON = out
			mu.Unlock()
		}
	})
	run(func() {
		out, _ := probe.Run(6*time.Second, "ps", "-axo", "pid,ppid,pcpu,rss,etime,comm,args")
		mu.Lock()
		b.psOut = out
		mu.Unlock()
	})
	run(func() {
		csv := readLatestBDCSmartCharging("/var/db/Battery/BDC")
		mu.Lock()
		b.bdcSmartCSV = csv
		mu.Unlock()
	})

	wg.Wait()
	return b
}

func readLatestBDCSmartCharging(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var latest string
	var latestMod time.Time
	for _, en := range ents {
		if en.IsDir() || !strings.HasPrefix(en.Name(), "BDC_SmartCharging_") || !strings.HasSuffix(en.Name(), ".csv") {
			continue
		}
		info, err := en.Info()
		if err != nil {
			continue
		}
		if latest == "" || info.ModTime().After(latestMod) {
			latest = filepath.Join(dir, en.Name())
			latestMod = info.ModTime()
		}
	}
	if latest == "" {
		return ""
	}
	data, err := os.ReadFile(latest)
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		return ""
	}
	return lines[0] + "\n" + lines[len(lines)-1]
}

// parseRemoteSections unpacks the @@SEC:NAME@@ sections emitted by probe.RunRemoteHealth.
func parseRemoteSections(raw string) rawHealthBundle {
	b := rawHealthBundle{sysctl: map[string]string{}}
	sec := ""
	var buf strings.Builder
	flush := func() {
		s := strings.TrimSpace(buf.String())
		switch sec {
		case "HOST":
			b.host = s
		case "MACOS":
			b.macos = s
		case "SYSCTL":
			for _, line := range strings.Split(s, "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					b.sysctl[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		case "DF":
			b.dfOut = buf.String()
		case "APFS":
			b.apfsOut = buf.String()
		case "BATT_IOREG":
			b.battIOReg = buf.String()
		case "BLOCK_IOREG":
			b.blockIOReg = buf.String()
		case "SYSPROF":
			b.sysProfJSON = s
		case "SMARTCTL":
			b.smartctlJSON = s
		case "BATT_CLI":
			b.battCLIJSON = s
		case "PMSET_BATT":
			b.pmsetBatt = buf.String()
		case "PMSET_CUSTOM":
			b.pmsetCustom = buf.String()
		case "VM_STAT":
			b.vmStat = buf.String()
		case "MEMPRESS":
			b.memPress = buf.String()
		case "SIMCTL":
			b.simctlJSON = s
		case "PS":
			b.psOut = buf.String()
		case "BDC_SMART":
			b.bdcSmartCSV = s
		}
		buf.Reset()
	}
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "@@SEC:") && strings.HasSuffix(trim, "@@") {
			flush()
			sec = strings.TrimSuffix(strings.TrimPrefix(trim, "@@SEC:"), "@@")
			continue
		}
		if sec != "" && sec != "END" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return b
}

func buildMachineHealth(b rawHealthBundle, now time.Time, source, name, host, addr, tsDNS, tsIP string) model.MachineHealth {
	if host == "" {
		host = strings.TrimSpace(b.host)
	}
	if name == "" {
		name = host
	}
	if name == "" {
		name = addr
	}
	m := model.MachineHealth{
		ID:           id("host", source+":"+name+":"+addr),
		Name:         name,
		Host:         host,
		Source:       source,
		Address:      addr,
		TailscaleDNS: tsDNS,
		TailscaleIP:  tsIP,
		Model:        b.sysctl["hw.model"],
		MacOS:        strings.TrimSpace(b.macos),
		Online:       true,
		Reachable:    true,
		CollectedAt:  now,
		Disk:         model.DiskHealth{PercentageUsed: -1, AvailableSpare: -1},
		Memory:       model.MemoryHealth{FreePct: -1},
		Runtime: model.RuntimeHealth{
			ACSleepMin:   -1,
			BattSleepMin: -1,
			Simulators:   model.SimulatorSignal{Names: []string{}},
			OrphanProcs:  []model.ProcessSignal{},
			TopCPUProcs:  []model.ProcessSignal{},
			TopRSSProcs:  []model.ProcessSignal{},
		},
		Alerts: []model.HealthAlert{},
	}

	m.Volume = parseDFVolume(b.dfOut)
	m.Memory.TotalBytes, _ = strconv.ParseInt(strings.TrimSpace(b.sysctl["hw.memsize"]), 10, 64)
	m.Memory.CPUCount, _ = strconv.Atoi(strings.TrimSpace(b.sysctl["hw.ncpu"]))
	m.Runtime.UptimeDays = parseBootUptimeDays(b.sysctl["kern.boottime"], now)
	m.Memory.SwapTotalBytes, m.Memory.SwapUsedBytes = parseSwapUsage(b.sysctl["vm.swapusage"])
	m.Memory.Load1, m.Memory.Load5, m.Memory.Load15 = parseLoadAvg(b.sysctl["vm.loadavg"])
	m.Memory.FreePct = parseMemoryPressure(b.memPress)
	pageSize, swapouts := parseVMStat(b.vmStat)
	m.Memory.PageSize = pageSize
	if pageSize > 0 && swapouts > 0 {
		m.Memory.SwapoutsBytes = swapouts * pageSize
		if m.Runtime.UptimeDays >= 0.05 {
			m.Memory.SwapoutsGBPerDay = round1(float64(m.Memory.SwapoutsBytes) / 1e9 / m.Runtime.UptimeDays)
		}
	}

	parseAPFSHealth(b.apfsOut, &m.Disk)
	if m.Disk.ContainerTotalBytes == 0 && m.Volume.Total > 0 {
		m.Disk.ContainerTotalBytes = m.Volume.Total
		m.Disk.ContainerUsedBytes = m.Volume.Used
		m.Disk.ContainerFreeBytes = m.Volume.Available
		m.Disk.ContainerFreePct = round1(100 * float64(m.Volume.Available) / float64(m.Volume.Total))
	}
	parseBlockStats(b.blockIOReg, m.Runtime.UptimeDays, &m.Disk)
	parseSmartctlJSON(b.smartctlJSON, &m.Disk)
	battCond, battMaxPct := parseSystemProfilerJSON(b.sysProfJSON, &m.Disk)

	if batt := parseBatteryHealth(b.battIOReg, b.battCLIJSON, b.bdcSmartCSV, b.psOut, battCond, battMaxPct); batt != nil {
		m.Battery = batt
	}

	m.Runtime.ACSleepMin, m.Runtime.BattSleepMin = parsePmsetCustom(b.pmsetCustom)
	m.Runtime.Simulators.Names = parseBootedSimulators(b.simctlJSON)
	m.Runtime.Simulators.BootedCount = len(m.Runtime.Simulators.Names)
	parseProcessSignals(b.psOut, m.Memory.TotalBytes, &m.Runtime)

	m.Alerts = evaluateHealthAlerts(m)
	for _, a := range m.Alerts {
		switch a.Severity {
		case "critical":
			m.CriticalCount++
		case "warn":
			m.WarnCount++
		}
	}
	switch {
	case m.CriticalCount > 0:
		m.Status = "critical"
	case m.WarnCount > 0:
		m.Status = "warn"
	default:
		m.Status = "ok"
	}
	return m
}

func parseDFVolume(out string) model.Volume {
	var v model.Volume
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 2 {
		return v
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 9 {
		return v
	}
	tot, err1 := strconv.ParseInt(fields[1], 10, 64)
	used, err2 := strconv.ParseInt(fields[2], 10, 64)
	avail, err3 := strconv.ParseInt(fields[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return v
	}
	v.Mount = fields[len(fields)-1]
	v.Total = tot * 1024
	v.Used = used * 1024
	v.Available = avail * 1024
	return v
}

var bootSecRe = regexp.MustCompile(`sec\s*=\s*(\d+)`)

func parseBootUptimeDays(s string, now time.Time) float64 {
	m := bootSecRe.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	sec, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || sec <= 0 {
		return 0
	}
	diff := now.Unix() - sec
	if diff <= 0 {
		return 0
	}
	return round2(float64(diff) / 86400.0)
}

var swapValRe = regexp.MustCompile(`(total|used)\s*=\s*([0-9.]+)([KMGTP]?)`)

func parseSwapUsage(s string) (total, used int64) {
	for _, m := range swapValRe.FindAllStringSubmatch(s, -1) {
		val, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		var mult float64 = 1
		switch m[3] {
		case "K":
			mult = 1024
		case "M":
			mult = 1024 * 1024
		case "G":
			mult = 1024 * 1024 * 1024
		case "T":
			mult = 1024 * 1024 * 1024 * 1024
		}
		b := int64(val * mult)
		if m[1] == "total" {
			total = b
		} else if m[1] == "used" {
			used = b
		}
	}
	return total, used
}

func parseLoadAvg(s string) (l1, l5, l15 float64) {
	s = strings.Trim(strings.TrimSpace(s), "{}")
	f := strings.Fields(s)
	if len(f) >= 3 {
		l1, _ = strconv.ParseFloat(f[0], 64)
		l5, _ = strconv.ParseFloat(f[1], 64)
		l15, _ = strconv.ParseFloat(f[2], 64)
	}
	return l1, l5, l15
}

var memFreePctRe = regexp.MustCompile(`free percentage:\s*(\d+)%`)

func parseMemoryPressure(s string) int {
	m := memFreePctRe.FindStringSubmatch(s)
	if len(m) < 2 {
		return -1
	}
	v, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return v
}

var (
	vmPageSizeRe = regexp.MustCompile(`page size of (\d+) bytes`)
	vmSwapoutsRe = regexp.MustCompile(`Swapouts:\s+(\d+)`)
)

func parseVMStat(s string) (pageSize, swapouts int64) {
	if m := vmPageSizeRe.FindStringSubmatch(s); len(m) >= 2 {
		pageSize, _ = strconv.ParseInt(m[1], 10, 64)
	}
	if m := vmSwapoutsRe.FindStringSubmatch(s); len(m) >= 2 {
		swapouts, _ = strconv.ParseInt(m[1], 10, 64)
	}
	return pageSize, swapouts
}

var apfsBytesRe = regexp.MustCompile(`(\d+)\s+B\b`)

func parseAPFSHealth(out string, d *model.DiskHealth) {
	type container struct {
		total, used, free int64
		preboot, vm       int64
		hasBoot           bool
	}
	var containers []container
	cur := -1
	volName := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "+-- Container ") {
			containers = append(containers, container{})
			cur = len(containers) - 1
			volName = ""
			continue
		}
		if cur < 0 {
			continue
		}
		c := &containers[cur]
		switch {
		case strings.Contains(line, "Size (Capacity Ceiling):"):
			if m := apfsBytesRe.FindStringSubmatch(line); len(m) >= 2 {
				c.total, _ = strconv.ParseInt(m[1], 10, 64)
			}
		case strings.Contains(line, "Capacity In Use By Volumes:"):
			if m := apfsBytesRe.FindStringSubmatch(line); len(m) >= 2 {
				c.used, _ = strconv.ParseInt(m[1], 10, 64)
			}
		case strings.Contains(line, "Capacity Not Allocated:"):
			if m := apfsBytesRe.FindStringSubmatch(line); len(m) >= 2 {
				c.free, _ = strconv.ParseInt(m[1], 10, 64)
			}
		case strings.Contains(line, "Name:") && !strings.Contains(line, "Snapshot Name:"):
			idx := strings.Index(line, "Name:")
			volName = strings.TrimSpace(line[idx+5:])
			if strings.HasPrefix(volName, "Macintosh HD") || strings.HasPrefix(volName, "Data") {
				c.hasBoot = true
			}
		case strings.Contains(line, "Mount Point:") && (strings.Contains(line, "/System/Volumes/Data") || strings.HasSuffix(strings.TrimSpace(line), " /")):
			c.hasBoot = true
		case strings.Contains(line, "Capacity Consumed:"):
			if m := apfsBytesRe.FindStringSubmatch(line); len(m) >= 2 {
				b, _ := strconv.ParseInt(m[1], 10, 64)
				if strings.HasPrefix(volName, "Preboot") {
					c.preboot = b
				} else if strings.HasPrefix(volName, "VM") {
					c.vm = b
				}
			}
		}
	}
	if len(containers) == 0 {
		return
	}
	best := containers[0]
	for _, c := range containers {
		if c.hasBoot && c.total >= best.total {
			best = c
		} else if !best.hasBoot && c.total > best.total {
			best = c
		}
	}
	if best.total > 0 {
		d.ContainerTotalBytes = best.total
		d.ContainerUsedBytes = best.used
		d.ContainerFreeBytes = best.free
		d.ContainerFreePct = round1(100 * float64(best.free) / float64(best.total))
	}
	d.PrebootBytes = best.preboot
	d.VMBytes = best.vm
}

var blockStatIntRe = regexp.MustCompile(`"([^"]+)"=(\d+)`)

func parseBlockStats(out string, uptimeDays float64, d *model.DiskHealth) {
	var bestTotal int64
	var best map[string]int64
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, `"Statistics" =`) {
			continue
		}
		cur := map[string]int64{}
		for _, m := range blockStatIntRe.FindAllStringSubmatch(line, -1) {
			v, _ := strconv.ParseInt(m[2], 10, 64)
			cur[m[1]] = v
		}
		tot := cur["Bytes (Write)"] + cur["Bytes (Read)"]
		if tot > bestTotal {
			bestTotal = tot
			best = cur
		}
	}
	if best == nil {
		return
	}
	d.BootWrittenBytes = best["Bytes (Write)"]
	d.BootReadBytes = best["Bytes (Read)"]
	d.IOErrorsRead = best["Errors (Read)"]
	d.IOErrorsWrite = best["Errors (Write)"]
	d.IORetriesRead = best["Retries (Read)"]
	d.IORetriesWrite = best["Retries (Write)"]
	if uptimeDays >= 0.05 {
		d.WriteGBPerDay = round1(float64(d.BootWrittenBytes) / 1e9 / uptimeDays)
		d.ReadGBPerDay = round1(float64(d.BootReadBytes) / 1e9 / uptimeDays)
	}
}

func parseSmartctlJSON(raw string, d *model.DiskHealth) {
	if raw == "" {
		return
	}
	var sc struct {
		ModelName   string `json:"model_name"`
		SmartStatus *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		NVMe *struct {
			CriticalWarning         int   `json:"critical_warning"`
			Temperature             int   `json:"temperature"`
			AvailableSpare          int   `json:"available_spare"`
			AvailableSpareThreshold int   `json:"available_spare_threshold"`
			PercentageUsed          int   `json:"percentage_used"`
			DataUnitsRead           int64 `json:"data_units_read"`
			DataUnitsWritten        int64 `json:"data_units_written"`
			PowerCycles             int64 `json:"power_cycles"`
			PowerOnHours            int64 `json:"power_on_hours"`
			UnsafeShutdowns         int64 `json:"unsafe_shutdowns"`
			MediaErrors             int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
	}
	if err := json.Unmarshal([]byte(raw), &sc); err != nil {
		return
	}
	if sc.ModelName != "" {
		d.Model = sc.ModelName
	}
	if sc.SmartStatus != nil {
		d.SmartDetailSource = "smartctl"
		if sc.SmartStatus.Passed {
			d.SmartStatus = "Passed"
		} else {
			d.SmartStatus = "Failing"
		}
	}
	if sc.NVMe != nil {
		d.SmartDetailSource = "smartctl"
		d.CriticalWarning = sc.NVMe.CriticalWarning
		d.TempC = sc.NVMe.Temperature
		d.AvailableSpare = sc.NVMe.AvailableSpare
		d.AvailableSpareThresh = sc.NVMe.AvailableSpareThreshold
		d.PercentageUsed = sc.NVMe.PercentageUsed
		d.PowerCycles = sc.NVMe.PowerCycles
		d.PowerOnHours = sc.NVMe.PowerOnHours
		d.UnsafeShutdowns = sc.NVMe.UnsafeShutdowns
		d.MediaErrors = sc.NVMe.MediaErrors
		if sc.NVMe.DataUnitsWritten > 0 {
			d.TotalWrittenTB = round2(float64(sc.NVMe.DataUnitsWritten) * 512000.0 / 1e12)
		}
		if sc.NVMe.DataUnitsRead > 0 {
			d.TotalReadTB = round2(float64(sc.NVMe.DataUnitsRead) * 512000.0 / 1e12)
		}
	}
}

func parseSystemProfilerJSON(raw string, d *model.DiskHealth) (battCond string, battMaxPct int) {
	if raw == "" {
		return "", 0
	}
	var sp struct {
		Power []struct {
			Health *struct {
				Condition string `json:"sppower_battery_health"`
				MaxCap    string `json:"sppower_battery_health_maximum_capacity"`
			} `json:"sppower_battery_health_info"`
		} `json:"SPPowerDataType"`
		NVMe []struct {
			Items []struct {
				Model string `json:"device_model"`
				Smart string `json:"smart_status"`
			} `json:"_items"`
		} `json:"SPNVMeDataType"`
	}
	if err := json.Unmarshal([]byte(raw), &sp); err != nil {
		return "", 0
	}
	for _, p := range sp.Power {
		if p.Health != nil {
			if p.Health.Condition != "" {
				battCond = p.Health.Condition
			}
			if pct := strings.TrimSuffix(strings.TrimSpace(p.Health.MaxCap), "%"); pct != "" {
				battMaxPct, _ = strconv.Atoi(pct)
			}
		}
	}
	for _, ctrl := range sp.NVMe {
		for _, it := range ctrl.Items {
			if d.Model == "" && it.Model != "" {
				d.Model = it.Model
			}
			if d.SmartStatus == "" && it.Smart != "" {
				d.SmartStatus = it.Smart
				d.SmartDetailSource = "system_profiler"
			}
		}
	}
	return battCond, battMaxPct
}

func ioregTopInt(out, key string) (int, bool) {
	re := regexp.MustCompile(`(?m)^\s*"` + regexp.QuoteMeta(key) + `"\s*=\s*(-?\d+)\s*$`)
	m := re.FindStringSubmatch(out)
	if len(m) < 2 {
		return 0, false
	}
	v, err := strconv.Atoi(m[1])
	return v, err == nil
}

func ioregTopBool(out, key string) (bool, bool) {
	re := regexp.MustCompile(`(?m)^\s*"` + regexp.QuoteMeta(key) + `"\s*=\s*(Yes|No)\s*$`)
	m := re.FindStringSubmatch(out)
	if len(m) < 2 {
		return false, false
	}
	return m[1] == "Yes", true
}

func ioregSubInt(out, key string) (int, bool) {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"=(-?\d+)`)
	m := re.FindStringSubmatch(out)
	if len(m) < 2 {
		return 0, false
	}
	v, err := strconv.Atoi(m[1])
	return v, err == nil
}

func ioregSubIntList(out, key string) []int {
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(key) + `"=\(([^)]+)\)`)
	m := re.FindStringSubmatch(out)
	if len(m) < 2 {
		return []int{}
	}
	var res []int
	for _, tok := range strings.Split(m[1], ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil {
			res = append(res, v)
		}
	}
	if res == nil {
		return []int{}
	}
	return res
}

var timeAtHighSocRe = regexp.MustCompile(`"TimeAtHighSoc"=<([0-9a-fA-F]+)>`)

// decodeTimeAtHighSoc decodes the 4x7 uint32-LE histogram (row 0 = 95-100% SoC, cols 4-6 = >=35 C).
func decodeTimeAtHighSoc(out string, operatingHours int) (highHours int, highPct float64, hotHours int) {
	m := timeAtHighSocRe.FindStringSubmatch(out)
	if len(m) < 2 {
		return 0, 0, 0
	}
	raw, err := hex.DecodeString(m[1])
	if err != nil || len(raw) < 28*4 {
		return 0, 0, 0
	}
	var total uint64
	var row0 uint64
	var row0Hot uint64
	for i := 0; i < 28; i++ {
		v := uint64(binary.LittleEndian.Uint32(raw[i*4 : i*4+4]))
		total += v
		if i < 7 {
			row0 += v
			if i >= 4 {
				row0Hot += v
			}
		}
	}
	denom := total
	if denom == 0 && operatingHours > 0 {
		denom = uint64(operatingHours)
	}
	if denom == 0 {
		return int(row0), 0, int(row0Hot)
	}
	return int(row0), round1(100 * float64(row0) / float64(denom)), int(row0Hot)
}

func parseBatteryHealth(ioregOut, battCLIJSON, bdcSmartCSV, psOut, spCond string, spMaxPct int) *model.BatteryHealth {
	installed, hasInstalled := ioregTopBool(ioregOut, "BatteryInstalled")
	if !installed && (!hasInstalled && spCond == "" && spMaxPct == 0) {
		return nil
	}
	if hasInstalled && !installed {
		return nil
	}
	bh := &model.BatteryHealth{
		Installed:      true,
		Condition:      spCond,
		MaxCapacityPct: spMaxPct,
		QmaxMah:        []int{},
		CellVoltagesMv: []int{},
		WeightedRa:     []int{},
		LimiterTool:    "none",
	}
	if v, ok := ioregTopInt(ioregOut, "CurrentCapacity"); ok {
		bh.CurrentPct = v
	}
	if v, ok := ioregTopInt(ioregOut, "CycleCount"); ok {
		bh.CycleCount = v
	}
	if v, ok := ioregTopInt(ioregOut, "DesignCycleCount9C"); ok {
		bh.DesignCycles = v
	}
	if v, ok := ioregTopInt(ioregOut, "DesignCapacity"); ok {
		bh.DesignCapacityMah = v
	}
	if v, ok := ioregTopInt(ioregOut, "NominalChargeCapacity"); ok {
		bh.NominalCapacityMah = v
	}
	if v, ok := ioregTopInt(ioregOut, "AppleRawMaxCapacity"); ok {
		bh.RawMaxCapacityMah = v
	}
	if bh.MaxCapacityPct == 0 && bh.DesignCapacityMah > 0 && bh.NominalCapacityMah > 0 {
		bh.MaxCapacityPct = int(math.Round(100 * float64(bh.NominalCapacityMah) / float64(bh.DesignCapacityMah)))
	}
	if v, ok := ioregTopInt(ioregOut, "Temperature"); ok && v > 0 {
		bh.TempC = round1(float64(v) / 100.0)
	}
	if v, ok := ioregTopBool(ioregOut, "ExternalConnected"); ok {
		bh.ExternalConnected = v
	}
	if v, ok := ioregTopBool(ioregOut, "IsCharging"); ok {
		bh.IsCharging = v
	}
	if v, ok := ioregTopBool(ioregOut, "FullyCharged"); ok {
		bh.FullyCharged = v
	}
	if v, ok := ioregTopInt(ioregOut, "PermanentFailureStatus"); ok {
		bh.PermanentFailure = v
	}
	if v, ok := ioregTopInt(ioregOut, "BatteryCellDisconnectCount"); ok {
		bh.CellDisconnects = v
	}

	bh.QmaxMah = ioregSubIntList(ioregOut, "Qmax")
	bh.CellVoltagesMv = ioregSubIntList(ioregOut, "CellVoltage")
	bh.WeightedRa = ioregSubIntList(ioregOut, "WeightedRa")
	if len(bh.CellVoltagesMv) >= 2 {
		lo, hi := bh.CellVoltagesMv[0], bh.CellVoltagesMv[0]
		for _, v := range bh.CellVoltagesMv[1:] {
			if v < lo {
				lo = v
			}
			if v > hi {
				hi = v
			}
		}
		bh.CellSpreadMv = hi - lo
	}
	if v, ok := ioregSubInt(ioregOut, "AverageTemperature"); ok && v > 0 {
		bh.AvgTempC = round1(float64(v) / 10.0)
	}
	if v, ok := ioregSubInt(ioregOut, "MaximumTemperature"); ok && v > 0 {
		bh.MaxTempC = v
	}
	if v, ok := ioregSubInt(ioregOut, "TotalOperatingTime"); ok && v > 0 {
		bh.OperatingHours = v
	}
	bh.HighSocHours, bh.HighSocPct, bh.HighSocHotHours = decodeTimeAtHighSoc(ioregOut, bh.OperatingHours)
	if v, ok := ioregSubInt(ioregOut, "Watts"); ok && v > 0 {
		bh.AdapterWatts = v
	}
	if v, ok := ioregSubInt(ioregOut, "SystemPowerIn"); ok && v > 0 {
		bh.SystemPowerInW = round1(float64(v) / 1000.0)
	}
	if v, ok := ioregSubInt(ioregOut, "VacVoltageLimit"); ok && v > 0 {
		bh.VacVoltageLimitMv = v
	}

	// Detect active charge limiter: batt, macOS native Charge Limit (BDC CSV), or AlDente.
	if battCLIJSON != "" {
		var bc struct {
			Config struct {
				Enabled    bool `json:"enabled"`
				UpperLimit int  `json:"upperLimitPercent"`
				LowerLimit int  `json:"lowerLimitPercent"`
			} `json:"configuration"`
		}
		if json.Unmarshal([]byte(battCLIJSON), &bc) == nil && bc.Config.Enabled && bc.Config.UpperLimit > 0 && bc.Config.UpperLimit < 100 {
			bh.LimiterTool = "batt"
			bh.LimiterEnabled = true
			bh.LimiterUpperPct = bc.Config.UpperLimit
			bh.LimiterLowerPct = bc.Config.LowerLimit
		}
	}
	if !bh.LimiterEnabled && bdcSmartCSV != "" {
		if lim := parseBDCChargeLimit(bdcSmartCSV); lim > 0 && lim < 100 {
			bh.LimiterTool = "macos-native"
			bh.LimiterEnabled = true
			bh.LimiterUpperPct = lim
		}
	}
	if !bh.LimiterEnabled && strings.Contains(psOut, "AlDente") {
		bh.LimiterTool = "aldente"
		bh.LimiterEnabled = true
	}

	return bh
}

func parseBDCChargeLimit(csv string) int {
	lines := strings.Split(strings.TrimSpace(csv), "\n")
	if len(lines) < 2 {
		return 0
	}
	hdr := strings.Split(lines[0], ",")
	col := -1
	for i, h := range hdr {
		if strings.TrimSpace(h) == "ChargeLimit" {
			col = i
			break
		}
	}
	if col < 0 {
		return 0
	}
	row := strings.Split(lines[len(lines)-1], ",")
	if col >= len(row) {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimSpace(row[col]))
	return v
}

func parsePmsetCustom(out string) (acSleep, battSleep int) {
	acSleep, battSleep = -1, -1
	sec := ""
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		switch trim {
		case "AC Power:":
			sec = "ac"
		case "Battery Power:":
			sec = "batt"
		default:
			f := strings.Fields(trim)
			if len(f) == 2 && f[0] == "sleep" {
				if v, err := strconv.Atoi(f[1]); err == nil {
					if sec == "ac" {
						acSleep = v
					} else if sec == "batt" {
						battSleep = v
					}
				}
			}
		}
	}
	return acSleep, battSleep
}

func parseBootedSimulators(raw string) []string {
	if raw == "" {
		return []string{}
	}
	var sim struct {
		Devices map[string][]struct {
			Name  string `json:"name"`
			State string `json:"state"`
			UDID  string `json:"udid"`
		} `json:"devices"`
	}
	if err := json.Unmarshal([]byte(raw), &sim); err != nil {
		return []string{}
	}
	var names []string
	for runtimeKey, devs := range sim.Devices {
		rt := strings.TrimPrefix(runtimeKey, "com.apple.CoreSimulator.SimRuntime.")
		rt = strings.ReplaceAll(rt, "-", " ")
		for _, d := range devs {
			if strings.EqualFold(d.State, "Booted") {
				label := d.Name
				if rt != "" {
					label += " (" + rt + ")"
				}
				names = append(names, label)
			}
		}
	}
	sort.Strings(names)
	if names == nil {
		return []string{}
	}
	return names
}

func parseElapsed(s string) time.Duration {
	var days, hrs, mins, secs int
	if d, rest, ok := strings.Cut(s, "-"); ok {
		days, _ = strconv.Atoi(d)
		s = rest
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 3:
		hrs, _ = strconv.Atoi(parts[0])
		mins, _ = strconv.Atoi(parts[1])
		secs, _ = strconv.Atoi(parts[2])
	case 2:
		mins, _ = strconv.Atoi(parts[0])
		secs, _ = strconv.Atoi(parts[1])
	}
	return time.Duration(days)*24*time.Hour + time.Duration(hrs)*time.Hour + time.Duration(mins)*time.Minute + time.Duration(secs)*time.Second
}

func isExpectedDaemon(comm, args string) bool {
	if strings.HasPrefix(comm, "/System/") || strings.HasPrefix(comm, "/usr/libexec/") ||
		strings.HasPrefix(comm, "/sbin/") || strings.HasPrefix(comm, "/usr/sbin/") ||
		strings.HasPrefix(comm, "/Library/Apple/") {
		return true
	}
	if strings.Contains(args, "/Applications/") || strings.Contains(args, "/System/Applications/") ||
		strings.Contains(args, "CoreSimulator/") || strings.Contains(args, "Simulator.app") {
		return true
	}
	base := strings.ToLower(filepath.Base(comm))
	for _, k := range []string{"launchd", "windowserver", "loginwindow", "kernel_task", "mds", "mdworker",
		"tailscaled", "tailscale", "zscaler", "sentinel", "orbstack", "docker", "ollama", "batt",
		"dnsmasq", "sshd", "finder", "dock", "spotlight", "spaceaudit", "launchd_sim"} {
		if base == k || strings.HasPrefix(base, k) {
			return true
		}
	}
	return false
}

func parseProcessSignals(psOut string, totalRAM int64, rt *model.RuntimeHealth) {
	var all []model.ProcessSignal
	for i, line := range strings.Split(psOut, "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		cpu, err3 := strconv.ParseFloat(fields[2], 64)
		rssKB, err4 := strconv.ParseInt(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			continue
		}
		etime := fields[4]
		comm := fields[5]
		args := strings.Join(fields[6:], " ")
		rss := rssKB * 1024

		if strings.Contains(args, "CoreSimulator/Volumes/") || strings.Contains(args, "Simulator.app/") ||
			filepath.Base(comm) == "launchd_sim" || filepath.Base(comm) == "Simulator" {
			rt.Simulators.ProcessCount++
			rt.Simulators.TotalCPUPct += cpu
			rt.Simulators.TotalRSS += rss
		}

		cmdLabel := args
		if len(cmdLabel) > 120 {
			cmdLabel = cmdLabel[:117] + "..."
		}
		p := model.ProcessSignal{PID: pid, PPID: ppid, CPUPct: round1(cpu), RSS: rss, Elapsed: etime, Command: cmdLabel}
		all = append(all, p)

		if ppid == 1 && !isExpectedDaemon(comm, args) {
			dur := parseElapsed(etime)
			isTestBin := strings.HasSuffix(filepath.Base(comm), ".test")
			if (cpu >= 50 && dur >= 10*time.Minute) || (cpu >= 25 && dur >= time.Hour) || (isTestBin && cpu >= 20 && dur >= 5*time.Minute) {
				rt.OrphanProcs = append(rt.OrphanProcs, p)
			}
		}
	}
	rt.Simulators.TotalCPUPct = round1(rt.Simulators.TotalCPUPct)
	if totalRAM > 0 && rt.Simulators.TotalRSS > 0 {
		rt.Simulators.RAMSharePct = round1(100 * float64(rt.Simulators.TotalRSS) / float64(totalRAM))
	}
	sort.Slice(rt.OrphanProcs, func(i, j int) bool { return rt.OrphanProcs[i].CPUPct > rt.OrphanProcs[j].CPUPct })

	byCPU := append([]model.ProcessSignal(nil), all...)
	sort.Slice(byCPU, func(i, j int) bool { return byCPU[i].CPUPct > byCPU[j].CPUPct })
	for _, p := range byCPU {
		if p.CPUPct < 5 || len(rt.TopCPUProcs) >= 5 {
			break
		}
		rt.TopCPUProcs = append(rt.TopCPUProcs, p)
	}
	byRSS := append([]model.ProcessSignal(nil), all...)
	sort.Slice(byRSS, func(i, j int) bool { return byRSS[i].RSS > byRSS[j].RSS })
	for _, p := range byRSS {
		if p.RSS < 256<<20 || len(rt.TopRSSProcs) >= 5 {
			break
		}
		rt.TopRSSProcs = append(rt.TopRSSProcs, p)
	}
}

func hostCmd(m model.MachineHealth, cmd string) string {
	if m.Source == "local" || m.Address == "" {
		return cmd
	}
	return fmt.Sprintf("ssh %s %q", m.Address, cmd)
}

func macosAtLeast(ver string, wantMajor, wantMinor int) bool {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) == 0 {
		return false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	if maj != wantMajor {
		return maj > wantMajor
	}
	if len(parts) < 2 {
		return wantMinor == 0
	}
	minV, _ := strconv.Atoi(parts[1])
	return minV >= wantMinor
}

// evaluateHealthAlerts generates actionable critical, warning and info flags from collected metrics.
func evaluateHealthAlerts(m model.MachineHealth) []model.HealthAlert {
	var out []model.HealthAlert
	add := func(idKey, sev, cat, title, detail, metric string, verify, cmds []string) {
		if verify == nil {
			verify = []string{}
		}
		if cmds == nil {
			cmds = []string{}
		}
		out = append(out, model.HealthAlert{
			ID: id("alert", m.ID+":"+idKey), Severity: sev, Category: cat,
			Title: title, Detail: detail, Metric: metric, Verify: verify, Commands: cmds,
		})
	}

	// 1. Storage free space & staged Preboot update.
	freeB := m.Disk.ContainerFreeBytes
	freePct := m.Disk.ContainerFreePct
	if m.Disk.ContainerTotalBytes > 0 {
		switch {
		case freePct < 10 || freeB < 25<<30:
			add("low-free-crit", "critical", "storage",
				"Critically low SSD free space",
				fmt.Sprintf("Only %s (%.1f%%) free on the APFS container. Below 10%% free causes heavy SSD write amplification, swap pressure and stalled macOS updates.", fsx.Human(freeB), freePct),
				fmt.Sprintf("%s free (%.1f%%)", fsx.Human(freeB), freePct),
				[]string{hostCmd(m, "diskutil apfs list | grep -E 'Capacity Ceiling|Capacity In Use|Capacity Not Allocated'")},
				[]string{hostCmd(m, "spaceaudit scan")},
			)
		case freePct < 15 || freeB < 50<<30:
			add("low-free-warn", "warn", "storage",
				"Low SSD free space",
				fmt.Sprintf("Only %s (%.1f%%) free on the APFS container. Keeping at least 15%% free keeps SSD wear leveling and updates healthy.", fsx.Human(freeB), freePct),
				fmt.Sprintf("%s free (%.1f%%)", fsx.Human(freeB), freePct),
				[]string{hostCmd(m, "diskutil apfs list | grep -E 'Capacity Ceiling|Capacity In Use|Capacity Not Allocated'")},
				[]string{hostCmd(m, "spaceaudit scan")},
			)
		}
	}
	if m.Disk.PrebootBytes >= 5<<30 {
		add("preboot-staged", "warn", "storage",
			"Large staged macOS update in Preboot",
			fmt.Sprintf("APFS Preboot consumes %s, usually a downloaded macOS update waiting for install or restart.", fsx.Human(m.Disk.PrebootBytes)),
			fsx.Human(m.Disk.PrebootBytes),
			[]string{hostCmd(m, "diskutil apfs list | grep -A3 'Name:.*Preboot'")},
			[]string{"Open System Settings -> General -> Software Update to install or clear the staged update."},
		)
	}

	// 2. SSD SMART, wear, I/O errors, temperature & write rate.
	if strings.EqualFold(m.Disk.SmartStatus, "Failing") || m.Disk.CriticalWarning != 0 ||
		m.Disk.MediaErrors > 0 || m.Disk.IOErrorsRead > 0 || m.Disk.IOErrorsWrite > 0 ||
		(m.Disk.AvailableSpare >= 0 && m.Disk.AvailableSpareThresh > 0 && m.Disk.AvailableSpare < m.Disk.AvailableSpareThresh) {
		add("ssd-smart-crit", "critical", "ssd",
			"SSD hardware health fault detected",
			fmt.Sprintf("SMART status=%s, criticalWarning=%d, mediaErrors=%d, read/write I/O errors=%d/%d, spare=%d%%. Back up immediately.",
				m.Disk.SmartStatus, m.Disk.CriticalWarning, m.Disk.MediaErrors, m.Disk.IOErrorsRead, m.Disk.IOErrorsWrite, m.Disk.AvailableSpare),
			m.Disk.SmartStatus,
			[]string{hostCmd(m, "smartctl -a /dev/disk0")},
			[]string{"Back up all data immediately before the drive fails."},
		)
	}
	if m.Disk.PercentageUsed >= 80 {
		add("ssd-wear-crit", "critical", "ssd",
			"SSD wear level is very high",
			fmt.Sprintf("NVMe Percentage Used is %d%% (%.1f TB written). Plan drive backup and replacement.", m.Disk.PercentageUsed, m.Disk.TotalWrittenTB),
			fmt.Sprintf("%d%% wear", m.Disk.PercentageUsed),
			[]string{hostCmd(m, "smartctl -a /dev/disk0")},
			[]string{"Ensure Time Machine or cloud backup is current."},
		)
	} else if m.Disk.PercentageUsed >= 50 {
		add("ssd-wear-warn", "warn", "ssd",
			"SSD wear level above 50%",
			fmt.Sprintf("NVMe Percentage Used is %d%% (%.1f TB written).", m.Disk.PercentageUsed, m.Disk.TotalWrittenTB),
			fmt.Sprintf("%d%% wear", m.Disk.PercentageUsed),
			[]string{hostCmd(m, "smartctl -a /dev/disk0")},
			nil,
		)
	}
	if m.Runtime.UptimeDays >= 0.25 {
		if m.Disk.WriteGBPerDay >= 500 {
			add("ssd-write-crit", "critical", "ssd",
				"Extreme SSD write rate",
				fmt.Sprintf("Writing %.0f GB/day since boot (%s over %.1f days). High swap churn, Docker/VM images, caches or fsync loops accelerate SSD wear.",
					m.Disk.WriteGBPerDay, fsx.Human(m.Disk.BootWrittenBytes), m.Runtime.UptimeDays),
				fmt.Sprintf("%.0f GB/day", m.Disk.WriteGBPerDay),
				[]string{hostCmd(m, "ioreg -c IOBlockStorageDriver -r -w0 | grep Statistics"), hostCmd(m, "sysctl vm.swapusage")},
				[]string{"Inspect top swap/disk writers and free SSD space above 15%."},
			)
		} else if m.Disk.WriteGBPerDay >= 100 {
			add("ssd-write-warn", "warn", "ssd",
				"Elevated SSD write rate",
				fmt.Sprintf("Writing %.0f GB/day since boot (%s over %.1f days).", m.Disk.WriteGBPerDay, fsx.Human(m.Disk.BootWrittenBytes), m.Runtime.UptimeDays),
				fmt.Sprintf("%.0f GB/day", m.Disk.WriteGBPerDay),
				[]string{hostCmd(m, "ioreg -c IOBlockStorageDriver -r -w0 | grep Statistics")},
				nil,
			)
		}
	}
	if m.Disk.TempC >= 65 {
		add("ssd-temp-crit", "critical", "ssd", "SSD temperature is critical", fmt.Sprintf("NVMe temperature is %d C.", m.Disk.TempC), fmt.Sprintf("%d C", m.Disk.TempC), []string{hostCmd(m, "smartctl -a /dev/disk0")}, nil)
	} else if m.Disk.TempC >= 55 {
		add("ssd-temp-warn", "warn", "ssd", "SSD temperature is elevated", fmt.Sprintf("NVMe temperature is %d C.", m.Disk.TempC), fmt.Sprintf("%d C", m.Disk.TempC), []string{hostCmd(m, "smartctl -a /dev/disk0")}, nil)
	}
	if m.Disk.SmartDetailSource != "smartctl" {
		add("smartctl-missing", "info", "ssd",
			"smartmontools not installed for full NVMe SMART",
			"Only basic Verified status is available. Installing smartmontools unlocks NVMe wear %, TBW, spare blocks, power-on hours and SSD temperature.",
			"basic SMART only",
			[]string{hostCmd(m, "command -v smartctl || echo missing")},
			[]string{hostCmd(m, "brew install smartmontools")},
		)
	}

	// 3. Memory pressure, swap churn and CPU load.
	if m.Memory.SwapUsedBytes >= 10<<30 || (m.Memory.FreePct >= 0 && m.Memory.FreePct <= 15) || (m.Runtime.UptimeDays >= 0.25 && m.Memory.SwapoutsGBPerDay >= 100) {
		add("mem-swap-crit", "critical", "memory",
			"Heavy memory pressure and swap usage",
			fmt.Sprintf("Swap used: %s (of %s), memory free: %d%%, swapouts: %.0f GB/day. Heavy swapping stalls the system and drives high SSD wear.",
				fsx.Human(m.Memory.SwapUsedBytes), fsx.Human(m.Memory.SwapTotalBytes), m.Memory.FreePct, m.Memory.SwapoutsGBPerDay),
			fmt.Sprintf("%s swap", fsx.Human(m.Memory.SwapUsedBytes)),
			[]string{hostCmd(m, "sysctl vm.swapusage && memory_pressure -Q")},
			[]string{"Close unused browsers, containers, simulators or restart high-RAM apps."},
		)
	} else if m.Memory.SwapUsedBytes >= 4<<30 || (m.Memory.FreePct >= 0 && m.Memory.FreePct <= 30) || (m.Runtime.UptimeDays >= 0.25 && m.Memory.SwapoutsGBPerDay >= 25) {
		swapMetric := fmt.Sprintf("%s swap", fsx.Human(m.Memory.SwapUsedBytes))
		if m.Memory.SwapUsedBytes < 4<<30 && m.Memory.SwapoutsGBPerDay >= 25 {
			swapMetric = fmt.Sprintf("%.0f GB/d swapouts", m.Memory.SwapoutsGBPerDay)
		} else if m.Memory.FreePct >= 0 && m.Memory.FreePct <= 30 && m.Memory.SwapUsedBytes < 4<<30 {
			swapMetric = fmt.Sprintf("%d%% RAM free", m.Memory.FreePct)
		}
		add("mem-swap-warn", "warn", "memory",
			"Elevated swap usage or memory pressure",
			fmt.Sprintf("Swap used: %s (of %s), memory free: %d%%, swapouts: %.0f GB/day.",
				fsx.Human(m.Memory.SwapUsedBytes), fsx.Human(m.Memory.SwapTotalBytes), m.Memory.FreePct, m.Memory.SwapoutsGBPerDay),
			swapMetric,
			[]string{hostCmd(m, "sysctl vm.swapusage && memory_pressure -Q")},
			nil,
		)
	}
	if m.Memory.CPUCount > 0 && m.Memory.Load15 > float64(m.Memory.CPUCount)*2.0 {
		add("cpu-load-warn", "warn", "memory",
			"Sustained high CPU load average",
			fmt.Sprintf("15-minute load average is %.1f on %d CPU cores (1m %.1f / 5m %.1f).", m.Memory.Load15, m.Memory.CPUCount, m.Memory.Load1, m.Memory.Load5),
			fmt.Sprintf("load %.1f", m.Memory.Load15),
			[]string{hostCmd(m, "ps -axo pid,ppid,pcpu,rss,etime,comm | sort -k3 -nr | head -n 15")},
			nil,
		)
	}

	// 4. Battery health, thermal stress, cell balance & charge limiters.
	if b := m.Battery; b != nil && b.Installed {
		condLow := strings.ToLower(b.Condition)
		if b.PermanentFailure != 0 || b.CellDisconnects > 0 || strings.Contains(condLow, "service") || strings.Contains(condLow, "poor") || strings.Contains(condLow, "replace") {
			add("batt-service", "critical", "battery",
				"Battery service required",
				fmt.Sprintf("Condition=%s, permanentFailure=%d, cellDisconnects=%d, health=%d%% at %d cycles.",
					b.Condition, b.PermanentFailure, b.CellDisconnects, b.MaxCapacityPct, b.CycleCount),
				fmt.Sprintf("%d%%", b.MaxCapacityPct),
				[]string{hostCmd(m, "system_profiler SPPowerDataType")},
				[]string{"Schedule battery service with Apple."},
			)
		} else if b.MaxCapacityPct > 0 && b.MaxCapacityPct < 80 {
			add("batt-cap-crit", "critical", "battery",
				"Battery health below 80%",
				fmt.Sprintf("Maximum capacity is %d%% after %d cycles.", b.MaxCapacityPct, b.CycleCount),
				fmt.Sprintf("%d%% (%d cycles)", b.MaxCapacityPct, b.CycleCount),
				[]string{hostCmd(m, "system_profiler SPPowerDataType")},
				nil,
			)
		} else if (b.MaxCapacityPct >= 80 && b.MaxCapacityPct < 85) || (b.DesignCycles > 0 && b.CycleCount >= b.DesignCycles*8/10) {
			add("batt-cap-warn", "warn", "battery",
				"Battery aging above 80% of rated cycles or below 85% capacity",
				fmt.Sprintf("Maximum capacity is %d%% at %d / %d rated cycles.", b.MaxCapacityPct, b.CycleCount, b.DesignCycles),
				fmt.Sprintf("%d%% (%d cycles)", b.MaxCapacityPct, b.CycleCount),
				[]string{hostCmd(m, "system_profiler SPPowerDataType")},
				nil,
			)
		}
		if b.CellSpreadMv >= 50 {
			add("batt-cell-crit", "critical", "battery", "Battery cell voltage imbalance", fmt.Sprintf("Cell spread is %d mV (%v mV).", b.CellSpreadMv, b.CellVoltagesMv), fmt.Sprintf("%d mV spread", b.CellSpreadMv), []string{hostCmd(m, "ioreg -rw0 -c AppleSmartBattery | grep CellVoltage")}, nil)
		} else if b.CellSpreadMv >= 25 {
			add("batt-cell-warn", "warn", "battery", "Battery cell voltage spread elevated", fmt.Sprintf("Cell spread is %d mV (%v mV).", b.CellSpreadMv, b.CellVoltagesMv), fmt.Sprintf("%d mV spread", b.CellSpreadMv), []string{hostCmd(m, "ioreg -rw0 -c AppleSmartBattery | grep CellVoltage")}, nil)
		}
		if b.TempC >= 45 {
			add("batt-temp-crit", "critical", "battery", "Battery temperature is critically high", fmt.Sprintf("Current battery temperature is %.1f C (lifetime max %d C).", b.TempC, b.MaxTempC), fmt.Sprintf("%.1f C", b.TempC), []string{hostCmd(m, "ioreg -rw0 -c AppleSmartBattery | grep Temperature")}, nil)
		} else if b.TempC >= 38 || b.MaxTempC >= 50 {
			add("batt-temp-warn", "warn", "battery", "Battery temperature elevated", fmt.Sprintf("Current battery temperature is %.1f C (lifetime avg %.1f C, max %d C).", b.TempC, b.AvgTempC, b.MaxTempC), fmt.Sprintf("%.1f C", b.TempC), []string{hostCmd(m, "ioreg -rw0 -c AppleSmartBattery | grep Temperature")}, nil)
		}
		if !b.LimiterEnabled && (b.HighSocPct >= 25 || (b.ExternalConnected && b.CurrentPct >= 95)) {
			var cmdAdvice []string
			if macosAtLeast(m.MacOS, 26, 4) {
				cmdAdvice = []string{"Enable macOS native 80% Charge Limit in System Settings -> Battery -> Battery Health."}
			} else {
				cmdAdvice = []string{
					hostCmd(m, "brew install batt"),
					hostCmd(m, "sudo brew services start batt && sudo batt limit 80"),
				}
			}
			add("batt-high-soc", "warn", "battery",
				"Battery held near 100% without a charge limit",
				fmt.Sprintf("Spent %.1f%% (%d h) at 95-100%% SoC; currently %d%% on AC with no active charge limiter. Capping at 80%% slows calendar aging on plugged-in Macs.",
					b.HighSocPct, b.HighSocHours, b.CurrentPct),
				fmt.Sprintf("%.1f%% @ 95-100%%", b.HighSocPct),
				[]string{hostCmd(m, "pmset -g batt"), hostCmd(m, "command -v batt >/dev/null && batt status || echo no-batt")},
				cmdAdvice,
			)
		}
		if b.HighSocHotHours >= 100 {
			add("batt-hot-soc", "warn", "battery",
				"Battery spent significant time hot at high charge",
				fmt.Sprintf("%d hours recorded at 95-100%% SoC and >=35 C. High voltage combined with heat is the main driver of battery swelling and wear.", b.HighSocHotHours),
				fmt.Sprintf("%d h hot @ high SoC", b.HighSocHotHours),
				[]string{hostCmd(m, "ioreg -rw0 -c AppleSmartBattery | grep TimeAtHighSoc")},
				nil,
			)
		}
	}

	// 5. Booted iOS Simulators, orphaned runaway processes & uptime.
	sim := m.Runtime.Simulators
	if sim.BootedCount > 0 {
		sev := "warn"
		if sim.RAMSharePct >= 25 || sim.TotalCPUPct >= 80 {
			sev = "critical"
		}
		add("sim-booted", sev, "runtime",
			fmt.Sprintf("%d booted iOS Simulator running", sim.BootedCount),
			fmt.Sprintf("%s using %s RAM (%.1f%% of system RAM), %.0f%% CPU across %d processes. Shut down simulators when not actively testing.",
				strings.Join(sim.Names, ", "), fsx.Human(sim.TotalRSS), sim.RAMSharePct, sim.TotalCPUPct, sim.ProcessCount),
			fmt.Sprintf("%s RAM / %.0f%% CPU", fsx.Human(sim.TotalRSS), sim.TotalCPUPct),
			[]string{hostCmd(m, "xcrun simctl list devices booted")},
			[]string{hostCmd(m, `xcrun simctl shutdown all && osascript -e 'tell application "Simulator" to quit'`)},
		)
	}
	for _, p := range m.Runtime.OrphanProcs {
		sev := "warn"
		if p.CPUPct >= 80 && parseElapsed(p.Elapsed) >= 30*time.Minute {
			sev = "critical"
		}
		title := fmt.Sprintf("Runaway background process (PID %d)", p.PID)
		if strings.Contains(p.Command, ".test") {
			title = fmt.Sprintf("Orphaned test process (PID %d)", p.PID)
		}
		add(fmt.Sprintf("orphan-%d", p.PID), sev, "runtime",
			title,
			fmt.Sprintf("PPID 1 process running for %s at %.1f%% CPU and %s RSS: %s", p.Elapsed, p.CPUPct, fsx.Human(p.RSS), p.Command),
			fmt.Sprintf("%.1f%% CPU (%s)", p.CPUPct, p.Elapsed),
			[]string{hostCmd(m, fmt.Sprintf("ps -p %d -o pid,ppid,pcpu,rss,etime,args", p.PID))},
			[]string{hostCmd(m, fmt.Sprintf("kill %d", p.PID))},
		)
	}
	if m.Runtime.UptimeDays >= 30 {
		add("uptime-long", "warn", "runtime",
			"Long uptime without reboot",
			fmt.Sprintf("Mac has been up for %.1f days. A reboot clears accumulated swap, VM fragmentation and pending macOS updates.", m.Runtime.UptimeDays),
			fmt.Sprintf("%.0f days", m.Runtime.UptimeDays),
			[]string{hostCmd(m, "uptime")},
			nil,
		)
	}

	sort.SliceStable(out, func(i, j int) bool {
		return severityRank(out[i].Severity) < severityRank(out[j].Severity)
	})
	if out == nil {
		return []model.HealthAlert{}
	}
	return out
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warn":
		return 1
	default:
		return 2
	}
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }
func round2(v float64) float64 { return math.Round(v*100) / 100 }
