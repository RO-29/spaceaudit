package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
)

// HealthJSON writes the standalone fleet health report as indented JSON.
func HealthJSON(w io.Writer, r model.FleetReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

var sevColor = map[string]string{
	"critical":    "\033[31m",
	"warn":        "\033[33m",
	"info":        "\033[36m",
	"ok":          "\033[32m",
	"unreachable": "\033[33m",
	"offline":     "\033[90m",
}

// HealthText renders local and connected-Mac health signals and flags to the terminal.
func HealthText(w io.Writer, r model.FleetReport, detail, ansi bool) {
	c := func(st, t string) string {
		if !ansi {
			return t
		}
		if col, ok := sevColor[st]; ok {
			return col + t + "\033[0m"
		}
		return t
	}
	b := func(t string) string {
		if !ansi {
			return t
		}
		return "\033[1m" + t + "\033[0m"
	}
	machines := append([]model.MachineHealth{r.Local}, r.Remotes...)
	crit, warn := 0, 0
	for _, m := range machines {
		crit += m.CriticalCount
		warn += m.WarnCount
	}
	fmt.Fprintf(w, "%s  %d Mac(s) checked in %.1fs  %s  %s\n\n",
		b("spaceaudit health "+r.Version), len(machines), r.DurationSec,
		c("critical", fmt.Sprintf("%d critical", crit)),
		c("warn", fmt.Sprintf("%d warning", warn)))

	for _, m := range machines {
		tag := strings.ToUpper(m.Source)
		addr := ""
		if m.Address != "" {
			addr = " (" + m.Address + ")"
		}
		meta := ""
		if m.Model != "" || m.MacOS != "" {
			meta = "  " + strings.TrimSpace(m.Model+" macOS "+m.MacOS)
		}
		fmt.Fprintf(w, "%s  %s%s  [%s]%s\n", c(m.Status, fmt.Sprintf("%-11s", strings.ToUpper(m.Status))), b(m.Name), addr, tag, meta)
		if !m.Reachable {
			if m.Error != "" {
				fmt.Fprintf(w, "  error    %s\n", m.Error)
			}
			writeAlertsText(w, m.Alerts, detail, c)
			fmt.Fprintln(w)
			continue
		}
		if m.Disk.ContainerTotalBytes > 0 {
			smart := m.Disk.SmartStatus
			if m.Disk.PercentageUsed >= 0 {
				smart += fmt.Sprintf(" (%d%% wear, %.1f TBW)", m.Disk.PercentageUsed, m.Disk.TotalWrittenTB)
			}
			if m.Disk.WriteGBPerDay > 0 {
				smart += fmt.Sprintf(", %.0f GB/day writes", m.Disk.WriteGBPerDay)
			}
			if m.Disk.PrebootBytes >= 1<<30 {
				smart += fmt.Sprintf(", Preboot %s", fsx.Human(m.Disk.PrebootBytes))
			}
			fmt.Fprintf(w, "  ssd      %s free of %s (%.1f%%) · SMART %s\n",
				fsx.Human(m.Disk.ContainerFreeBytes), fsx.Human(m.Disk.ContainerTotalBytes), m.Disk.ContainerFreePct, smart)
		}
		if m.Memory.TotalBytes > 0 {
			fmt.Fprintf(w, "  memory   %s RAM · %d%% free · swap %s / %s (%.0f GB/day swapouts) · load %.1f/%.1f/%.1f\n",
				fsx.Human(m.Memory.TotalBytes), m.Memory.FreePct,
				fsx.Human(m.Memory.SwapUsedBytes), fsx.Human(m.Memory.SwapTotalBytes),
				m.Memory.SwapoutsGBPerDay, m.Memory.Load1, m.Memory.Load5, m.Memory.Load15)
		}
		if bh := m.Battery; bh != nil && bh.Installed {
			lim := "no limit"
			if bh.LimiterEnabled {
				lim = fmt.Sprintf("%s %d%%", bh.LimiterTool, bh.LimiterUpperPct)
			}
			fmt.Fprintf(w, "  battery  %d%% (%s) · %d cycles · %.1f C (avg %.1f C) · %.1f%% @ 95-100%% SoC · %s",
				bh.MaxCapacityPct, bh.Condition, bh.CycleCount, bh.TempC, bh.AvgTempC, bh.HighSocPct, lim)
			if bh.SystemPowerInW > 0 {
				fmt.Fprintf(w, " · %.1f W in", bh.SystemPowerInW)
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "  runtime  up %.1fd · %d booted simulator(s) · %d orphan high-CPU proc(s)\n",
			m.Runtime.UptimeDays, m.Runtime.Simulators.BootedCount, len(m.Runtime.OrphanProcs))
		writeAlertsText(w, m.Alerts, detail, c)
		fmt.Fprintln(w)
	}
}

func writeAlertsText(w io.Writer, alerts []model.HealthAlert, detail bool, c func(string, string) string) {
	if len(alerts) == 0 {
		fmt.Fprintf(w, "  alerts   %s\n", c("ok", "none"))
		return
	}
	for _, a := range alerts {
		metric := ""
		if a.Metric != "" {
			metric = " [" + a.Metric + "]"
		}
		fmt.Fprintf(w, "  %-8s %s%s\n", c(a.Severity, strings.ToUpper(a.Severity)), a.Title, metric)
		if detail || a.Severity != "info" {
			fmt.Fprintf(w, "           %s\n", a.Detail)
		}
		if detail {
			for _, v := range first(a.Verify, 2) {
				fmt.Fprintf(w, "           verify   %s\n", v)
			}
			for _, cmd := range first(a.Commands, 2) {
				fmt.Fprintf(w, "           command  %s\n", cmd)
			}
		}
	}
}

// HealthMarkdown renders the standalone fleet health report as Markdown.
func HealthMarkdown(w io.Writer, r model.FleetReport) {
	machines := append([]model.MachineHealth{r.Local}, r.Remotes...)
	fmt.Fprintf(w, "# System Health & Connected Macs\n\n")
	fmt.Fprintf(w, "Generated %s by spaceaudit %s (%d Mac(s), %.1fs).\n\n", r.GeneratedAt.Format("2006-01-02 15:04 MST"), r.Version, len(machines), r.DurationSec)
	fmt.Fprintln(w, "| Mac | Source | Status | SSD Free | Write Rate | Swap Used | Battery | Alerts |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|")
	for _, m := range machines {
		ssd, wr, sw, bat := "-", "-", "-", "desktop"
		if m.Reachable {
			if m.Disk.ContainerTotalBytes > 0 {
				ssd = fmt.Sprintf("%s (%.1f%%)", fsx.Human(m.Disk.ContainerFreeBytes), m.Disk.ContainerFreePct)
			}
			if m.Disk.WriteGBPerDay > 0 {
				wr = fmt.Sprintf("%.0f GB/d", m.Disk.WriteGBPerDay)
			}
			if m.Memory.TotalBytes > 0 {
				sw = fsx.Human(m.Memory.SwapUsedBytes)
			}
			if m.Battery != nil && m.Battery.Installed {
				bat = fmt.Sprintf("%d%% (%d cyc)", m.Battery.MaxCapacityPct, m.Battery.CycleCount)
			}
		} else {
			bat = "-"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s | %d crit, %d warn |\n",
			m.Name, m.Source, m.Status, ssd, wr, sw, bat, m.CriticalCount, m.WarnCount)
	}
	fmt.Fprintln(w)
	for _, m := range machines {
		fmt.Fprintf(w, "## %s (%s · %s)\n\n", m.Name, m.Source, m.Status)
		if m.Address != "" {
			fmt.Fprintf(w, "- Address: `%s`\n", m.Address)
		}
		if !m.Reachable && m.Error != "" {
			fmt.Fprintf(w, "- Error: %s\n", m.Error)
		}
		for _, a := range m.Alerts {
			fmt.Fprintf(w, "- **[%s] %s** (%s): %s\n", strings.ToUpper(a.Severity), a.Title, a.Metric, a.Detail)
			for _, cmd := range a.Commands {
				fmt.Fprintf(w, "  - Action: `%s`\n", cmd)
			}
		}
		fmt.Fprintln(w)
	}
}

func writeReportHealthSummaryText(w io.Writer, r model.Report, ansi bool) {
	if r.Health == nil && len(r.Fleet) == 0 {
		return
	}
	var machines []model.MachineHealth
	if r.Health != nil {
		machines = append(machines, *r.Health)
	}
	machines = append(machines, r.Fleet...)
	c := func(st, t string) string {
		if !ansi {
			return t
		}
		if col, ok := sevColor[st]; ok {
			return col + t + "\033[0m"
		}
		return t
	}
	b := func(t string) string {
		if !ansi {
			return t
		}
		return "\033[1m" + t + "\033[0m"
	}
	fmt.Fprintf(w, "%s (%d Mac(s); run `spaceaudit health -v` for full telemetry)\n", b("System health & connected Macs"), len(machines))
	for _, m := range machines {
		fmt.Fprintf(w, "  %-11s %-24s ", c(m.Status, strings.ToUpper(m.Status)), m.Name)
		if !m.Reachable {
			fmt.Fprintf(w, "[%s] %s\n", m.Source, m.Status)
			continue
		}
		parts := []string{}
		if m.Disk.ContainerTotalBytes > 0 {
			parts = append(parts, fmt.Sprintf("SSD %.1f%% free", m.Disk.ContainerFreePct))
		}
		if m.Disk.WriteGBPerDay > 0 {
			parts = append(parts, fmt.Sprintf("%.0f GB/d writes", m.Disk.WriteGBPerDay))
		}
		if m.Memory.TotalBytes > 0 {
			parts = append(parts, fmt.Sprintf("swap %s", fsx.Human(m.Memory.SwapUsedBytes)))
		}
		if m.Battery != nil && m.Battery.Installed {
			parts = append(parts, fmt.Sprintf("batt %d%%", m.Battery.MaxCapacityPct))
		}
		fmt.Fprintf(w, "[%s] %s\n", m.Source, strings.Join(parts, " · "))
		for _, a := range m.Alerts {
			if a.Severity == "info" {
				continue
			}
			fmt.Fprintf(w, "              %s %s (%s)\n", c(a.Severity, strings.ToUpper(a.Severity)), a.Title, a.Metric)
		}
	}
	fmt.Fprintln(w)
}

func writeReportHealthSummaryMarkdown(w io.Writer, r model.Report) {
	if r.Health == nil && len(r.Fleet) == 0 {
		return
	}
	var machines []model.MachineHealth
	if r.Health != nil {
		machines = append(machines, *r.Health)
	}
	machines = append(machines, r.Fleet...)
	fmt.Fprint(w, "## System Health & Connected Macs\n\n")
	for _, m := range machines {
		fmt.Fprintf(w, "### %s (`%s` · %s)\n\n", m.Name, m.Source, m.Status)
		if m.Reachable {
			if m.Disk.ContainerTotalBytes > 0 {
				fmt.Fprintf(w, "- SSD: %s free of %s (%.1f%%), SMART %s, %.0f GB/day writes\n",
					fsx.Human(m.Disk.ContainerFreeBytes), fsx.Human(m.Disk.ContainerTotalBytes), m.Disk.ContainerFreePct, m.Disk.SmartStatus, m.Disk.WriteGBPerDay)
			}
			if m.Memory.TotalBytes > 0 {
				fmt.Fprintf(w, "- Memory: %s RAM, %d%% free, swap %s / %s\n",
					fsx.Human(m.Memory.TotalBytes), m.Memory.FreePct, fsx.Human(m.Memory.SwapUsedBytes), fsx.Human(m.Memory.SwapTotalBytes))
			}
			if m.Battery != nil && m.Battery.Installed {
				fmt.Fprintf(w, "- Battery: %d%% (%s), %d cycles, %.1f C, %.1f%% @ 95-100%% SoC, limiter=%s\n",
					m.Battery.MaxCapacityPct, m.Battery.Condition, m.Battery.CycleCount, m.Battery.TempC, m.Battery.HighSocPct, m.Battery.LimiterTool)
			}
		}
		for _, a := range m.Alerts {
			if a.Severity == "info" {
				continue
			}
			fmt.Fprintf(w, "- **[%s] %s**: %s\n", strings.ToUpper(a.Severity), a.Title, a.Detail)
		}
		fmt.Fprintln(w)
	}
}
