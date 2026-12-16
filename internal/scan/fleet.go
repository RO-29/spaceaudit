package scan

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/RO-29/spaceaudit/internal/fsx"
	"github.com/RO-29/spaceaudit/internal/model"
	"github.com/RO-29/spaceaudit/internal/probe"
	"github.com/RO-29/spaceaudit/internal/state"
)

type remotePeer struct {
	name    string
	source  string // "tailscale" or "ssh"
	target  string // SSH target (user@host, IP or hostname)
	tsDNS   string
	tsIP    string
	online  bool
	hostKey string // dedupe key
}

// parseTailscaleMacPeers extracts all macOS Tailscale peers from `tailscale status --json`.
func parseTailscaleMacPeers(raw string) []remotePeer {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var st struct {
		Self struct {
			ID           string   `json:"ID"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
		Peer map[string]struct {
			ID           string   `json:"ID"`
			HostName     string   `json:"HostName"`
			DNSName      string   `json:"DNSName"`
			OS           string   `json:"OS"`
			Online       bool     `json:"Online"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return nil
	}
	selfIPs := map[string]bool{}
	for _, ip := range st.Self.TailscaleIPs {
		selfIPs[ip] = true
	}
	var peers []remotePeer
	for _, p := range st.Peer {
		if !strings.EqualFold(p.OS, "macOS") || p.ID == st.Self.ID {
			continue
		}
		var ip4 string
		skipSelf := false
		for _, ip := range p.TailscaleIPs {
			if selfIPs[ip] {
				skipSelf = true
				break
			}
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil && ip4 == "" {
				ip4 = ip
			}
		}
		if skipSelf {
			continue
		}
		dns := strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
		target := ip4
		if target == "" {
			target = dns
		}
		if target == "" {
			continue
		}
		name := strings.TrimSpace(p.HostName)
		if name == "" {
			name = strings.Split(dns, ".")[0]
		}
		peers = append(peers, remotePeer{
			name:    name,
			source:  "tailscale",
			target:  target,
			tsDNS:   dns,
			tsIP:    ip4,
			online:  p.Online,
			hostKey: targetHost(target),
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].online != peers[j].online {
			return peers[i].online
		}
		return strings.ToLower(peers[i].name) < strings.ToLower(peers[j].name)
	})
	return peers
}

func targetHost(t string) string {
	if _, h, ok := strings.Cut(t, "@"); ok {
		return strings.ToLower(strings.TrimSpace(h))
	}
	return strings.ToLower(strings.TrimSpace(t))
}

func discoverRemotePeers(o Options) []remotePeer {
	if o.NoRemote {
		return nil
	}
	var peers []remotePeer
	byKey := map[string]int{}

	addOrMerge := func(p remotePeer) {
		if !probe.ValidRemoteTarget(p.target) {
			return
		}
		key := p.hostKey
		if key == "" {
			key = targetHost(p.target)
		}
		if idx, exists := byKey[key]; exists {
			if strings.Contains(p.target, "@") {
				peers[idx].target = p.target
			}
			if p.name != "" && peers[idx].name == "" {
				peers[idx].name = p.name
			}
			return
		}
		byKey[key] = len(peers)
		peers = append(peers, p)
	}

	if !o.NoTailscale {
		if out, err := probe.Run(5*time.Second, "tailscale", "status", "--json"); err == nil {
			for _, p := range parseTailscaleMacPeers(out) {
				addOrMerge(p)
			}
		}
	}

	for _, cfg := range state.LoadRemotes() {
		name := cfg.Name
		if name == "" {
			name = targetHost(cfg.Target)
		}
		addOrMerge(remotePeer{
			name:    name,
			source:  "ssh",
			target:  cfg.Target,
			online:  true,
			hostKey: targetHost(cfg.Target),
		})
	}
	for _, raw := range o.Remotes {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		addOrMerge(remotePeer{
			name:    targetHost(t),
			source:  "ssh",
			target:  t,
			online:  true,
			hostKey: targetHost(t),
		})
	}
	return peers
}

func collectRemoteHealth(o Options) []model.MachineHealth {
	peers := discoverRemotePeers(o)
	if len(peers) == 0 {
		return []model.MachineHealth{}
	}
	results := make([]model.MachineHealth, len(peers))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	now := time.Now()

	for i, p := range peers {
		if !p.online {
			results[i] = offlineMachineHealth(p, now)
			continue
		}
		wg.Add(1)
		go func(idx int, peer remotePeer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out, err := probe.RunRemoteHealth(15*time.Second, peer.target)
			if err != nil || !strings.Contains(out, "@@SEC:HOST@@") {
				errMsg := "no health output received"
				if err != nil {
					errMsg = err.Error()
				}
				results[idx] = unreachableMachineHealth(peer, now, errMsg)
				return
			}
			bundle := parseRemoteSections(out)
			results[idx] = buildMachineHealth(bundle, time.Now(), peer.source, peer.name, bundle.host, peer.target, peer.tsDNS, peer.tsIP)
		}(i, p)
	}
	wg.Wait()
	return results
}

func offlineMachineHealth(p remotePeer, now time.Time) model.MachineHealth {
	return model.MachineHealth{
		ID:           id("host", p.source+":"+p.name+":"+p.target),
		Name:         p.name,
		Host:         p.tsDNS,
		Source:       p.source,
		Address:      p.target,
		TailscaleDNS: p.tsDNS,
		TailscaleIP:  p.tsIP,
		Online:       false,
		Reachable:    false,
		CollectedAt:  now,
		Status:       "offline",
		Disk:         model.DiskHealth{PercentageUsed: -1, AvailableSpare: -1},
		Memory:       model.MemoryHealth{FreePct: -1},
		Runtime: model.RuntimeHealth{
			ACSleepMin: -1, BattSleepMin: -1,
			Simulators:  model.SimulatorSignal{Names: []string{}},
			OrphanProcs: []model.ProcessSignal{}, TopCPUProcs: []model.ProcessSignal{}, TopRSSProcs: []model.ProcessSignal{},
		},
		Alerts: []model.HealthAlert{
			{
				ID:       id("alert", p.target+":offline"),
				Severity: "info",
				Category: "network",
				Title:    "Mac is offline on Tailscale",
				Detail:   fmt.Sprintf("%s (%s) is asleep or disconnected from Tailscale, so health signals could not be collected.", p.name, p.target),
				Metric:   "offline",
				Verify:   []string{"tailscale status"},
				Commands: []string{},
			},
		},
	}
}

func unreachableMachineHealth(p remotePeer, now time.Time, errMsg string) model.MachineHealth {
	return model.MachineHealth{
		ID:           id("host", p.source+":"+p.name+":"+p.target),
		Name:         p.name,
		Host:         p.tsDNS,
		Source:       p.source,
		Address:      p.target,
		TailscaleDNS: p.tsDNS,
		TailscaleIP:  p.tsIP,
		Online:       true,
		Reachable:    false,
		Error:        errMsg,
		CollectedAt:  now,
		Status:       "unreachable",
		WarnCount:    1,
		Disk:         model.DiskHealth{PercentageUsed: -1, AvailableSpare: -1},
		Memory:       model.MemoryHealth{FreePct: -1},
		Runtime: model.RuntimeHealth{
			ACSleepMin: -1, BattSleepMin: -1,
			Simulators:  model.SimulatorSignal{Names: []string{}},
			OrphanProcs: []model.ProcessSignal{}, TopCPUProcs: []model.ProcessSignal{}, TopRSSProcs: []model.ProcessSignal{},
		},
		Alerts: []model.HealthAlert{
			{
				ID:       id("alert", p.target+":ssh-unreachable"),
				Severity: "warn",
				Category: "network",
				Title:    "Connected Mac unreachable over SSH",
				Detail:   fmt.Sprintf("%s (%s) is online on %s, but non-interactive SSH failed: %s. Enable Remote Login and add your SSH key (or set user@host in remotes.json) to monitor it.", p.name, p.target, p.source, errMsg),
				Metric:   "SSH failed",
				Verify:   []string{fmt.Sprintf("ssh -o BatchMode=yes -o ConnectTimeout=5 %s hostname", p.target)},
				Commands: []string{fmt.Sprintf("ssh-copy-id %s", p.target)},
			},
		},
	}
}

// CollectFleetHealth runs only the fast local + connected Mac health probes (no disk walk).
func CollectFleetHealth(o Options) model.FleetReport {
	start := time.Now()
	vol := volume(o.Home)
	var local model.MachineHealth
	var remotes []model.MachineHealth
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		local = collectLocalHealth(o.Home, vol)
	}()
	go func() {
		defer wg.Done()
		remotes = collectRemoteHealth(o)
	}()
	wg.Wait()
	if remotes == nil {
		remotes = []model.MachineHealth{}
	}
	return model.FleetReport{
		Tool:        "spaceaudit",
		Version:     Version,
		GeneratedAt: start,
		DurationSec: round2(time.Since(start).Seconds()),
		Local:       local,
		Remotes:     remotes,
	}
}

// addHealthFacts records concise health and connected-Mac summary lines into the scan Facts table.
func (e *Env) addHealthFacts(local model.MachineHealth, remotes []model.MachineHealth) {
	if b := local.Battery; b != nil && b.Installed {
		lim := "no charge limit"
		if b.LimiterEnabled {
			lim = fmt.Sprintf("%s limit %d%%", b.LimiterTool, b.LimiterUpperPct)
		}
		e.fact("battery health", fmt.Sprintf("%d%% (%s), %d cycles", b.MaxCapacityPct, b.Condition, b.CycleCount),
			fmt.Sprintf("Temp %.1f C (avg %.1f C), %.1f%% time at 95-100%% SoC, %s.", b.TempC, b.AvgTempC, b.HighSocPct, lim))
	}
	if local.Disk.SmartStatus != "" {
		note := fmt.Sprintf("Free %.1f%% (%s)", local.Disk.ContainerFreePct, fsx.Human(local.Disk.ContainerFreeBytes))
		if local.Disk.PercentageUsed >= 0 {
			note += fmt.Sprintf(", wear %d%%, %.1f TB written", local.Disk.PercentageUsed, local.Disk.TotalWrittenTB)
		}
		if local.Disk.WriteGBPerDay > 0 {
			note += fmt.Sprintf(", %.0f GB/day writes since boot", local.Disk.WriteGBPerDay)
		}
		e.fact("ssd health", local.Disk.SmartStatus, note+".")
	}
	if local.Memory.TotalBytes > 0 {
		e.fact("memory & swap", fmt.Sprintf("%s swap used, %d%% free", fsx.Human(local.Memory.SwapUsedBytes), local.Memory.FreePct),
			fmt.Sprintf("Swapouts %.0f GB/day, load %.1f/%.1f/%.1f.", local.Memory.SwapoutsGBPerDay, local.Memory.Load1, local.Memory.Load5, local.Memory.Load15))
	}
	if len(remotes) > 0 {
		var parts []string
		for _, r := range remotes {
			parts = append(parts, fmt.Sprintf("%s (%s)", r.Name, r.Status))
		}
		e.fact("connected macs", fmt.Sprintf("%d remote Mac(s)", len(remotes)), strings.Join(parts, ", ")+".")
	}
}
