package scan

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/RO-29/spaceaudit/internal/model"
)

func makeHighSocHex(row0 []uint32, row3 []uint32) string {
	buf := make([]byte, 28*4)
	for i, v := range row0 {
		binary.LittleEndian.PutUint32(buf[i*4:i*4+4], v)
	}
	for i, v := range row3 {
		off := (21 + i) * 4
		binary.LittleEndian.PutUint32(buf[off:off+4], v)
	}
	return hex.EncodeToString(buf)
}

func TestDecodeTimeAtHighSoc(t *testing.T) {
	hexStr := makeHighSocHex([]uint32{0, 100, 200, 50, 120, 30, 0}, []uint32{0, 500, 0, 0, 0, 0, 0})
	ioreg := `"BatteryData" = {"TimeAtHighSoc"=<` + hexStr + `>,"TotalOperatingTime"=1000}`
	h, pct, hot := decodeTimeAtHighSoc(ioreg, 1000)
	if h != 500 || pct != 50.0 || hot != 150 {
		t.Fatalf("decodeTimeAtHighSoc = (%d, %.1f, %d), want (500, 50.0, 150)", h, pct, hot)
	}
}

func TestParseAPFSAndBlockStatsAndSmartctl(t *testing.T) {
	apfs := `
+-- Container disk3 1111
    Size (Capacity Ceiling):      500000000000 B (500.0 GB)
    Capacity In Use By Volumes:   480000000000 B (480.0 GB) (96.0% used)
    Capacity Not Allocated:       20000000000 B (20.0 GB) (4.0% free)
    |   Name:                      Macintosh HD (Case-insensitive)
    |   Mount Point:               /
    |   Name:                      Preboot (Case-insensitive)
    |   Capacity Consumed:         15000000000 B (15.0 GB)
    |   Name:                      VM (Case-insensitive)
    |   Capacity Consumed:         12000000000 B (12.0 GB)
`
	var d model.DiskHealth
	d.PercentageUsed, d.AvailableSpare = -1, -1
	parseAPFSHealth(apfs, &d)
	if d.ContainerFreeBytes != 20000000000 || d.ContainerFreePct != 4.0 || d.PrebootBytes != 15000000000 || d.VMBytes != 12000000000 {
		t.Fatalf("parseAPFSHealth = %+v", d)
	}

	blk := `"Statistics" = {"Bytes (Write)"=0,"Bytes (Read)"=0,"Errors (Write)"=0,"Errors (Read)"=0,"Retries (Write)"=0,"Retries (Read)"=0}
"Statistics" = {"Bytes (Write)"=6000000000000,"Bytes (Read)"=10000000000000,"Errors (Write)"=0,"Errors (Read)"=0,"Retries (Write)"=1,"Retries (Read)"=0}`
	parseBlockStats(blk, 6.0, &d)
	if d.WriteGBPerDay != 1000.0 || d.IORetriesWrite != 1 {
		t.Fatalf("parseBlockStats = %+v", d)
	}

	scJSON := `{"model_name":"APPLE SSD AP0512Z","smart_status":{"passed":true},"nvme_smart_health_information_log":{"critical_warning":0,"temperature":34,"available_spare":100,"available_spare_threshold":99,"percentage_used":12,"data_units_written":668945312,"data_units_read":1000000,"power_on_hours":500,"unsafe_shutdowns":10,"media_errors":0}}`
	parseSmartctlJSON(scJSON, &d)
	if d.SmartStatus != "Passed" || d.PercentageUsed != 12 || d.TempC != 34 || d.TotalWrittenTB < 340 {
		t.Fatalf("parseSmartctlJSON = %+v", d)
	}
}

func TestParseTailscaleMacPeers(t *testing.T) {
	raw := `{
		"Self":{"ID":"self1","TailscaleIPs":["100.64.0.1"]},
		"Peer":{
			"k1":{"ID":"p1","HostName":"build-mac","DNSName":"build-mac.tail.ts.net.","OS":"macOS","Online":true,"TailscaleIPs":["100.64.0.2","fd7a::1"]},
			"k2":{"ID":"p2","HostName":"iPhone 17","DNSName":"iphone.tail.ts.net.","OS":"iOS","Online":true,"TailscaleIPs":["100.64.0.3"]},
			"k3":{"ID":"p3","HostName":"sleepy-mac","DNSName":"sleepy.tail.ts.net.","OS":"macOS","Online":false,"TailscaleIPs":["100.99.1.2"]}
		}
	}`
	peers := parseTailscaleMacPeers(raw)
	if len(peers) != 2 {
		t.Fatalf("got %d peers, want 2 macOS peers: %+v", len(peers), peers)
	}
	if peers[0].name != "build-mac" || peers[0].target != "100.64.0.2" || !peers[0].online {
		t.Fatalf("first peer unexpected: %+v", peers[0])
	}
	if peers[1].name != "sleepy-mac" || peers[1].online {
		t.Fatalf("second peer unexpected: %+v", peers[1])
	}
}

func TestParseRemoteSectionsAndAlerts(t *testing.T) {
	now := time.Unix(1800000000, 0)
	bootSec := now.Unix() - 7*86400
	highHex := makeHighSocHex([]uint32{0, 400, 0, 0, 120, 0, 0}, []uint32{0, 480, 0, 0, 0, 0, 0})
	raw := `
@@SEC:HOST@@
build-mac.local
@@SEC:MACOS@@
26.7.1
@@SEC:SYSCTL@@
hw.model=Mac16,7
hw.memsize=17179869184
hw.ncpu=10
kern.boottime={ sec = ` + itoa(bootSec) + `, usec = 0 }
vm.swapusage=total = 14336.00M  used = 12288.00M  free = 2048.00M  (encrypted)
vm.loadavg={ 25.0 24.0 22.0 }
@@SEC:DF@@
Filesystem 1024-blocks Used Available Capacity iused ifree %iused Mounted on
/dev/disk3s1s1 482797652 465000000 17000000 97% 1 2 0% /
@@SEC:APFS@@
+-- Container disk3 1111
    Size (Capacity Ceiling):      500000000000 B (500.0 GB)
    Capacity In Use By Volumes:   480000000000 B (480.0 GB) (96.0% used)
    Capacity Not Allocated:       20000000000 B (20.0 GB) (4.0% free)
    |   Name:                      Macintosh HD (Case-insensitive)
    |   Mount Point:               /
    |   Name:                      Preboot (Case-insensitive)
    |   Capacity Consumed:         15000000000 B (15.0 GB)
@@SEC:BATT_IOREG@@
      "BatteryInstalled" = Yes
      "CurrentCapacity" = 100
      "CycleCount" = 210
      "DesignCycleCount9C" = 1000
      "DesignCapacity" = 8579
      "NominalChargeCapacity" = 7729
      "Temperature" = 3060
      "ExternalConnected" = Yes
      "IsCharging" = No
      "FullyCharged" = Yes
      "PermanentFailureStatus" = 0
      "BatteryCellDisconnectCount" = 0
      "BatteryData" = {"Qmax"=(8658,8524,8544),"CellVoltage"=(4285,4285,4288),"WeightedRa"=(42,37,36),"AverageTemperature"=274,"MaximumTemperature"=45,"TotalOperatingTime"=1000,"TimeAtHighSoc"=<` + highHex + `>}
      "PowerTelemetryData" = {"SystemPowerIn"=19500}
@@SEC:BLOCK_IOREG@@
      "Statistics" = {"Bytes (Write)"=7000000000000,"Bytes (Read)"=10000000000000,"Errors (Write)"=0,"Errors (Read)"=0,"Retries (Write)"=0,"Retries (Read)"=0}
@@SEC:SYSPROF@@
{"SPNVMeDataType":[{"_items":[{"device_model":"APPLE SSD AP0512Z","smart_status":"Verified"}]}],"SPPowerDataType":[{"sppower_battery_health_info":{"sppower_battery_health":"Good","sppower_battery_health_maximum_capacity":"92%"}}]}
@@SEC:SMARTCTL@@
@@SEC:BATT_CLI@@
@@SEC:PMSET_BATT@@
Now drawing from 'AC Power'
@@SEC:PMSET_CUSTOM@@
Battery Power:
 sleep 1
AC Power:
 sleep 0
@@SEC:VM_STAT@@
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Swapouts: 2000000.
@@SEC:MEMPRESS@@
System-wide memory free percentage: 12%
@@SEC:SIMCTL@@
{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-26-2":[{"name":"iPhone 17 Pro","state":"Booted","udid":"ABC"}]}}
@@SEC:PS@@
  PID  PPID  %CPU    RSS     ELAPSED COMM ARGS
  101     1  98.5 524288    02:15:00 /tmp/agent-monitor.test /tmp/agent-monitor.test -test.run Foo
  202     1  45.0 5242880   05:00:00 /Library/Developer/CoreSimulator/Volumes/iOS_26/launchd_sim /Library/Developer/CoreSimulator/Volumes/iOS_26/launchd_sim
@@SEC:BDC_SMART@@
TimeStamp,ChargingState,InflowState,ChargeLimit
2026-12-16 01:00:00,1,1,100
@@SEC:END@@
`
	b := parseRemoteSections(raw)
	m := buildMachineHealth(b, now, "tailscale", "build-mac", "", "100.64.0.2", "build-mac.tail.ts.net", "100.64.0.2")
	if m.Status != "critical" {
		t.Fatalf("status = %s, want critical", m.Status)
	}
	if m.Disk.SmartStatus != "Verified" || m.Battery == nil || m.Battery.MaxCapacityPct != 92 {
		t.Fatalf("system_profiler merge failed: disk=%+v batt=%+v", m.Disk, m.Battery)
	}
	if m.Runtime.Simulators.BootedCount != 1 || len(m.Runtime.OrphanProcs) != 1 {
		t.Fatalf("runtime signals missed: %+v", m.Runtime)
	}
	wantTitles := []string{
		"Critically low SSD free space",
		"Large staged macOS update in Preboot",
		"Extreme SSD write rate",
		"Heavy memory pressure and swap usage",
		"Battery held near 100% without a charge limit",
		"1 booted iOS Simulator running",
		"Orphaned test process (PID 101)",
	}
	for _, want := range wantTitles {
		found := false
		for _, a := range m.Alerts {
			if strings.Contains(a.Title, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected alert %q in %+v", want, m.Alerts)
		}
	}
	// macOS 26.7.1 should recommend native 80% Charge Limit, not batt.
	for _, a := range m.Alerts {
		if strings.Contains(a.Title, "charge limit") {
			if !strings.Contains(strings.Join(a.Commands, " "), "native 80% Charge Limit") {
				t.Errorf("expected native Charge Limit advice on macOS 26.7.1, got %v", a.Commands)
			}
		}
	}
}

func itoa(v int64) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var b [24]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = digits[v%10]
		v /= 10
	}
	return string(b[i:])
}
