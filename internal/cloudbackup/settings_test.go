package cloudbackup

import (
	"testing"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestSplitLegacySettings(t *testing.T) {
	for _, version := range []string{"proxysail/1", "proxysail/2"} {
		t.Run(version, func(t *testing.T) {
			records := Records{settingsRecord: []byte(`{
				"port":32108,"mode":"global","appearance":"dark","proxyLog":true,"logRetention":7,
				"proxy":{"allowLAN":true},"tcp":{"fingerprint":"Firefox120"},
				"udp":{"relay":false},"dns":{"bootstrap":"1.1.1.1"},"ruleRegion":"us"
			}`)}
			if version == "proxysail/2" {
				records[dataRecord] = []byte(`{"DNSLog":true,"LogRetention":30}`)
			}
			if err := splitLegacySettings(records, version); err != nil {
				t.Fatal(err)
			}
			target := profile.Settings{StartupWindow: "maximized"}
			if err := ApplySettingsRecords(records, &target); err != nil {
				t.Fatal(err)
			}
			if target.StartupWindow != "maximized" || target.Appearance != "dark" || target.Port != 32108 ||
				!target.Proxy.AllowLAN || target.TCP.Fingerprint != "Firefox120" || target.UDP.RelayEnabled() ||
				target.DNS == nil || target.DNS.Bootstrap != "1.1.1.1" || target.RuleRegion != "us" {
				t.Fatal("legacy application or connection preferences did not migrate")
			}
			if version == "proxysail/1" && (!target.ProxyLog || target.DNSLog || target.LogRetention != 7) ||
				version == "proxysail/2" && (target.ProxyLog || !target.DNSLog || target.LogRetention != 30) {
				t.Fatal("legacy data scope did not migrate")
			}
		})
	}
}

func TestTLSSettingsBackup(t *testing.T) {
	s := profile.Settings{TLS: profile.TLSSettings{Enabled: true, Length: "10-30", Interval: "2-8", Packets: "tlshello", RecordFragment: true, MixedSNICase: true, Padding: true, PaddingSize: "64-128"}}
	records, err := SettingsRecords(s)
	if err != nil {
		t.Fatal(err)
	}
	var got profile.Settings
	if err := ApplySettingsRecords(Records{transportRecord: records[transportRecord]}, &got); err != nil || got.TLS != s.TLS {
		t.Fatal(err, got.TLS)
	}
}
