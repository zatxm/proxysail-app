package cloudbackup

import (
	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
)

const (
	AppCategory       = "settings"
	NodesCategory     = "nodes"
	ProxyCategory     = "proxy"
	TransportCategory = "transport"
	RulesCategory     = "rules"
	DNSCategory       = "dns"
	DataCategory      = "data"

	settingsRecord  = AppCategory + "/preferences"
	deviceRecord    = AppCategory + "/window-and-update"
	proxyRecord     = ProxyCategory + "/preferences"
	transportRecord = TransportCategory + "/preferences"
	routingRecord   = RulesCategory + "/preferences"
	dnsRecord       = DNSCategory + "/preferences"
	dataRecord      = DataCategory + "/preferences"
)

var Categories = []string{AppCategory, NodesCategory, ProxyCategory, TransportCategory, RulesCategory, DNSCategory, DataCategory}

type dataSettings struct {
	ProxyLog, DNSLog bool
	LogRetention     int
}

func SettingsRecords(s profile.Settings) (Records, error) {
	values := map[string]any{
		settingsRecord: profile.Settings{
			Language: s.Language, Appearance: s.Appearance, SpeedURL: s.SpeedURL, TestURL: s.TestURL,
			TestTimeout: s.TestTimeout, TestConcurrency: s.TestConcurrency, UpdateOnStart: s.UpdateOnStart,
		},
		deviceRecord: profile.Settings{
			StartupWindow: s.StartupWindow, WindowSizes: s.WindowSizes, WindowPreset: s.WindowPreset,
			Display: s.Display, AutoCheckUpdates: s.AutoCheckUpdates, UpdateViaProxy: s.UpdateViaProxy,
		},
		proxyRecord:     profile.Settings{Port: s.Port, Proxy: s.Proxy, Mode: s.Mode},
		transportRecord: profile.Settings{TCP: s.TCP, UDP: s.UDP, TLS: s.TLS},
		routingRecord:   profile.Settings{RuleAutoUpdate: s.RuleAutoUpdate, RuleUpdateDays: s.RuleUpdateDays, RuleRegion: s.RuleRegion},
		dnsRecord:       profile.Settings{DNS: s.DNS},
		dataRecord:      dataSettings{s.ProxyLog, s.DNSLog, s.LogRetention},
	}
	result := make(Records, len(values))
	for key, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		result[key] = raw
	}
	return result, nil
}

func ApplySettingsRecords(records Records, s *profile.Settings) error {
	for _, key := range []string{settingsRecord, deviceRecord, proxyRecord, transportRecord, routingRecord, dnsRecord} {
		raw := records[key]
		if raw == nil {
			continue
		}
		var saved profile.Settings
		if err := json.Unmarshal(raw, &saved); err != nil {
			return err
		}
		switch key {
		case settingsRecord:
			s.Language, s.Appearance, s.UpdateOnStart = saved.Language, saved.Appearance, saved.UpdateOnStart
			s.SpeedURL, s.TestURL = saved.SpeedURL, saved.TestURL
			s.TestTimeout, s.TestConcurrency = saved.TestTimeout, saved.TestConcurrency
		case deviceRecord:
			s.StartupWindow, s.WindowSizes, s.WindowPreset, s.Display = saved.StartupWindow, saved.WindowSizes, saved.WindowPreset, saved.Display
			s.AutoCheckUpdates, s.UpdateViaProxy = saved.AutoCheckUpdates, saved.UpdateViaProxy
		case proxyRecord:
			s.Port, s.Proxy, s.Mode = saved.Port, saved.Proxy, saved.Mode
		case transportRecord:
			s.TCP, s.UDP, s.TLS = saved.TCP, saved.UDP, saved.TLS
		case routingRecord:
			s.RuleAutoUpdate, s.RuleUpdateDays, s.RuleRegion = saved.RuleAutoUpdate, saved.RuleUpdateDays, saved.RuleRegion
		case dnsRecord:
			s.DNS = saved.DNS
		}
	}
	if raw := records[dataRecord]; raw != nil {
		var saved dataSettings
		if err := json.Unmarshal(raw, &saved); err != nil {
			return err
		}
		s.ProxyLog, s.DNSLog, s.LogRetention = saved.ProxyLog, saved.DNSLog, saved.LogRetention
	}
	return nil
}

func splitLegacySettings(records Records, format string) error {
	raw := records[settingsRecord]
	if raw == nil {
		return nil
	}
	var saved profile.Settings
	if err := json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	scoped, err := SettingsRecords(saved)
	if err != nil {
		return err
	}
	// Older cloud backups omitted device settings. Keep the recipient's values
	// when a legacy archive has none, since they cannot be recovered from it.
	if saved.StartupWindow == "" && saved.WindowSizes == nil && saved.WindowPreset == (profile.WindowSize{}) &&
		saved.Display == "" && !saved.AutoCheckUpdates && !saved.UpdateViaProxy {
		delete(scoped, deviceRecord)
	}
	if format != "proxysail/1" {
		delete(scoped, dataRecord)
	}
	for key, value := range scoped {
		records[key] = value
	}
	return nil
}
