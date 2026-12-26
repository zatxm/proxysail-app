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
	RedactLogs       bool
	LogRetention     int
}

func SettingsRecords(s profile.Settings) (Records, error) {
	values := map[string]any{
		settingsRecord: profile.Settings{
			Language: s.Language, Appearance: s.Appearance, SpeedURL: s.SpeedURL, TestURL: s.TestURL,
			TestTimeout: s.TestTimeout, TestConcurrency: s.TestConcurrency, UpdateOnStart: s.UpdateOnStart, SubscriptionHours: s.SubscriptionHours, AutoConnect: s.AutoConnect, Reconnect: s.Reconnect,
		},
		deviceRecord: profile.Settings{
			StartHidden: s.StartHidden, StartupWindow: s.StartupWindow, WindowSizes: s.WindowSizes, WindowPreset: s.WindowPreset,
			Display: s.Display, AutoCheckUpdates: s.AutoCheckUpdates, UpdateViaProxy: s.UpdateViaProxy,
		},
		proxyRecord:     profile.Settings{Tunnel: s.Tunnel, Sniff: s.Sniff, SniffExclude: s.SniffExclude, BypassLAN: s.BypassLAN, Interface: s.Interface, Port: s.Port, Proxy: s.Proxy, Mode: s.Mode, SystemProxy: s.SystemProxy, TUN: s.TUN},
		transportRecord: profile.Settings{TCP: s.TCP, UDP: s.UDP, TLS: s.TLS},
		routingRecord:   profile.Settings{RuleAutoUpdate: s.RuleAutoUpdate, RuleUpdateDays: s.RuleUpdateDays, RuleRegion: s.RuleRegion},
		dnsRecord:       profile.Settings{DNS: s.DNS},
		dataRecord:      dataSettings{s.ProxyLog, s.DNSLog, s.RedactLogs, s.LogRetention},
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
			s.SubscriptionHours, s.AutoConnect, s.Reconnect = saved.SubscriptionHours, saved.AutoConnect, saved.Reconnect
			s.Language, s.Appearance, s.UpdateOnStart = saved.Language, saved.Appearance, saved.UpdateOnStart
			s.SpeedURL, s.TestURL = saved.SpeedURL, saved.TestURL
			s.TestTimeout, s.TestConcurrency = saved.TestTimeout, saved.TestConcurrency
		case deviceRecord:
			s.StartHidden = saved.StartHidden
			s.StartupWindow, s.WindowSizes, s.WindowPreset, s.Display = saved.StartupWindow, saved.WindowSizes, saved.WindowPreset, saved.Display
			s.AutoCheckUpdates, s.UpdateViaProxy = saved.AutoCheckUpdates, saved.UpdateViaProxy
		case proxyRecord:
			s.Tunnel, s.Sniff, s.SniffExclude, s.BypassLAN, s.Interface = saved.Tunnel, saved.Sniff, saved.SniffExclude, saved.BypassLAN, saved.Interface
			s.Port, s.Proxy, s.Mode = saved.Port, saved.Proxy, saved.Mode
			s.SystemProxy, s.TUN = saved.SystemProxy, saved.TUN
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
		s.RedactLogs = saved.RedactLogs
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
