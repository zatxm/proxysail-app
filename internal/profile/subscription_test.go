package profile

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/zatxm/proxysail-app/internal/routing"
)

func TestMixedSubscriptionKeepsValidNodes(t *testing.T) {
	const good = "trojan://fixture@proxy.example:443#ok"
	const bad = "trojan://secret@proxy.example:443?unsupported=private"
	const uuid = "12345678-1234-4234-8234-123456789012"
	for _, body := range []string{
		good + "\n" + bad + "\n" + good,
		base64.StdEncoding.EncodeToString([]byte(bad + "\n" + good + "\n" + good)),
		"[Proxy]\na = Trojan,proxy.example,443,pass\n" + bad + "\nb = Trojan,proxy.example,443,pass",
		"proxies: [&good {name: a, type: trojan, server: proxy.example, port: 443, password: fixture}, {type: bad}, *good]",
		"{\"nodes\":[{\"type\":\"trojan\",\"name\":\"a\",\"server\":\"proxy.example\",\"port\":443,\"password\":\"fixture\"},{\"port\":\"bad\"},{\"type\":\"trojan\",\"name\":\"b\",\"server\":\"proxy.example\",\"port\":443,\"password\":\"fixture\"}]}",
		"---\nversion: 1\nservers: [&good {server: proxy.example, server_port: 443, method: aes-256-gcm, password: fixture}, {}, *good]",
		"outbounds: [&good {type: trojan, server: proxy.example, server_port: 443, password: fixture}, {type: bad}, *good]",
		"outbounds: [{protocol: vless, settings: {vnext: [{address: proxy.example, port: 443, users: [{id: " + uuid + "}, {id: invalid-id-longer-than-thirty-bytes}, {id: " + uuid + "}]}]}}]",
	} {
		nodes, err := ParseImport(body)
		if err != nil || len(nodes) != 2 {
			t.Errorf("%.16s: kept %d nodes, error %v", body, len(nodes), err)
		}
	}
}

func TestIdleSessionURIOptions(t *testing.T) {
	const prefix = "anytls://pass@proxy.example:443/?"
	for _, tc := range []struct{ query, want string }{
		{"idle-session-check-interval=30&idle-session-timeout=30&min-idle-session=1", "30,30,1"},
		{"idle_session_timeout=1m30s&min_idle_session=0", "30,90,0"},
		{"idle_session_timeout=60&idle-session-timeout=1m", "30,60,1"},
		{"idleSessionCheckInterval=5s&idleSessionTimeout=24h&minIdleSession=64", "5,86400,64"},
		{"idle-session-check-interval=10s", "10,30,1"},
		{"idle-timeout=10%2C90%2C4", "10,90,4"},
		{"udp=true", ""},
	} {
		n, err := ParseURI(prefix + tc.query)
		if err != nil || n.TextOption("idle-timeout") != tc.want {
			t.Fatalf("%s: got %q, %v", tc.query, n.TextOption("idle-timeout"), err)
		}
		shared, err := ParseURI(ShareURI(n))
		if err != nil || shared.TextOption("idle-timeout") != tc.want {
			t.Fatalf("round trip %s: got %q, %v", tc.query, shared.TextOption("idle-timeout"), err)
		}
	}
	for _, link := range []string{
		prefix + "idle-session-timeout=1.5s",
		prefix + "idle-session-timeout=25h",
		prefix + "idle-session-check-interval=0",
		prefix + "min-idle-session=-1",
		prefix + "min-idle-session=65",
		prefix + "min-idle-session=2&min_idle_session=3",
		prefix + "idle-timeout=1,2,3&idle-session-timeout=3",
		prefix + "idle-session-timeout=1m&unrecognized-option=on",
		"snell://pass@proxy.example:443?idle-session-check-interval=10",
		"trojan://pass@proxy.example:443?min-idle-session=1",
	} {
		if _, err := ParseURI(link); err == nil {
			t.Errorf("accepted invalid settings in %s", link)
		}
	}
}

func TestSubscriptionFilterLimitAndOverrides(t *testing.T) {
	var input strings.Builder
	for i := range 1100 {
		fmt.Fprintln(&input, URI(Node{Name: fmt.Sprintf("HK-%04d", i), Server: "example.com", Port: 443, Method: "aes-256-gcm", Password: "secret"}))
	}
	sub := Subscription{Name: "test", URL: "https://example.com", MaxNodes: 7, Filter: "hk-0", UDP: "true", Insecure: "true", FastOpen: "true"}
	nodes, _, err := ParseSubscription(base64.RawURLEncoding.EncodeToString([]byte(input.String())), sub, routing.DefaultConfig)
	if err != nil || len(nodes) != 7 {
		t.Fatal(len(nodes), err)
	}
	last := ""
	for _, n := range nodes {
		if n.Name <= last || !strings.HasPrefix(n.Name, "HK-0") || n.TextOption("udp") != "true" || n.TextOption("skip-cert-verify") != "true" || n.TextOption("tfo") != "true" {
			t.Fatal("filter, sample order or overrides lost", n.Name)
		}
		last = n.Name
	}
	sub.Filter = "no match"
	if _, _, err := ParseSubscription(input.String(), sub, routing.DefaultConfig); err == nil {
		t.Fatal("empty filter result accepted")
	}
	sub.Filter = "["
	if err := sub.Validate(); err == nil {
		t.Fatal("invalid regular expression accepted")
	}
}

func TestSubscriptionRulesAndDefaultOptions(t *testing.T) {
	content := `proxies:
  - {name: HK, type: ss, server: example.com, port: 443, cipher: aes-256-gcm, password: secret, udp: false, tfo: true}
rules:
  - DOMAIN,custom.proxysail.test,DIRECT
  - DOMAIN,custom.proxysail.test,DIRECT
  - DOMAIN-SUFFIX,proxy.proxysail.test,PROXY
  - MATCH,PROXY
`
	sub := Subscription{Name: "test", URL: "https://example.com", KeepRules: true}
	nodes, merged, err := ParseSubscription(content, sub, routing.DefaultConfig)
	if err != nil {
		t.Fatal(err)
	}
	if nodes[0].TextOption("udp") != "false" || nodes[0].TextOption("tfo") != "true" {
		t.Fatal("defaults overwrote provider options")
	}
	p, err := routing.Parse(merged)
	base, _ := routing.Parse(routing.DefaultConfig)
	if err != nil || len(p.Rules) != len(base.Rules)+2 || p.Rules[0].Value != "custom.proxysail.test" || p.Rules[1].Action != "proxy" || p.Final != base.Final {
		t.Fatal("incorrect rule merge", err)
	}
	if strings.Contains(routing.DefaultConfig, "custom.proxysail.test") {
		t.Fatal("default modified")
	}
	content = strings.Replace(content, "DOMAIN,custom.proxysail.test,DIRECT", "RULE-SET,unavailable,DIRECT", 1)
	if _, _, err := ParseSubscription(content, sub, routing.DefaultConfig); err == nil {
		t.Fatal("unsupported retained rule silently ignored")
	}
	sub.KeepRules = false
	if _, merged, err := ParseSubscription(content, sub, routing.DefaultConfig); err != nil || merged != "" {
		t.Fatal("disabled rules parsed", err)
	}
}

func TestRetainedRulesTakePriorityWithExistingDefault(t *testing.T) {
	base := "[rule]\nDOMAIN-SUFFIX,example.com,REJECT\nDOMAIN,allow.example.com,DIRECT\nFINAL,DIRECT"
	merged, err := mergeSubscriptionRulesKnown(base, []string{"DOMAIN,allow.example.com,DIRECT"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := routing.Parse(merged)
	if err != nil || p.Rules[0].Value != "allow.example.com" || p.Final != "direct" {
		t.Fatal("subscription priority or original default lost", err)
	}
}

func TestRetainedRuleSetHeadersSurviveSubscriptionMerge(t *testing.T) {
	headers := map[string][]string{"Authorization": {"Bearer subscription"}}
	line := (routing.Rule{Type: "RULE-SET", Value: "https://rules.example/private.yaml", Action: "proxy", SetInterval: 900, SetHeaders: headers}).Text()
	merged, err := mergeSubscriptionRulesKnown("[Rule]\nFINAL,DIRECT\n", []string{line}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := routing.Parse(merged)
	if err != nil || len(p.Rules) != 1 || p.Rules[0].SetInterval != 900 || p.Rules[0].SetHeaders["Authorization"][0] != "Bearer subscription" {
		t.Fatal("subscription merge lost rule provider settings", p, err)
	}
}

func TestSubscriptionOverridesConflictsAndFinal(t *testing.T) {
	base := "[General]\nipv6=true\n[Rule]\nDOMAIN,conflict.example,DIRECT\nDOMAIN-SUFFIX,keep.example,DIRECT\nFINAL,DIRECT\n[Host]\nlocalhost=127.0.0.1"
	merged, err := mergeSubscriptionRulesKnown(base, []string{"DOMAIN,conflict.example,Provider Group", "MATCH,REJECT"}, []Node{{Name: "Provider Group"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := routing.Parse(merged)
	if err != nil || len(p.Rules) != 2 || p.Rules[0].Action != "Provider Group" || p.Final != "reject" || p.General["ipv6"] != "true" || len(p.Hosts["localhost"]) != 1 {
		t.Fatal("subscription did not replace default conflict", err)
	}
	if strings.Contains(merged, "DOMAIN,conflict.example,DIRECT") || strings.Contains(merged, "FINAL,DIRECT") {
		t.Fatal("conflicting default rules retained")
	}
}

func TestSubscriptionMaximum100000(t *testing.T) {
	s := Subscription{Name: "max", URL: "https://example.com", MaxNodes: 100000}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	s.MaxNodes = 100001
	if err := s.Validate(); err == nil {
		t.Fatal("maximum above 100000 accepted")
	}
	var content strings.Builder
	for i := range 100000 {
		fmt.Fprintf(&content, "ss://YWVzLTI1Ni1jZmI6cA@example.com:443#node-%d\n", i)
	}
	s.MaxNodes = 100000
	nodes, _, err := ParseSubscription(content.String(), s, routing.DefaultConfig)
	if err != nil || len(nodes) != 100000 {
		t.Fatal("100000 subscription nodes rejected", len(nodes), err)
	}
}

func TestSubscriptionFilterKeepsGroupAndRejectsUnknownTarget(t *testing.T) {
	feed := `proxies:
  - {name: HK, type: ss, server: hk.example, port: 443, cipher: aes-256-gcm, password: secret}
  - {name: JP, type: ss, server: jp.example, port: 443, cipher: aes-256-gcm, password: secret}
proxy-groups:
  - {name: Pick, type: select, proxies: [HK, JP], default: HK, icon: 'https://example.org/icon.png', hidden: false}
rules:
  - MATCH,Pick
`
	s := Subscription{Name: "test", URL: "https://example.org", KeepRules: true, Filter: "JP"}
	var report ImportReport
	nodes, merged, err := report.ParseImportWithRules(strings.Replace(feed, "port: 443", "port: 0", 1), routing.DefaultConfig)
	p, parseErr := routing.Parse(merged)
	if err != nil || parseErr != nil || len(nodes) != 1 || report.Skipped != 1 || report.RulesSkipped || len(p.Groups) != 1 || strings.Join(p.Groups[0].Members, ",") != "JP" {
		t.Fatalf("partially valid group lost: %v %v %+v", err, parseErr, report)
	}
	for _, filter := range []string{"JP", ""} {
		s.Filter = filter
		s.MaxNodes = 1
		nodes, merged, err := ParseSubscription(feed, s, routing.DefaultConfig)
		if err != nil {
			t.Fatal(err)
		}
		p, err := routing.Parse(merged)
		if err != nil || len(nodes) != 1 || len(p.Groups) != 1 || len(p.Groups[0].Members) != 1 || p.Groups[0].Members[0] != nodes[0].Name || p.Groups[0].Selected != "" && p.Groups[0].Selected != nodes[0].Name {
			t.Fatalf("unexpected group after filtering: %+v, %v", p.Groups, err)
		}
	}
	s.Filter = "JP"
	for _, bad := range []string{strings.Replace(feed, "HK, JP", "HK, Missing", 1), strings.Replace(feed, "HK, JP", "HK", 1), strings.Replace(feed, "MATCH,Pick", "MATCH,HK", 1)} {
		if _, _, err := ParseSubscription(bad, s, routing.DefaultConfig); err == nil {
			t.Fatal("accepted dangling or empty policy")
		}
	}
}

func TestSubscriptionDuplicateLabelsRequireUnambiguousRules(t *testing.T) {
	feed := `proxies:
  - {name: JP, type: ss, server: first.example, port: 443, cipher: aes-256-gcm, password: secret}
  - {name: JP, type: ss, server: second.example, port: 443, cipher: aes-256-gcm, password: secret}
rules:
  - MATCH,DIRECT
`
	sub := Subscription{Name: "test", URL: "https://example.org", KeepRules: true}
	nodes, rules, err := ParseSubscription(feed, sub, routing.DefaultConfig)
	if err != nil || len(nodes) != 2 {
		t.Fatal(err)
	}
	c := Default()
	EnsureFiles(&c)
	c.Nodes, c.Selected = nodes, nodes[0].ID
	c.RuleOverlays = []RuleOverlay{{ID: "feed", NodeIDs: []string{nodes[0].ID, nodes[1].ID}, Content: rules}}
	if _, err := EffectiveRouting(c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseSubscription(strings.Replace(feed, "MATCH,DIRECT", "MATCH,JP", 1), sub, routing.DefaultConfig); err == nil {
		t.Fatal("ambiguous policy silently picked one node")
	}
}

func TestSubscriptionURIFlagsAndAuthentication(t *testing.T) {
	const ss = "ss://YWVzLTI1Ni1nY206cGFzcw@example.org:443?"
	n, err := ParseURI(ss + "udp=1&udp=1&tcp_fast_open=0#ss")
	if err != nil || n.TextOption("udp") != "true" || n.TextOption("tfo") != "false" {
		t.Fatal("SS boolean aliases not normalized", err)
	}
	vless := "vless://" + testUUID + "@example.org:443?security=reality&sni=example.org"
	for _, bad := range []string{ss + "udp=1&udp=0", ss + "plugin=one&plugin=two", ss + "udp=%XX", vless, vless + "&pbk=AAA&pbk=BBB"} {
		if _, err := ParseURI(bad); err == nil {
			t.Fatal("malformed or incomplete link accepted")
		}
	}
	nodes, _, err := ParseSubscription(vless+"&publicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&shortId=abcd&allowInsecure=1#JP", Subscription{Name: "test", URL: "https://example.org", Insecure: "true"}, "")
	if err != nil || len(nodes) != 1 || nodes[0].TextOption("reality-opts.short-id") != "abcd" || nodes[0].TextOption("skip-cert-verify") != "false" {
		t.Fatal("Reality authentication lost", err)
	}
}

func TestImportRealityCapabilityAndPinSafety(t *testing.T) {
	const key = "GXqCcRr2jj63s0iEf-VsVqgL0klG_ATVi3rs3KEmGHM"
	const link = "vless://" + testUUID + "@proxy.example:443?security=reality&fp=chrome&pbk=" + key
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{link + "&support-x25519mlkem768=true", true},
		{link + "&support_x25519mlkem768=0", false},
		{"proxies: [{type: vless,server: proxy.example,port: 443,uuid: " + testUUID + ",reality-opts: {public-key: " + key + ",support-x25519mlkem768: true}}]", true},
		{"outbounds: [{type: vless,server: proxy.example,server_port: 443,uuid: " + testUUID + ",tls: {enabled: true,reality: {enabled: true,public_key: " + key + ",support_x25519mlkem768: false}}}]", false},
	} {
		nodes, err := ParseImport(tc.input)
		if err != nil || len(nodes) != 1 || nodes[0].Option(realityHybrid) != tc.want {
			t.Fatalf("capability not preserved: %v", err)
		}
		round, err := ParseURI(ShareURI(nodes[0]))
		if err != nil || round.Option(realityHybrid) != tc.want || round.TextOption("reality-opts.public-key") != key {
			t.Fatalf("round trip failed: %v", err)
		}
	}
	for _, bad := range []string{link + "&support-x25519mlkem768=true&supportX25519MLKEM768=0", link + "&support-x25519mlkem768=maybe", "trojan://fixture@proxy.example:443?pcs=invalid"} {
		if _, err := ParseURI(bad); err == nil {
			t.Fatal("malformed TLS parameter accepted")
		}
	}
}
