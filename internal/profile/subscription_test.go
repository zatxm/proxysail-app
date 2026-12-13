package profile

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/zatxm/proxysail-app/internal/routing"
)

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
