package traffic

import (
	"strings"
	"testing"
	"time"
)

func TestMonthAndRedaction(t *testing.T) {
	s := New(t.TempDir())
	defer s.Clear("proxy")
	s.SetEnabled(true, true)
	e := Entry{Kind: "proxy", URL: "example.test:443", Node: "a", Download: 123, Upload: 5, Process: "browser", Headers: map[string][]string{"header": {strings.Repeat("x", 74000)}}}
	for _, redact := range []bool{false, true} {
		s.SetRedaction(redact)
		if err := s.Record(e); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.Page("proxy", 0)
	if err != nil || p.Total != 2 || p.Entries[0].Node != "" || p.Entries[0].URL != "" || p.Entries[0].Headers != nil {
		t.Fatal("redaction or large record indexing", err)
	}
	st, err := s.Month(time.Now())
	if err != nil || st.Upload != 10 || st.Download != 246 || st.Nodes["a"].Download != 123 || st.Domains["example.test"].Upload != 5 || st.Processes["browser"].Download != 123 {
		t.Fatal(st, err)
	}
}
