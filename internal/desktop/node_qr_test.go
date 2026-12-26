package desktop

import (
	"encoding/base64"
	"net/url"
	"testing"
)

func TestPreviewNodeQR(t *testing.T) {
	const node = "socks5://127.0.0.1:1080#local"
	const feed = "https://example.test/sub?token=private"
	for _, tc := range []struct {
		raw, want string
		sub       bool
	}{
		{"\ufeff" + node + "\r\n", node, false},
		{feed, feed, true},
		{"https://u:p@example.test:8080#proxy", "https://u:p@example.test:8080#proxy", false},
		{"clash://install-config?url=" + url.QueryEscape(feed), "clash://install-config?url=" + url.QueryEscape(feed), true},
		{"karing://install-config?url=" + url.QueryEscape(node+"|socks5://localhost:1081#other"), node + "\nsocks5://localhost:1081#other", false},
		{base64.StdEncoding.EncodeToString([]byte(node)), node, false},
		{base64.StdEncoding.EncodeToString([]byte(feed)), feed, true},
	} {
		text, sub, err := PreviewNodeQR(tc.raw)
		if err != nil || sub != tc.sub || text != tc.want {
			t.Errorf("preview %q: %q subscription=%t err=%v", tc.raw, text, sub, err)
		}
	}
	for _, raw := range []string{"", "file:///tmp/private", "/tmp/private", "~/private", "clash://install-config?url=file:///tmp/private", "https://", "WIFI:T:WPA;S:private;", "javascript:alert(1)", node + "\x00"} {
		if text, sub, err := PreviewNodeQR(raw); err == nil || sub || text != "" || err.Error() != "二维码中没有可导入的节点或订阅" {
			t.Fatalf("invalid QR leaked into preview or error: %q %t %v", text, sub, err)
		}
	}
}
