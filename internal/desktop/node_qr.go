package desktop

import (
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/zatxm/fego/v26/qr"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func nodeFileContent(data string) (string, error) {
	if !strings.HasPrefix(data, "\x89PNG\r\n\x1a\n") && !strings.HasPrefix(data, "\xff\xd8\xff") {
		return data, nil
	}
	if len(data) > 32<<20 {
		return "", errors.New("无法读取二维码图片")
	}
	text, err := qr.Decode([]byte(data))
	if errors.Is(err, qr.ErrNotFound) {
		return "", errors.New("未识别到二维码")
	}
	if err != nil {
		return "", errors.New("无法读取二维码图片")
	}
	return strings.TrimSpace(text), nil
}

// PreviewNodeQR validates locally. In particular, never pass a scanned file
// path to Import or contact a subscription server before the user saves.
func PreviewNodeQR(raw string) (text string, subscription bool, err error) {
	text = decodeImportText(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\ufeff")))
	invalid := errors.New("二维码中没有可导入的节点或订阅")
	if text == "" || !utf8.ValidString(text) || strings.ContainsRune(text, 0) || len(text) > profile.MaxImport {
		return "", false, invalid
	}
	if u, e := url.Parse(text); e == nil {
		wrapped := isSubscriptionLink(u)
		if wrapped || (u.Scheme == "http" || u.Scheme == "https") && !isHTTPNodeLink(u) {
			sub := subscriptionForImport(profile.Subscription{URL: text})
			if sub.Validate() == nil {
				return text, true, nil
			}
			// Install links can also carry local nodes separated by pipes.
			if !wrapped || !strings.Contains(sub.URL, "://") || strings.HasPrefix(sub.URL, "http:") || strings.HasPrefix(sub.URL, "https:") {
				return "", false, invalid
			}
			text = strings.ReplaceAll(sub.URL, "|", "\n")
		}
	}
	if filepath.IsAbs(text) || strings.HasPrefix(text, "~/") || strings.HasPrefix(text, "/") {
		return "", false, invalid
	}
	if nodes, e := profile.ParseImport(text); e != nil || len(nodes) == 0 {
		return "", false, invalid
	}
	return text, false, nil
}
