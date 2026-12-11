package cloudbackup

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func endpointURL(raw string) (*url.URL, error) { return serviceURL(raw, false) }

func serviceURL(raw string, remoteHTTP bool) (*url.URL, error) {
	u, e := url.Parse(strings.TrimSpace(raw))
	if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("请输入有效的服务地址")
	}
	for key := range u.Query() {
		switch strings.ToLower(key) {
		case "api-key", "api_key", "apikey", "access_token", "token", "key", "password":
			return nil, errors.New("请在密钥字段中填写凭据")
		}
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if u.Scheme == "http" && (remoteHTTP || u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()) {
		return u, nil
	}
	return nil, errors.New("远程服务需要HTTPS，本机服务可使用HTTP")
}
func privateClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
