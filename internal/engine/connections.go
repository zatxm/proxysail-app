package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"

	"github.com/goccy/go-json"
)

type Flow struct {
	ID, Rule, RulePayload string
	Chains                []string
	Upload, Download      int64
	Metadata              struct{ Host, DestinationIP, DestinationPort, Process, Network string }
}

var flowID = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

func (e *Engine) Connections(closeID string) ([]Flow, error) {
	e.mu.Lock()
	control, secret, active := e.control, e.secret, e.connected()
	e.mu.Unlock()
	if !active {
		return nil, nil
	}
	method, path := http.MethodGet, "/connections"
	if closeID != "" {
		if !flowID.MatchString(closeID) {
			return nil, errors.New("无效的连接编号")
		}
		method, path = http.MethodDelete, path+"/"+closeID
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if closeID != "" {
		return nil, controllerRequest(ctx, control, secret, method, path, nil, nil)
	}
	var report struct{ Connections []Flow }
	err := controllerRequest(ctx, control, secret, method, path, nil, &report)
	return report.Connections, err
}

var loopbackClient = http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func controllerRequest(ctx context.Context, control, secret, method, path string, body io.Reader, target any) error {
	host, _, err := net.SplitHostPort(control)
	if err != nil || !net.ParseIP(host).IsLoopback() || secret == "" {
		return errors.New("连接管理不可用")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+control+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := loopbackClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if target == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(target)
}
