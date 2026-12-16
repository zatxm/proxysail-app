package cloudbackup

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

type syncFileDial func(context.Context, string, string) (net.Conn, error)

func (p Target) fileDialer() (syncFileDial, error) {
	direct := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	address, err := syncProxyURL(p.Proxy)
	if err != nil {
		return nil, err
	}
	if p.appRoute {
		address = p.appProxy
	}
	if address == nil {
		return direct.DialContext, nil
	}
	switch address.Scheme {
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if address.User != nil {
			pass, _ := address.User.Password()
			auth = &proxy.Auth{User: address.User.Username(), Password: pass}
		}
		p, err := proxy.SOCKS5("tcp", address.Host, auth, direct)
		if err != nil {
			return nil, err
		}
		return p.(proxy.ContextDialer).DialContext, nil
	case "http", "https":
		return func(ctx context.Context, network, target string) (net.Conn, error) {
			return dialSyncHTTPProxy(ctx, direct, address, network, target)
		}, nil
	}
	return nil, errors.New("请输入有效的代理地址")
}

type bufferedProxyConn struct {
	net.Conn
	reader io.Reader
}

func (c bufferedProxyConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func dialSyncHTTPProxy(ctx context.Context, direct *net.Dialer, address *url.URL, network, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	port := address.Port()
	if port == "" {
		port = "80"
		if address.Scheme == "https" {
			port = "443"
		}
	}
	endpoint := net.JoinHostPort(address.Hostname(), port)
	dial := direct.DialContext
	if address.Scheme == "https" {
		dial = (&tls.Dialer{NetDialer: direct}).DialContext
	}
	conn, err := dial(ctx, network, endpoint)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = conn.Close()
		}
	}()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if address.User != nil {
		pass, _ := address.User.Password()
		request.SetBasicAuth(address.User.Username(), pass)
		request.Header.Set("Proxy-Authorization", request.Header.Get("Authorization"))
		request.Header.Del("Authorization")
	}
	if err := request.Write(conn); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: conn, N: 64 << 10}
	reader := bufio.NewReader(limit)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("代理连接失败 (HTTP %d)", response.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	ready = true
	if reader.Buffered() > 0 {
		return bufferedProxyConn{Conn: conn, reader: io.MultiReader(io.LimitReader(reader, int64(reader.Buffered())), conn)}, nil
	}
	return conn, nil
}
