package profile

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
)

func (n Node) UsesXDrive() bool {
	return n.Kind() == "vless" && n.TextOption("network") == "xdrive"
}

func xdriveFields(n Node) []Field {
	fields := []Field{
		choose("xdrive.service", "存储服务", "local", "local", "s3", "google-drive", "template"),
		f("xdrive.remote_folder", "存储位置", true),
	}
	switch n.EffectiveOption("xdrive.service", "local") {
	case "s3":
		fields[1].Title = "对象前缀"
		fields = append(fields,
			f("xdrive.s3.endpoint", "S3 服务地址", true),
			f("xdrive.s3.bucket", "存储桶", true),
			placeholder(f("xdrive.s3.region", "区域", false), "us-east-1"),
			boolean("xdrive.s3.path_style", "路径式存储桶地址", "false"),
			secret("xdrive.access_key", "访问密钥 ID", true),
			secret("xdrive.secret_key", "秘密访问密钥", true),
			secret("xdrive.session_token", "会话令牌", false),
		)
	case "google-drive":
		fields[1].Title = "Google Drive 文件夹 ID"
		fields = append(fields,
			secret("xdrive.client_id", "OAuth 客户端 ID", true),
			secret("xdrive.client_secret", "OAuth 客户端密钥", true),
			secret("xdrive.refresh_token", "OAuth 刷新令牌", true),
		)
	case "template":
		fields = append(fields,
			multilineSecret("xdrive.template", "HTTP 存储模板（JSON）", true),
			secret("xdrive.template_secrets", "模板凭据（JSON 数组）", false),
		)
	default:
		fields[1].Title = "共享目录"
	}
	return append(fields,
		number("xdrive.segment_bytes", "分段大小（字节）", ""),
		number("xdrive.poll_interval_ms", "轮询间隔（毫秒）", ""),
		number("xdrive.session_ttl_seconds", "会话有效期（秒）", ""),
		number("xdrive.concurrency", "存储并发数", ""),
	)
}

var xdriveLimits = map[string]int{"segment_bytes": 16 << 20, "poll_interval_ms": 60000, "session_ttl_seconds": 86400, "concurrency": 256}

func (n Node) XDriveConfig() (map[string]any, error) {
	service := n.EffectiveOption("xdrive.service", "local")
	folder := strings.TrimSpace(n.TextOption("xdrive.remote_folder"))
	if folder == "" {
		return nil, errors.New("请填写 XDRIVE 存储位置")
	}
	out := map[string]any{"service": service, "remote_folder": folder}
	for key, limit := range xdriveLimits {
		if value := n.TextOption("xdrive." + key); value != "" {
			i, err := strconv.Atoi(value)
			if err != nil || i < 0 || i > limit {
				return nil, fmt.Errorf("XDRIVE %s 必须为 0–%d", key, limit)
			}
			out[key] = i
		}
	}
	require := func(keys ...string) ([]string, error) {
		values := make([]string, len(keys))
		for i, key := range keys {
			values[i] = n.TextOption("xdrive." + key)
			if strings.TrimSpace(values[i]) == "" {
				return nil, errors.New("请填写 XDRIVE 存储凭据")
			}
		}
		return values, nil
	}
	switch service {
	case "local":
	case "s3":
		endpoint := n.TextOption("xdrive.s3.endpoint")
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return nil, errors.New("XDRIVE S3 服务地址无效")
		}
		bucket := n.TextOption("xdrive.s3.bucket")
		if bucket == "" {
			return nil, errors.New("请填写 XDRIVE S3 存储桶")
		}
		creds, err := require("access_key", "secret_key")
		if err != nil {
			return nil, err
		}
		if token := n.TextOption("xdrive.session_token"); token != "" {
			creds = append(creds, token)
		}
		out["s3"] = map[string]any{
			"endpoint": endpoint, "bucket": bucket, "region": n.TextOption("xdrive.s3.region"),
			"path_style": n.TextOption("xdrive.s3.path_style") == "true",
		}
		out["secrets"] = creds
	case "google-drive":
		creds, err := require("client_id", "client_secret", "refresh_token")
		if err != nil {
			return nil, err
		}
		out["secrets"] = creds
	case "template":
		var template map[string]any
		if json.Unmarshal([]byte(n.TextOption("xdrive.template")), &template) != nil || template == nil {
			return nil, errors.New("XDRIVE HTTP 存储模板必须是 JSON 对象")
		}
		out["template"] = template
		if input := n.TextOption("xdrive.template_secrets"); input != "" {
			var secrets []string
			if json.Unmarshal([]byte(input), &secrets) != nil || secrets == nil {
				return nil, errors.New("XDRIVE 模板凭据必须是 JSON 字符串数组")
			}
			out["secrets"] = secrets
		}
	default:
		return nil, errors.New("未知 XDRIVE 存储服务")
	}
	return out, nil
}

func importXDrive(n *Node, options map[string]any, xray bool) error {
	if options == nil || n.Kind() != "vless" {
		return errors.New("XDRIVE 需要 VLESS 和存储配置")
	}
	if flow := n.TextOption("flow"); flow != "" && flow != "none" {
		return errors.New("XDRIVE 不支持 VLESS Vision")
	}
	if n.TextOption("tls") == "true" {
		return errors.New("XDRIVE 存储连接的 TLS 由存储地址配置")
	}
	aliases := map[string]string{
		"remoteFolder": "remote_folder", "segmentBytes": "segment_bytes",
		"pollIntervalMs": "poll_interval_ms", "sessionTtlSeconds": "session_ttl_seconds",
	}
	if xray {
		mapped := make(map[string]any, len(options))
		for key, value := range options {
			if target := aliases[key]; target != "" {
				key = target
			}
			if _, exists := mapped[key]; exists {
				return errors.New("XDRIVE 存储参数重复")
			}
			mapped[key] = value
		}
		options = mapped
	}
	n.SetOption("network", "xdrive")
	n.Server, n.Port = "", 0
	if err := unsupportedKeys(options, "service", "remote_folder", "segment_bytes", "poll_interval_ms", "session_ttl_seconds", "concurrency", "secrets", "s3", "template"); err != nil {
		return err
	}
	put(n, "xdrive.service", options["service"])
	put(n, "xdrive.remote_folder", options["remote_folder"])
	for key := range xdriveLimits {
		put(n, "xdrive."+key, options[key])
	}
	var secrets []string
	if raw := options["secrets"]; raw != nil {
		wire, _ := json.Marshal(raw)
		if json.Unmarshal(wire, &secrets) != nil {
			return errors.New("XDRIVE 凭据必须是字符串数组")
		}
	}
	switch n.EffectiveOption("xdrive.service", "local") {
	case "s3":
		s3 := mapObject(options, "s3")
		if err := unsupportedKeys(s3, "endpoint", "bucket", "region", "path_style", "pathStyle"); err != nil {
			return err
		}
		for _, key := range []string{"endpoint", "bucket", "region", "path_style"} {
			put(n, "xdrive.s3."+key, s3[key])
		}
		if xray {
			put(n, "xdrive.s3.path_style", s3["pathStyle"])
		}
		if len(secrets) != 2 && len(secrets) != 3 {
			return errors.New("XDRIVE S3 需要访问密钥和秘密访问密钥")
		}
		n.SetOption("xdrive.access_key", secrets[0])
		n.SetOption("xdrive.secret_key", secrets[1])
		if len(secrets) == 3 {
			n.SetOption("xdrive.session_token", secrets[2])
		}
	case "google-drive":
		if len(secrets) != 3 {
			return errors.New("XDRIVE Google Drive 需要 OAuth 客户端 ID、客户端密钥和刷新令牌")
		}
		n.SetOption("xdrive.client_id", secrets[0])
		n.SetOption("xdrive.client_secret", secrets[1])
		n.SetOption("xdrive.refresh_token", secrets[2])
	case "template":
		if text, ok := options["template"].(string); ok {
			n.SetOption("xdrive.template", text)
		} else if raw := options["template"]; raw != nil {
			text, err := json.Marshal(raw)
			if err != nil {
				return errors.New("XDRIVE HTTP 存储模板无效")
			}
			n.SetOption("xdrive.template", string(text))
		}
		if len(secrets) != 0 {
			text, _ := json.Marshal(secrets)
			n.SetOption("xdrive.template_secrets", string(text))
		}
	}
	if n.Name == "" {
		n.Name = n.TextOption("xdrive.remote_folder")
	}
	_, err := n.XDriveConfig()
	return err
}
