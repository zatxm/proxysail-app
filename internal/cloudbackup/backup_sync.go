package cloudbackup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Target struct {
	ID                                       string `json:",omitempty"`
	Kind, URL, User, Region, KeyRef, AutoRef string
	Account                                  string `json:",omitempty"`
	GoogleVisible                            bool   `json:",omitempty"`
	Proxy                                    string `json:",omitempty"`
	PreferDirect                             bool   `json:",omitempty"`
	UseAppProxy                              bool   `json:",omitempty"`
	Endpoint                                 string `json:",omitempty"`
	Bucket                                   string `json:",omitempty"`
	File                                     string `json:",omitempty"`
	VirtualHost                              bool   `json:",omitempty"`
	PassRef                                  string `json:",omitempty"`
	API                                      string `json:",omitempty"`
	AllowHTTP                                bool   `json:",omitempty"`
	Port                                     int    `json:",omitempty"`
	HostKey                                  string `json:",omitempty"`
	KeyFile                                  string `json:",omitempty"`
	appProxy                                 *url.URL
	appRoute                                 bool
}

var Kinds = []string{"WebDAV", "S3", "GitHub Gist", "Gitee", "Gitea", "GitLab", GoogleDrive, OneDrive, BaiduDrive, "SSH", "SFTP", "FTP"}

func (p Target) validate() error {
	if _, err := syncProxyURL(p.Proxy); err != nil {
		return err
	}
	switch p.Kind {
	case "SSH", "SFTP", "FTP":
		return p.validateFileServer()
	case "Gitea", "GitLab":
		_, err := p.repositoryURL()
		return err
	case BaiduDrive:
		if !validRemoteFile(p.File) || strings.ContainsAny(p.File, ":*?\"<>|") || len(p.File) > 200 {
			return errors.New("请输入有效的远程文件路径")
		}
		if !validRemoteFile(p.URL) || strings.ContainsAny(p.URL, "/:*?\"<>|") {
			return errors.New("请输入百度网盘应用名称")
		}
		if strings.TrimSpace(p.User) == "" || strings.ContainsAny(p.User, " /\r\n\t") {
			return errors.New("请输入AppKey")
		}
		return nil
	case GoogleDrive, OneDrive:
		return p.validateDrive()
	case "GitHub Gist", "Gitee":
		if _, err := p.snippetEndpoint(); err != nil {
			return err
		}
		if len(p.URL) > 128 {
			return errors.New("请输入代码片段ID")
		}
		for _, r := range p.URL {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return errors.New("请输入代码片段ID")
			}
		}
		if p.File != "" && (!validRemoteFile(p.File) || strings.Contains(p.File, "/") || strings.HasPrefix(p.File, "proxysail.rev.") || (strings.HasPrefix(p.File, "proxysail-") && strings.HasSuffix(p.File, ".bak"))) {
			return errors.New("请输入有效的文件名")
		}
	case "WebDAV", "S3":
		u, e := serviceURL(p.URL, p.AllowHTTP)
		if e != nil {
			return e
		}
		if u.RawQuery != "" || u.Path == "" || strings.HasSuffix(u.Path, "/") {
			return errors.New("请输入完整的远程文件地址")
		}
		if p.Kind == "S3" && (p.User == "" || p.Region == "" || strings.ContainsAny(p.Region, "/\r\n ")) {
			return errors.New("请输入S3区域和访问密钥ID")
		}
	default:
		return errors.New("请选择同步服务")
	}
	return nil
}
func shaText(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func signS3(r *http.Request, p Target, secret string, data []byte, now time.Time) {
	mac := func(key []byte, msg string) []byte {
		m := hmac.New(sha256.New, key)
		io.WriteString(m, msg)
		return m.Sum(nil)
	}
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	digest := shaText(data)
	r.Header.Set("X-Amz-Date", stamp)
	r.Header.Set("X-Amz-Content-Sha256", digest)
	names := "host;x-amz-content-sha256;x-amz-date"
	var uri strings.Builder
	for _, b := range []byte(r.URL.Path) {
		if b == '/' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-._~", rune(b)) {
			uri.WriteByte(b)
		} else {
			fmt.Fprintf(&uri, "%%%02X", b)
		}
	}
	r.URL.RawPath = uri.String()
	cr := strings.Join([]string{r.Method, uri.String(), "", "host:" + r.URL.Host + "\nx-amz-content-sha256:" + digest + "\nx-amz-date:" + stamp + "\n", names, digest}, "\n")
	scope := day + "/" + p.Region + "/s3/aws4_request"
	key := mac(mac(mac(mac([]byte("AWS4"+secret), day), p.Region), "s3"), "aws4_request")
	sig := mac(key, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+shaText([]byte(cr)))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+p.User+"/"+scope+", SignedHeaders="+names+", Signature="+hex.EncodeToString(sig))
}

type remoteBackup struct {
	data    []byte
	version string
}

type backupStageError struct {
	stage string
	error
}

func (e backupStageError) Unwrap() error { return e.error }

func backupFailureAt(stage string, err error) error {
	var failure backupStageError
	if err == nil || errors.As(err, &failure) {
		return err
	}
	return backupStageError{stage: stage, error: err}
}

func remoteObject(ctx context.Context, p Target, secret, method string, data []byte, previous string) (remoteBackup, error) {
	if e := p.validate(); e != nil {
		return remoteBackup{}, e
	}
	if p.FileServer() {
		return fileServerObject(ctx, p, secret, method, data, previous)
	}
	if p.isRepository() {
		return repositoryObject(ctx, p, secret, method, data, previous)
	}
	if p.Kind == BaiduDrive {
		return baiduObject(ctx, p, secret, method, data, previous)
	}
	if p.isDrive() {
		return cloudDriveObject(ctx, p, secret, method, data, previous)
	}
	if p.isSnippet() {
		if p.URL == "" && method != "probe" {
			return remoteBackup{}, errors.New("远程服务尚无备份")
		}
		return snippetObject(ctx, p, secret, method, data, previous)
	}
	client, err := p.httpClient(90 * time.Second)
	if err != nil {
		return remoteBackup{}, err
	}
	if client.Transport != nil {
		defer client.CloseIdleConnections()
	}
	if p.Kind == "WebDAV" && p.Endpoint != "" && (method == "probe" || method == "PUT") {
		if err := prepareDAVFolders(ctx, client, p, secret); err != nil || method == "probe" {
			return remoteBackup{}, err
		}
	}
	verb, target := method, p.URL
	if method == "version" {
		verb = "HEAD"
	}
	if verb == "probe" {
		verb = "GET"
		if p.Kind == "S3" && p.Endpoint != "" {
			bucket, _ := url.Parse(p.URL)
			bucket.Path = strings.TrimSuffix(bucket.Path, "/"+p.File) + "/"
			bucket.RawPath = ""
			target, verb = bucket.String(), "HEAD"
		}
	}
	req, e := http.NewRequestWithContext(ctx, verb, target, bytes.NewReader(data))
	if e != nil {
		return remoteBackup{}, e
	}
	if method == "PUT" {
		req.Header.Set("Content-Type", "application/octet-stream")
		if previous == "" {
			req.Header.Set("If-None-Match", "*")
		} else {
			req.Header.Set("If-Match", previous)
		}
	}
	if p.Kind == "S3" {
		signS3(req, p, secret, data, time.Now())
	} else if p.User != "" || secret != "" {
		req.SetBasicAuth(p.User, secret)
	}
	res, e := client.Do(req)
	if e != nil {
		return remoteBackup{}, e
	}
	defer res.Body.Close()
	if p.Kind == "WebDAV" && method == "version" && (davRedirect(res.StatusCode) || res.StatusCode == 405 || res.StatusCode == 501 || res.StatusCode/100 == 2 && !strongTag(res.Header.Get("ETag"))) {
		tag, err := davTag(ctx, client, req)
		return remoteBackup{version: tag}, err
	}
	if p.Kind == "WebDAV" && method == "GET" && davRedirect(res.StatusCode) {
		return readDAVRedirect(ctx, client, req, res, p.AllowHTTP)
	}
	if (verb == "GET" || method == "version") && res.StatusCode == 404 {
		return remoteBackup{}, nil
	}
	if res.StatusCode == 409 || res.StatusCode == 412 {
		return remoteBackup{}, errors.New("远程文件已更改，请重试")
	}
	if res.StatusCode/100 != 2 {
		return remoteBackup{}, fmt.Errorf("%s HTTP %d", p.Kind, res.StatusCode)
	}
	if method == "version" {
		tag := res.Header.Get("ETag")
		if !strongTag(tag) {
			return remoteBackup{}, errors.New("同步服务需要提供强ETag")
		}
		return remoteBackup{version: tag}, nil
	}
	if method != "GET" {
		return remoteBackup{}, nil
	}
	tag := res.Header.Get("ETag")
	if !strongTag(tag) {
		return remoteBackup{}, errors.New("同步服务需要提供强ETag")
	}
	b, e := backupBytes(res.Body)
	return remoteBackup{b, tag}, e
}
