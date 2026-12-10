package desktop

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type releaseRoundTrip func(*http.Request) (*http.Response, error)

func (fn releaseRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestLatestAppRelease(t *testing.T) {
	a := testApp(t)
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		tag     string
		version time.Time
		wantErr bool
	}{
		{
			name:    "tag date takes precedence over release metadata",
			status:  200,
			body:    `{"tag_name":"v26.1207.153656","created_at":"2026-12-07T07:36:57Z","published_at":"2026-12-07T07:37:22Z","html_url":"https://example.invalid"}`,
			tag:     "v26.1207.153656",
			version: time.Date(2026, 12, 7, 7, 36, 56, 0, time.UTC),
		},
		{
			name:    "tag date just after local midnight",
			status:  200,
			body:    `{"tag_name":"v26.1208.000001"}`,
			tag:     "v26.1208.000001",
			version: time.Date(2026, 12, 7, 16, 0, 1, 0, time.UTC),
		},
		{
			name:    "legacy version falls back to release metadata",
			status:  200,
			body:    `{"tag_name":"v1.0.0","created_at":"2026-11-23T02:43:02Z"}`,
			tag:     "v1.0.0",
			version: time.Date(2026, 11, 23, 2, 43, 2, 0, time.UTC),
		},
		{name: "missing", status: 404, body: `{"message":"Not Found"}`},
		{name: "rate limit", status: 403, body: `{"message":"rate limit"}`, wantErr: true},
		{name: "invalid tag", status: 200, body: `{"tag_name":"../settings","created_at":"2026-11-23T02:43:02Z"}`, wantErr: true},
		{name: "missing legacy release date", status: 200, body: `{"tag_name":"v1.0.0"}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.client.Transport = releaseRoundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.String() != appReleaseAPI || req.Header.Get("Authorization") != "" {
					t.Fatalf("unexpected release request: %s %s", req.Method, req.URL)
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			release, err := a.LatestAppRelease(context.Background())
			if (err != nil) != tc.wantErr || release.Tag != tc.tag {
				t.Fatalf("result %+v, error %v", release, err)
			}
			if tc.tag != "" && (release.Page != "https://github.com/zatxm/proxysail-app/releases/tag/"+tc.tag || !release.VersionTime.Equal(tc.version)) {
				t.Fatalf("unexpected release page or version time: %+v", release)
			}
		})
	}
}
