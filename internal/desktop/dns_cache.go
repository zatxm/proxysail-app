package desktop

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/miekg/dns"
)

// The core keeps FakeIP assignments separately. Leave those mappings intact.
func (a *App) dnsCachePath() string {
	id := sha256.Sum256([]byte("proxysail"))
	return filepath.Join(filepath.Dir(a.path), "runtime", fmt.Sprintf("dns-cache.%x.dns.jsonl", id[:8]))
}
func (a *App) ClearDNSCache() error {
	a.connectionMu.Lock()
	defer a.connectionMu.Unlock()
	if a.engine.Connected() {
		return errors.New("请先断开连接")
	}
	err := os.Remove(a.dnsCachePath())
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
func (a *App) SavedDNSCache() (string, error) {
	f, err := os.Open(a.dnsCachePath())
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 256<<10)
	var text strings.Builder
	var n int
	now := time.Now()
	for lines.Scan() {
		var item struct {
			Reply []byte
			Until time.Time
		}
		if err = json.Unmarshal(lines.Bytes(), &item); err != nil {
			return "", err
		}
		if !item.Until.After(now) {
			continue
		}
		n++
		if n > 30 {
			continue
		}
		var msg dns.Msg
		if msg.Unpack(item.Reply) == nil && len(msg.Question) > 0 {
			q := msg.Question[0]
			fmt.Fprintf(&text, "%s  %s  %s\n", q.Name, dns.TypeToString[q.Qtype], item.Until.Sub(now).Round(time.Second))
		}
	}
	if n == 0 {
		return "", lines.Err()
	}
	return fmt.Sprintf("%d / %d    TTL\n%s", min(30, n), n, text.String()), lines.Err()
}
