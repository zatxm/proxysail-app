package traffic

import (
	"bufio"
	"cmp"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

// Read each file up to its observed length. A slow export must not hold the writer lock.
func (s *Store) Walk(kind, month string, visit func(Entry) error) error {
	if kind != "dns" && kind != "proxy" {
		return errors.New("invalid log kind")
	}
	if month != "" {
		if _, err := time.Parse("2006-01", month); err != nil {
			return err
		}
	}
	files, err := os.ReadDir(s.dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, d := range files {
		name := d.Name()
		if !d.Type().IsRegular() || !strings.HasPrefix(name, kind+"-"+month) || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		stat, err := f.Stat()
		if err == nil {
			scan := bufio.NewScanner(io.LimitReader(f, stat.Size()))
			scan.Buffer(nil, 2<<20)
			for scan.Scan() {
				var e Entry
				if err = json.Unmarshal(scan.Bytes(), &e); err != nil {
					break
				}
				if e.Kind == kind && strings.HasPrefix(e.Time, month) {
					if err = visit(e); err != nil {
						break
					}
				}
			}
			if err == nil {
				err = scan.Err()
			}
		}
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

type Totals struct{ Upload, Download int64 }
type Stats struct {
	Totals
	Days, Domains, Processes, Rules, Nodes map[string]Totals
}

func (s *Store) Month(now time.Time) (Stats, error) {
	st := Stats{Days: map[string]Totals{}, Domains: map[string]Totals{}, Processes: map[string]Totals{}, Rules: map[string]Totals{}, Nodes: map[string]Totals{}}
	err := s.Walk("proxy", now.Format("2006-01"), func(e Entry) error {
		if len(e.Time) < 10 || e.Download == 0 && e.Upload == 0 {
			return nil
		}
		st.Upload += e.Upload
		st.Download += e.Download
		add := func(m map[string]Totals, k string) {
			if k == "" {
				return
			}
			if _, ok := m[k]; !ok && len(m) >= 1024 {
				k = ""
			}
			n := m[k]
			n.Download += e.Download
			n.Upload += e.Upload
			m[k] = n
		}
		domain := e.Domain
		if domain == "" {
			if host, _, err := net.SplitHostPort(e.URL); err == nil {
				domain = host
			} else if u, err := url.Parse(e.URL); err == nil {
				domain = u.Hostname()
			}
		}
		add(st.Days, e.Time[:10])
		add(st.Domains, domain)
		add(st.Processes, e.Process)
		add(st.Rules, e.Rule)
		add(st.Nodes, cmp.Or(e.Node, e.Outbound, e.Policy))
		return nil
	})
	return st, err
}
