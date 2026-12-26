package desktop

import (
	"bufio"
	"errors"
	"os"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

func (a *App) NetworkLogs(kind string, page int) (traffic.Page, error) {
	return a.networkLogs.Page(kind, page)
}

func (a *App) LogRevision(kind string) uint64       { return a.networkLogs.Revision(kind) }
func (a *App) TrafficStats() (traffic.Stats, error) { return a.networkLogs.Month(time.Now()) }

func (a *App) ExportLogs(dir, kind string) (string, error) {
	if kind != "app" && kind != "proxy" && kind != "dns" {
		return "", errors.New("invalid log kind")
	}
	f, err := os.CreateTemp(dir, "proxysail-"+kind+"-*.jsonl")
	if err != nil {
		return "", err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	if kind == "app" {
		for _, e := range a.GetLogs() {
			if err = enc.Encode(e); err != nil {
				break
			}
		}
	} else {
		err = a.networkLogs.Walk(kind, "", func(e traffic.Entry) error { return enc.Encode(e) })
	}
	if err = errors.Join(err, w.Flush(), f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
