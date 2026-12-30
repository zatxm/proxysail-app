package profile

import (
	"errors"
	"fmt"
	"strings"
)

// ImportReport belongs to one import or refresh, never to shared application state.
type ImportReport struct {
	Skipped      int
	Issues       []string
	RulesSkipped bool
	removed      map[string]bool
}

const maxImportIssues = 10

func (r *ImportReport) exclude(name string) {
	if name == "" {
		return
	}
	if r.removed == nil {
		r.removed = make(map[string]bool)
	}
	r.removed[name] = true
}

func (r *ImportReport) Skip(err error) {
	r.Skipped++
	if len(r.Issues) >= maxImportIssues {
		return
	}
	msg := err.Error()
	if i := strings.Index(msg, "://"); i >= 0 {
		msg = msg[:i] + "…"
	}
	if len(msg) > 160 {
		s := []rune(msg)
		if len(s) > 160 {
			msg = string(s[:160]) + "…"
		}
	}
	r.Issues = append(r.Issues, msg)
}

func (r *ImportReport) Merge(prefix string, other ImportReport) {
	r.Skipped += other.Skipped
	r.RulesSkipped = r.RulesSkipped || other.RulesSkipped
	for _, issue := range other.Issues {
		if len(r.Issues) >= maxImportIssues {
			break
		}
		r.Issues = append(r.Issues, prefix+issue)
	}
}

func (r ImportReport) Summary() string {
	if r.Skipped == 0 {
		if r.RulesSkipped {
			return "策略组超过成员数量上限，未应用新分流规则。"
		}
		return ""
	}
	msg := fmt.Sprintf("已跳过 %d 项。\n%s", r.Skipped, strings.Join(r.Issues, "\n"))
	if extra := r.Skipped - len(r.Issues); extra > 0 {
		msg += fmt.Sprintf("\n另有 %d 项未显示。", extra)
	}
	if r.RulesSkipped {
		msg += "\n部分策略引用了不可用的节点，未应用新分流规则。"
	}
	return msg
}

func (r ImportReport) NoNodes() error {
	if r.Skipped != 0 {
		return errors.New("没有可导入的节点。\n" + r.Summary())
	}
	return errors.New("没有找到可导入节点")
}
