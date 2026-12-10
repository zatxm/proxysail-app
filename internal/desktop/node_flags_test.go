package desktop

import (
	"testing"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestSaveNodeFillsMissingFlagDuringRuleUpdate(t *testing.T) {
	a := testApp(t)
	// An update can hold this lock for the duration of a download.
	a.ruleUpdateMu.Lock()
	defer a.ruleUpdateMu.Unlock()
	node := profile.Node{Name: "test", Server: "8.8.8.8", Port: 443, Method: "aes-256-gcm", Password: "fixture"}
	if err := a.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	config, err := profile.Load(a.path)
	if err != nil || len(config.Nodes) != 1 || config.Nodes[0].Flag != "🇺🇸" {
		t.Fatalf("new flag was not persisted: %v", err)
	}
	// Restore the shape of a previously saved node with no flag field.
	config.Nodes[0].Flag = ""
	a.config = config
	if err := profile.Save(a.path, config); err != nil {
		t.Fatal(err)
	}
	node = a.GetState().Config.Nodes[0]
	node.Name = "edited"
	if err := a.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	config, err = profile.Load(a.path)
	if err != nil || config.Nodes[0].Flag != "🇺🇸" || config.Nodes[0].Name != "edited" {
		t.Fatalf("editing a node did not persist its missing flag: %v", err)
	}
}
