package native

import (
	"golang.org/x/sys/windows/registry"
	"os"
)

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

func startsOnLogin() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue("ProxySail")
	return err == nil
}
func setStartsOnLogin(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if !on {
		return k.DeleteValue("ProxySail")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return k.SetStringValue("ProxySail", `"`+exe+`"`)
}
