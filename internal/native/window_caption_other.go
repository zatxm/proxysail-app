//go:build !windows

package native

func clearCaptionIcon() (func(), error) { return nil, nil }
