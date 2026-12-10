// Package icons provides ProxySail's application icon for native windows.
package icons

import _ "embed"

//go:embed icons/256x256/proxysail.png
var PNG []byte

//go:embed icons/32x32/proxysail.png
var TrayPNG []byte

//go:embed icons/64x64/proxysail.png
var WindowPNG []byte

//go:embed icons/16x16/proxysail.png
var MenuPNG []byte
