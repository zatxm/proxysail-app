// Package appearance shares the theme catalog between settings validation
// and the UI without linking the window toolkit into the network backend.
package appearance

type Preset struct {
	ID, Label                            string
	Background, Surface, Sidebar, Raised uint32
	Text, Muted, Border, InputBorder     uint32
	Accent, AccentText, Ring             uint32
}

// Presets follow SSHSail's order. The two classic themes use toolkit colors.
var Presets = [...]Preset{
	{ID: "light", Label: "经典白"},
	{ID: "dark", Label: "经典黑"},
	{ID: "warm-paper", Label: "暖纸",
		Background: 0xfdf6e3, Surface: 0xf3edda, Sidebar: 0xeee8d5, Raised: 0xdfca88,
		Text: 0x405258, Muted: 0x485957, Border: 0xddd6c1, InputBorder: 0xbcb194,
		Accent: 0x806111, AccentText: 0xfffbed, Ring: 0xb49471,
	},
	{ID: "deep-sea", Label: "深海青",
		Background: 0x002b36, Surface: 0x073641, Sidebar: 0x00212b, Raised: 0x004a5b,
		Text: 0xb7cac9, Muted: 0x9ab9bc, Border: 0x164552, InputBorder: 0x35636d,
		Accent: 0x52c7bc, AccentText: 0x002c34, Ring: 0x36a89d,
	},
	{ID: "quiet-light", Label: "静谧灰",
		Background: 0xf5f5f5, Surface: 0xfcfcfc, Sidebar: 0xeeeeed, Raised: 0xd9e6d0,
		Text: 0x38383e, Muted: 0x585960, Border: 0xd9d9d7, InputBorder: 0xbcbac2,
		Accent: 0x705697, AccentText: 0xfdfaff, Ring: 0x9769dc,
	},
	{ID: "graphite", Label: "石墨灰",
		Background: 0x1f1f1f, Surface: 0x272727, Sidebar: 0x181818, Raised: 0x353638,
		Text: 0xd1d1d1, Muted: 0xafb2b6, Border: 0x38393b, InputBorder: 0x535457,
		Accent: 0x68baff, AccentText: 0x102942, Ring: 0x3989cb,
	},
	{ID: "dream-blue", Label: "梦幻蓝",
		Background: 0xf1f6fc, Surface: 0xfafcff, Sidebar: 0xe4edf8, Raised: 0xcfe3fa,
		Text: 0x263c53, Muted: 0x4a5d75, Border: 0xcddbeb, InputBorder: 0xa6bdd8,
		Accent: 0x105ea9, AccentText: 0xffffff, Ring: 0x4a8bcf,
	},
	{ID: "midnight", Label: "午夜蓝",
		Background: 0x10213a, Surface: 0x192e49, Sidebar: 0x0b192e, Raised: 0x263f62,
		Text: 0xdee9fa, Muted: 0xacbfd9, Border: 0x304460, InputBorder: 0x496489,
		Accent: 0x8cc4ff, AccentText: 0x0d2647, Ring: 0x639be3,
	},
	{ID: "mint", Label: "薄荷绿",
		Background: 0xf0f7f3, Surface: 0xfbfffd, Sidebar: 0xe2efe9, Raised: 0xcce5d9,
		Text: 0x254238, Muted: 0x465f57, Border: 0xcadfd4, InputBorder: 0xa6c7b8,
		Accent: 0x136f59, AccentText: 0xffffff, Ring: 0x33997c,
	},
	{ID: "pine", Label: "松林绿",
		Background: 0x172822, Surface: 0x1f322c, Sidebar: 0x10201b, Raised: 0x2e453c,
		Text: 0xdcece2, Muted: 0xabc4b7, Border: 0x314a41, InputBorder: 0x4f6a60,
		Accent: 0x8ed6b6, AccentText: 0x0d3325, Ring: 0x5eb591,
	},
	{ID: "lavender", Label: "薰衣草",
		Background: 0xf5f3fa, Surface: 0xfcfbfe, Sidebar: 0xebe7f5, Raised: 0xddd6f0,
		Text: 0x39354a, Muted: 0x59556a, Border: 0xdcd6eb, InputBorder: 0xbcb1d4,
		Accent: 0x6e50a3, AccentText: 0xffffff, Ring: 0x9375be,
	},
	{ID: "black-gold", Label: "黑金",
		Background: 0x231e18, Surface: 0x30281e, Sidebar: 0x1c1813, Raised: 0x443727,
		Text: 0xebd6b5, Muted: 0xc9b399, Border: 0x493c2f, InputBorder: 0x685642,
		Accent: 0xe9bb78, AccentText: 0x2f2111, Ring: 0xc19454,
	},
}

func Valid(id string) bool {
	for i := range Presets {
		if Presets[i].ID == id {
			return true
		}
	}
	return false
}
