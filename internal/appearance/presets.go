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
	{ID: "dream-blue", Label: "梦幻蓝",
		Background: 0xf0f6ff, Surface: 0xffffff, Sidebar: 0xe1edff, Raised: 0xd3e6ff,
		Text: 0x152c52, Muted: 0x465e83, Border: 0xc5d8f3, InputBorder: 0xaac6eb,
		Accent: 0x1e5ed2, AccentText: 0xffffff, Ring: 0x5a97f1,
	},
	{ID: "mint", Label: "薄荷绿",
		Background: 0xeff8f4, Surface: 0xfbfffd, Sidebar: 0xd9efe6, Raised: 0xc9e9dc,
		Text: 0x163e35, Muted: 0x476c62, Border: 0xbadcd0, InputBorder: 0x95c8b7,
		Accent: 0x08755e, AccentText: 0xffffff, Ring: 0x2a9f81,
	},
	{ID: "apricot", Label: "暖杏",
		Background: 0xfff6ea, Surface: 0xfffcf7, Sidebar: 0xf9e6d1, Raised: 0xf5d9bc,
		Text: 0x4b3125, Muted: 0x805e48, Border: 0xead2b9, InputBorder: 0xd6b391,
		Accent: 0xa24916, AccentText: 0xffffff, Ring: 0xce7838,
	},
	{ID: "sakura", Label: "樱花粉",
		Background: 0xfff2f6, Surface: 0xfffbfd, Sidebar: 0xfbe0ea, Raised: 0xf7d1e1,
		Text: 0x53243e, Muted: 0x86536a, Border: 0xedc6d6, InputBorder: 0xdca3bc,
		Accent: 0xab345f, AccentText: 0xffffff, Ring: 0xd46091,
	},
	{ID: "midnight", Label: "午夜蓝",
		Background: 0x101b2e, Surface: 0x192940, Sidebar: 0x0b1424, Raised: 0x243955,
		Text: 0xe1efff, Muted: 0xa1b9d5, Border: 0x304663, InputBorder: 0x466487,
		Accent: 0x79caff, AccentText: 0x08233a, Ring: 0x54aaf7,
	},
	{ID: "twilight", Label: "暮光紫",
		Background: 0x201a2e, Surface: 0x2c243d, Sidebar: 0x181322, Raised: 0x403352,
		Text: 0xf2eaff, Muted: 0xc3b2d7, Border: 0x4a3d60, InputBorder: 0x68537e,
		Accent: 0xcfadff, AccentText: 0x2a153d, Ring: 0xb08fe8,
	},
	{ID: "pine", Label: "松林绿",
		Background: 0x0e221e, Surface: 0x17302b, Sidebar: 0x0a1917, Raised: 0x24453d,
		Text: 0xe0f7ed, Muted: 0xa4c9bc, Border: 0x31554b, InputBorder: 0x47796a,
		Accent: 0x79dab1, AccentText: 0x09281e, Ring: 0x56b895,
	},
	{ID: "black-gold", Label: "黑金",
		Background: 0x1b1916, Surface: 0x28251f, Sidebar: 0x13120f, Raised: 0x403729,
		Text: 0xf9efda, Muted: 0xcab995, Border: 0x53462e, InputBorder: 0x796039,
		Accent: 0xeec478, AccentText: 0x302008, Ring: 0xd8a34d,
	},
	{ID: "glacier", Label: "冰川青",
		Background: 0xeaf9fc, Surface: 0xf9feff, Sidebar: 0xd2f0f6, Raised: 0xbce5ef,
		Text: 0x103e4a, Muted: 0x376573, Border: 0xb0dbe5, InputBorder: 0x81bdcf,
		Accent: 0x006e86, AccentText: 0xffffff, Ring: 0x1495af,
	},
	{ID: "deep-sea", Label: "深海青",
		Background: 0x07252e, Surface: 0x103640, Sidebar: 0x051c24, Raised: 0x154956,
		Text: 0xd6f9ff, Muted: 0x96c9d3, Border: 0x245766, InputBorder: 0x397989,
		Accent: 0x53dce9, AccentText: 0x032930, Ring: 0x27bbcd,
	},
	{ID: "lavender", Label: "薰衣草",
		Background: 0xf4f1ff, Surface: 0xfdfbff, Sidebar: 0xe8e1fc, Raised: 0xdad0f9,
		Text: 0x352760, Muted: 0x625189, Border: 0xd4c8f0, InputBorder: 0xb9a5e0,
		Accent: 0x6743b9, AccentText: 0xffffff, Ring: 0x9771e3,
	},
	{ID: "indigo", Label: "星夜靛",
		Background: 0x161934, Surface: 0x21274b, Sidebar: 0x0e112a, Raised: 0x323a68,
		Text: 0xe6eaff, Muted: 0xadb7eb, Border: 0x3c467a, InputBorder: 0x5966a4,
		Accent: 0xa6adff, AccentText: 0x151a45, Ring: 0x8894ff,
	},
	{ID: "lime", Label: "青柠",
		Background: 0xf5fae7, Surface: 0xfdfff8, Sidebar: 0xe5f1c6, Raised: 0xd5e9a7,
		Text: 0x32451a, Muted: 0x536831, Border: 0xcaddab, InputBorder: 0xa2bf70,
		Accent: 0x4d710c, AccentText: 0xffffff, Ring: 0x7ea82e,
	},
	{ID: "olive", Label: "橄榄绿",
		Background: 0x202418, Surface: 0x2c3220, Sidebar: 0x161b10, Raised: 0x404b2b,
		Text: 0xf0f5d9, Muted: 0xbdcb9b, Border: 0x4a5832, InputBorder: 0x6a7947,
		Accent: 0xc6df7a, AccentText: 0x213007, Ring: 0x9dbc56,
	},
	{ID: "coral", Label: "珊瑚红",
		Background: 0xfff1ee, Surface: 0xfffbfa, Sidebar: 0xffdfd8, Raised: 0xffcac1,
		Text: 0x5c2823, Muted: 0x854b45, Border: 0xefc2bb, InputBorder: 0xdb9c94,
		Accent: 0xb23b31, AccentText: 0xffffff, Ring: 0xe26a59,
	},
	{ID: "burgundy", Label: "酒红",
		Background: 0x2b141d, Surface: 0x401e2b, Sidebar: 0x200e17, Raised: 0x592c3c,
		Text: 0xffe8ed, Muted: 0xe2adbd, Border: 0x663548, InputBorder: 0x905165,
		Accent: 0xff98ab, AccentText: 0x410e20, Ring: 0xf27495,
	},
	{ID: "silver", Label: "银灰",
		Background: 0xf1f4f6, Surface: 0xfdfefe, Sidebar: 0xe2e7eb, Raised: 0xd4dde3,
		Text: 0x26343d, Muted: 0x50606d, Border: 0xc9d2d9, InputBorder: 0xaab8c3,
		Accent: 0x435f72, AccentText: 0xffffff, Ring: 0x688699,
	},
	{ID: "graphite", Label: "石墨灰",
		Background: 0x202428, Surface: 0x2a3035, Sidebar: 0x171a1e, Raised: 0x3a444c,
		Text: 0xe9eff3, Muted: 0xb2bec7, Border: 0x444f59, InputBorder: 0x647482,
		Accent: 0xc0d4e1, AccentText: 0x1b2832, Ring: 0x92acbf,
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
