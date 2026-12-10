package resident

import (
	"fmt"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestExecutablePageRange(t *testing.T) {
	for _, tc := range []struct {
		mapping string
		start   uintptr
		end     uintptr
	}{
		{"00400000-00410000 r-xp 00000000 103:02 44 /a b", 0x400000, 0x410000},
		{"00410000-00420000 r--p 00010000 103:02 44 /a b", 0x410000, 0x420000},
		{"00420000-00430000 rw-p 00020000 103:02 44 /a b", 0, 0},
		{"00420000-00430000 r--p 00020000 103:03 44 /a b", 0, 0},
		{"00420000-00430000 r--p 00020000 103:02 45 /a b", 0, 0},
	} {
		start, end := executablePageRange(tc.mapping, "103:02", "44")
		if start != tc.start || end != tc.end {
			t.Errorf("%s: got %#x-%#x, want %#x-%#x", tc.mapping, start, end, tc.start, tc.end)
		}
	}
}

func TestMappingFileAt(t *testing.T) {
	const line = "7f0000000000-7f0000100000 r-xp 00b98000 fd:05 1234 /data/app/base.apk"
	for _, tc := range []struct {
		line   string
		pc     uint64
		device string
		inode  string
		ok     bool
	}{
		{line, 0x7f0000000010, "fd:05", "1234", true},
		{line, 0x7f0000100000, "", "", false},
		{"7f0000000000-7f0000100000 r-xp 00000000 00:00 0 [anon]", 0x7f0000000010, "", "", false},
	} {
		device, inode, ok := mappingFileAt(tc.line, tc.pc)
		if device != tc.device || inode != tc.inode || ok != tc.ok {
			t.Errorf("%s at %#x: got %s %s %v", tc.line, tc.pc, device, inode, ok)
		}
	}
}

func TestImageFileIsExecutable(t *testing.T) {
	var stat unix.Stat_t
	if err := unix.Stat("/proc/self/exe", &stat); err != nil {
		t.Skip(err)
	}
	device, inode, ok := imageFile()
	want := fmt.Sprintf("%02x:%02x", unix.Major(uint64(stat.Dev)), unix.Minor(uint64(stat.Dev)))
	if !ok || device != want || inode != strconv.FormatUint(stat.Ino, 10) {
		t.Fatalf("image %s %s %v, executable %s %d", device, inode, ok, want, stat.Ino)
	}
}
