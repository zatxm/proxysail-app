package resident

import (
	"bufio"
	"os"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ReleaseExecutablePages discards clean mappings of this program's image after
// initialization. The image is the executable on desktops and the shared
// library inside the APK on Android. The kernel faults pages back in as the
// process needs them.
func ReleaseExecutablePages() {
	device, inode, ok := imageFile()
	if !ok {
		return
	}
	maps, err := os.Open("/proc/self/smaps")
	if err != nil {
		return
	}
	defer maps.Close()
	scanner := bufio.NewScanner(maps)
	var start, end uintptr
	for scanner.Scan() {
		line := scanner.Text()
		if start != 0 {
			value, ok := strings.CutPrefix(line, "Anonymous:")
			if !ok {
				continue
			}
			// A read-only VMA can still contain private relocations.
			if strings.TrimSpace(value) == "0 kB" {
				_, _, errno := unix.Syscall(unix.SYS_MADVISE, start, end-start, unix.MADV_RANDOM)
				if errno == 0 {
					_, _, _ = unix.Syscall(unix.SYS_MADVISE, start, end-start, unix.MADV_DONTNEED)
				}
			}
			start, end = 0, 0
		} else {
			start, end = executablePageRange(line, device, inode)
		}
	}
}

// imageFile identifies the file mapped at this function's code, so a library
// loaded by another program (Android's app_process) is found as well.
func imageFile() (device, inode string, ok bool) {
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		return "", "", false
	}
	defer maps.Close()
	pc := uint64(reflect.ValueOf(imageFile).Pointer())
	scanner := bufio.NewScanner(maps)
	for scanner.Scan() {
		if device, inode, ok = mappingFileAt(scanner.Text(), pc); ok {
			return device, inode, true
		}
	}
	return "", "", false
}

func mappingFileAt(line string, pc uint64) (string, string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[4] == "0" {
		return "", "", false
	}
	first, last, _ := strings.Cut(fields[0], "-")
	start, err1 := strconv.ParseUint(first, 16, 64)
	end, err2 := strconv.ParseUint(last, 16, 64)
	if err1 != nil || err2 != nil || pc < start || pc >= end {
		return "", "", false
	}
	return fields[3], fields[4], true
}

func executablePageRange(line, device, inode string) (uintptr, uintptr) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[3] != device || fields[4] != inode ||
		(fields[1] != "r-xp" && fields[1] != "r--p") {
		return 0, 0
	}
	first, last, _ := strings.Cut(fields[0], "-")
	start, _ := strconv.ParseUint(first, 16, strconv.IntSize)
	end, _ := strconv.ParseUint(last, 16, strconv.IntSize)
	if end <= start {
		return 0, 0
	}
	return uintptr(start), uintptr(end)
}
