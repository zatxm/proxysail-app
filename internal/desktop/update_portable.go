package desktop

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Only replace shipped program files. Never extract user-data or accept paths
// from the archive as destinations, even for a verified release.
func unpackPortableUpdate(path, stage string) error {
	z, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer z.Close()
	required := map[string]bool{
		"ProxySail.exe": true, "proxysail-core.exe": true, "proxysail-tun-worker.exe": true,
		"wintun.dll": true, "wintun-LICENSE.txt": true, "ProxySail-notices.zip": true,
	}
	invalid := errors.New("免安装更新包内容无效")
	remaining := uint64(maxUpdateSize)
	for _, entry := range z.File {
		if entry.Name == "user-data/" && entry.FileInfo().IsDir() {
			continue
		}
		size := entry.UncompressedSize64
		if !required[entry.Name] || !entry.Mode().IsRegular() || size == 0 || size > remaining {
			return invalid
		}
		delete(required, entry.Name)
		remaining -= size
		src, err := entry.Open()
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(filepath.Join(stage, entry.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			src.Close()
			return err
		}
		n, copyErr := io.Copy(dst, io.LimitReader(src, int64(size)+1))
		if err := errors.Join(copyErr, dst.Close(), src.Close()); err != nil {
			return err
		}
		if uint64(n) != size {
			return invalid
		}
	}
	if len(required) != 0 {
		return invalid
	}
	return nil
}
