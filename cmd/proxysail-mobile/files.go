//go:build (android || ios) && cgo

package main

/*
#include <stdlib.h>
int lbPickFile(int photo);
int lbSaveFile(const char *path);
char *lbSecret(const char *ref, const char *value);
*/
import "C"

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"unsafe"
)

// Only ASCII crosses JNI. A nil value reads, an empty value deletes.
func mobileSecret(ref string, value *string) (string, error) {
	if _, err := hex.DecodeString(ref); err != nil || len(ref) != 32 {
		return "", errors.New("无效的凭据引用")
	}
	key := C.CString(ref)
	defer C.free(unsafe.Pointer(key))
	var data *C.char
	if value != nil {
		data = C.CString(base64.StdEncoding.EncodeToString([]byte(*value)))
		defer C.free(unsafe.Pointer(data))
	}
	result := C.lbSecret(key, data)
	if result == nil {
		return "", errors.New("无法访问系统安全存储")
	}
	defer C.free(unsafe.Pointer(result))
	raw, err := base64.StdEncoding.DecodeString(C.GoString(result))
	return string(raw), err
}

var fileDialog struct {
	sync.Mutex
	reply chan string
}

//export ProxySailFileResult
func ProxySailFileResult(path *C.char) {
	fileDialog.Lock()
	defer fileDialog.Unlock()
	if fileDialog.reply != nil {
		select {
		case fileDialog.reply <- C.GoString(path):
		default:
		}
	}
}

func mobileFile(path string, photo bool) (string, error) {
	reply := make(chan string, 1)
	fileDialog.Lock()
	if fileDialog.reply != nil {
		fileDialog.Unlock()
		return "", errors.New("已有文件选择器打开")
	}
	fileDialog.reply = reply
	fileDialog.Unlock()
	defer func() {
		fileDialog.Lock()
		fileDialog.reply = nil
		fileDialog.Unlock()
	}()
	if path == "" {
		var imageOnly C.int
		if photo {
			imageOnly = 1
		}
		if C.lbPickFile(imageOnly) == 0 {
			return "", errors.New("无法打开文件选择器")
		}
	} else {
		name := C.CString(path)
		ok := C.lbSaveFile(name)
		C.free(unsafe.Pointer(name))
		if ok == 0 {
			return "", errors.New("无法打开文件选择器")
		}
	}
	result := <-reply
	if result == "-" {
		return "", errors.New("无法读取或保存所选文件")
	}
	return result, nil
}
