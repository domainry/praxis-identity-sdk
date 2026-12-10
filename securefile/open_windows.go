//go:build windows

package securefile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openNoFollow(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), filepath.Base(path))
	if file == nil {
		_ = windows.CloseHandle(handle)
		return nil, errUnsupportedPlatform
	}
	return file, nil
}

func unsafeFilePermissions(os.FileMode, bool) bool { return false }

func unsafeDirectoryPermissions(os.FileMode) bool { return false }
