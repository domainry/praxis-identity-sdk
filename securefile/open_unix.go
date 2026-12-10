//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package securefile

import (
	"os"

	"golang.org/x/sys/unix"
)

func openNoFollow(path string) (*os.File, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), path)
	if file == nil {
		_ = unix.Close(descriptor)
		return nil, errUnsupportedPlatform
	}
	return file, nil
}

func unsafeFilePermissions(mode os.FileMode, private bool) bool {
	forbidden := os.FileMode(0o022)
	if private {
		forbidden = 0o077
	}
	return mode.Perm()&forbidden != 0
}

func unsafeDirectoryPermissions(mode os.FileMode) bool {
	return mode.Perm()&0o022 != 0
}
