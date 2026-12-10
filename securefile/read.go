package securefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type Policy struct {
	Label      string
	Maximum    int64
	Private    bool
	AllowEmpty bool
}

func Read(path string, policy Policy) ([]byte, error) {
	label := strings.TrimSpace(policy.Label)
	if label == "" {
		label = "secure file"
	}
	path = strings.TrimSpace(path)
	if path == "" || policy.Maximum < 1 {
		return nil, fmt.Errorf("%s configuration is invalid", label)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%s path is invalid", label)
	}
	initial, err := os.Lstat(absolute)
	if err != nil {
		return nil, fmt.Errorf("%s is unavailable", label)
	}
	if !safeFileInformation(initial, policy) {
		return nil, fmt.Errorf("%s has unsafe type, permissions, or size", label)
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return nil, fmt.Errorf("%s path is invalid", label)
	}
	parent, err := os.Lstat(filepath.Dir(canonical))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || unsafeDirectoryPermissions(parent.Mode()) {
		return nil, fmt.Errorf("%s parent directory is unsafe", label)
	}
	file, err := openNoFollow(canonical)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be opened safely", label)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(initial, opened) || !safeFileInformation(opened, policy) {
		return nil, fmt.Errorf("%s changed while opening", label)
	}
	content, err := io.ReadAll(io.LimitReader(file, policy.Maximum+1))
	if err != nil || int64(len(content)) > policy.Maximum || !policy.AllowEmpty && len(content) == 0 {
		clear(content)
		return nil, fmt.Errorf("%s content is invalid", label)
	}
	finished, err := file.Stat()
	if err != nil || !os.SameFile(opened, finished) || opened.Size() != finished.Size() || !safeFileInformation(finished, policy) {
		clear(content)
		return nil, fmt.Errorf("%s changed while reading", label)
	}
	return content, nil
}

func safeFileInformation(information os.FileInfo, policy Policy) bool {
	if information == nil || !information.Mode().IsRegular() || information.Mode()&os.ModeSymlink != 0 ||
		unsafeFilePermissions(information.Mode(), policy.Private) || information.Size() < 0 || information.Size() > policy.Maximum {
		return false
	}
	return policy.AllowEmpty || information.Size() > 0
}

var errUnsupportedPlatform = errors.New("secure no-follow open is unsupported on this platform")
