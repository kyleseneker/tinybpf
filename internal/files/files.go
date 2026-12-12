// Package files writes files whole: a reader of a file it writes sees the file as it was or as it is written, never
// part of it.
package files

import (
	"errors"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
)

// Write writes data to path, making its directory, by renaming a file it writes beside path over it. A new file's
// mode is 0666 less the umask, as os.Create gives it; a file it replaces keeps its mode.
func Write(path string, data []byte) (retErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := create(filepath.Join(dir, "."+filepath.Base(path)))
	if err != nil {
		return err
	}
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		if err := os.Chmod(tmp.Name(), info.Mode().Perm()); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}

// create creates a new file whose name is prefix and a random suffix, with mode 0666 less the umask, which
// os.CreateTemp, which makes it 0600, does not give.
func create(prefix string) (*os.File, error) {
	for {
		f, err := os.OpenFile(prefix+"."+strconv.FormatUint(rand.Uint64(), 36), //nolint:gosec // a new file, written whole
			os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)
		if !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
}
