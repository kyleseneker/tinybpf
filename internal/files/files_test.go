package files

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestWrite(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o022)) // os.Create gives a new file 0644
	tests := []struct {
		name     string
		old      string // the file's contents before; "" for none
		oldMode  fs.FileMode
		path     string // relative to the test's directory
		badDir   bool
		wantErr  bool
		want     string
		wantMode fs.FileMode
	}{
		{name: "a new file, with os.Create's mode", path: "prog.o", want: "new", wantMode: 0o644},
		{name: "a file it replaces, keeping its mode", old: "old", oldMode: 0o600, path: "prog.o", want: "new",
			wantMode: 0o600},
		{name: "into a new directory", path: "a/b/prog.o", want: "new", wantMode: 0o644},
		{name: "a directory it cannot make", path: "prog.o", badDir: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.badDir {
				dir = testutil.BadPath("dir")
			}
			path := filepath.Join(dir, tt.path)
			if tt.old != "" {
				if err := os.WriteFile(path, []byte(tt.old), tt.oldMode); err != nil {
					t.Fatal(err)
				}
			}
			reader, _ := os.Open(path) // nil without an old file
			defer reader.Close()
			err := Write(path, []byte("new"))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Write error = %v, want error %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tt.want {
				t.Fatalf("file = %q, %v; want %q", got, err, tt.want)
			}
			if got, err := io.ReadAll(reader); reader != nil && (err != nil || string(got) != tt.old) {
				t.Errorf("a reader of the file it replaced reads %q, %v; want %q", got, err, tt.old)
			}
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != tt.wantMode {
				t.Errorf("mode = %v, %v; want %v", info.Mode().Perm(), err, tt.wantMode)
			}
			if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*")); len(left) != 0 {
				t.Errorf("temporary files %q left beside the file", left)
			}
		})
	}
}
