package loader

import "testing"

func TestOpString(t *testing.T) {
	tests := []struct {
		op   Op
		want string
	}{
		{op: Read, want: "read"},
		{op: Write, want: "write"},
		{op: Open, want: "open"},
		{op: Fsync, want: "fsync"},
		{op: Getattr, want: "getattr"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.op.String(); got != tt.want {
				t.Errorf("Op(%d).String() = %q, want %q", tt.op, got, tt.want)
			}
		})
	}
}

func TestTargetPid(t *testing.T) {
	tests := []struct {
		name    string
		pid     int
		want    int32
		wantErr bool
	}{
		{name: "all", pid: 0, want: 0},
		{name: "one", pid: 1216, want: 1216},
		{name: "the largest", pid: 1<<31 - 1, want: 1<<31 - 1},
		{name: "negative", pid: -1, wantErr: true},
		{name: "too large", pid: 1 << 31, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := targetPid(tt.pid)
			if (err != nil) != tt.wantErr {
				t.Fatalf("targetPid(%d) error = %v, wantErr %v", tt.pid, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("targetPid(%d) = %d, want %d", tt.pid, got, tt.want)
			}
		})
	}
}
