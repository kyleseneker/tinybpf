package loader

import "testing"

func TestTargetPid(t *testing.T) {
	tests := []struct {
		pid     int
		want    int32
		wantErr bool
	}{
		{pid: 0, want: 0},
		{pid: 1216, want: 1216},
		{pid: 1<<31 - 1, want: 1<<31 - 1},
		{pid: 1 << 31, wantErr: true},
		{pid: -1, wantErr: true},
	}
	for _, tt := range tests {
		got, err := targetPid(tt.pid)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("targetPid(%d) = %d, %v; want %d, error %v", tt.pid, got, err, tt.want, tt.wantErr)
		}
	}
}
