package main

import (
	"slices"
	"testing"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		s       string
		want    []uint16
		wantErr bool
	}{
		{s: ""},
		{s: "80", want: []uint16{80}},
		{s: "80,443,65535", want: []uint16{80, 443, 65535}},
		{s: "0", wantErr: true},
		{s: "65536", wantErr: true},
		{s: "80,", wantErr: true},
		{s: "http", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			got, err := parsePorts(tt.s)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parsePorts error = %v, want error %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("parsePorts = %v, want %v", got, tt.want)
			}
		})
	}
}
