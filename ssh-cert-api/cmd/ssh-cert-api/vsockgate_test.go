package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadVsockGateState(t *testing.T) {
	tests := []struct {
		name    string
		content *string // nil: file absent
		dir     bool
		want    string
		wantErr bool
	}{
		{name: "enforce", content: ptr("enforce"), want: "enforce"},
		{name: "enforce newline", content: ptr("enforce\n"), want: "enforce"},
		{name: "padded", content: ptr("  enforce  \n"), want: "enforce"},
		{name: "monitor", content: ptr("monitor\n"), want: "monitor"},
		{name: "off", content: ptr("off\n"), want: "off"},
		{name: "uppercase is not a word", content: ptr("ENFORCE"), want: "unrecognized"},
		{name: "garbage", content: ptr("garbage"), want: "unrecognized"},
		{name: "empty", content: ptr(""), want: "unrecognized"},
		{name: "missing", want: "absent"},
		{name: "directory", dir: true, want: "unrecognized"}, // not a regular file
		{name: "oversized", content: ptr("enforce" + strings.Repeat("x", 1<<16)), want: "unrecognized"},
		{name: "oversized padded", content: ptr("enforce" + strings.Repeat(" ", 1<<16)), want: "unrecognized"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "lsm-status")
			switch {
			case tt.dir:
				if err := os.Mkdir(path, 0o755); err != nil {
					t.Fatal(err)
				}
			case tt.content != nil:
				if err := os.WriteFile(path, []byte(*tt.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := readVsockGateState(path)
			if got != tt.want {
				t.Errorf("state = %q, want %q", got, tt.want)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func ptr(s string) *string { return &s }
