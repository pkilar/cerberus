package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/pkilar/cerberus/constants"
)

// Gate states reported by readVsockGateState beyond the words in constants.
const (
	vsockGateAbsent       = "absent"
	vsockGateUnreadable   = "unreadable"
	vsockGateUnrecognized = "unrecognized"
)

// maxVsockGateStatusBytes caps how much of the status file is read. The file
// holds one short word; anything longer is not a status file we wrote.
const maxVsockGateStatusBytes = 256

// readVsockGateState reports the effective mode of cerberus-vsock-watch's LSM
// gate as published in the status file at path: one of the constants.VsockWatchLSM*
// words, or "absent" (no file: vsock-watch not running or not installed),
// "unreadable" (with the error), or "unrecognized" (anything else: a
// non-regular file such as a directory or FIFO, oversized content, wrong case —
// exact words only).
func readVsockGateState(path string) (string, error) {
	// O_NONBLOCK: the file lives in a directory cerberus-vsock-watch's account
	// can write, and opening a FIFO planted there would otherwise block until a
	// writer appears, hanging the API's startup. Only a regular file counts.
	// #nosec G304 G703 -- path is the constants default or an operator-set env var, read-only, size-capped, never echoed as content
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return vsockGateAbsent, nil
		}
		return vsockGateUnreadable, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil {
		return vsockGateUnreadable, err
	} else if !fi.Mode().IsRegular() {
		return vsockGateUnrecognized, nil
	}

	// Read one byte past the cap so oversized content is distinguishable
	// from a file that is exactly at the limit.
	b, err := io.ReadAll(io.LimitReader(f, maxVsockGateStatusBytes+1))
	if err != nil {
		return vsockGateUnreadable, err
	}
	if len(b) > maxVsockGateStatusBytes {
		return vsockGateUnrecognized, nil
	}
	switch word := strings.TrimSpace(string(b)); word {
	case constants.VsockWatchLSMEnforce, constants.VsockWatchLSMMonitor, constants.VsockWatchLSMOff:
		return word, nil
	}
	return vsockGateUnrecognized, nil
}
