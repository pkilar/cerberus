package vsockwatch

import (
	"log/slog"
	"os"
	"path/filepath"
)

// WriteLSMStatus publishes the LSM gate's effective mode (one of the
// constants.VsockWatchLSM* words) to path as word+"\n", so cerberus-api can
// read it and warn while the gate is not enforcing. An empty path disables
// publishing.
//
// The file is advisory: the swap is atomic (temp file in the same directory,
// then rename) so a reader never sees a partial word, and any failure is
// logged and swallowed -- losing the status file must never take down the
// detector.
func WriteLSMStatus(path, word string) {
	if path == "" {
		return
	}
	if err := writeLSMStatus(path, word); err != nil {
		slog.Warn("vsockwatch.lsm.status_write_failed", "path", path, "error", err)
	}
}

func writeLSMStatus(path, word string) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.WriteString(word + "\n"); err != nil {
		return err
	}
	// CreateTemp makes the file 0600; cerberus-api runs as a different user.
	if err = tmp.Chmod(0o644); err != nil { // #nosec G302 -- nothing secret, readable by cerberus-api
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
