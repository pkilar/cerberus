package ebpf

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestResolveAPISliceCgroup_ResolvesImmediatelyWhenSliceExists(t *testing.T) {
	dir := t.TempDir()
	sliceDir := dir + "/cerberusapi.slice"
	if err := os.Mkdir(sliceDir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	cg, level, err := resolveAPISliceCgroup(context.Background(), dir, "cerberusapi.slice")
	if err != nil {
		t.Fatalf("resolveAPISliceCgroup: %v", err)
	}
	if level != 1 {
		t.Errorf("level = %d, want 1", level)
	}
	if cg == 0 {
		t.Error("cg = 0, want a nonzero inode")
	}
}

func TestResolveAPISliceCgroup_RetriesUntilSliceAppears(t *testing.T) {
	restoreAttempts, restoreInterval := apiSliceResolveAttempts, apiSliceResolveInterval
	apiSliceResolveAttempts, apiSliceResolveInterval = 20, 5*time.Millisecond
	defer func() { apiSliceResolveAttempts, apiSliceResolveInterval = restoreAttempts, restoreInterval }()

	dir := t.TempDir()
	sliceDir := dir + "/cerberusapi.slice"

	done := make(chan struct{})
	go func() {
		time.Sleep(30 * time.Millisecond) // simulate the slice appearing shortly after boot ordering
		_ = os.Mkdir(sliceDir, 0o755)
		close(done)
	}()
	defer func() { <-done }()

	cg, _, err := resolveAPISliceCgroup(context.Background(), dir, "cerberusapi.slice")
	if err != nil {
		t.Fatalf("resolveAPISliceCgroup: %v", err)
	}
	if cg == 0 {
		t.Error("cg = 0, want a nonzero inode")
	}
}

func TestResolveAPISliceCgroup_GivesUpIfSliceNeverAppears(t *testing.T) {
	restoreAttempts, restoreInterval := apiSliceResolveAttempts, apiSliceResolveInterval
	apiSliceResolveAttempts, apiSliceResolveInterval = 3, 1*time.Millisecond
	defer func() { apiSliceResolveAttempts, apiSliceResolveInterval = restoreAttempts, restoreInterval }()

	dir := t.TempDir() // slice directory deliberately never created

	if _, _, err := resolveAPISliceCgroup(context.Background(), dir, "cerberusapi.slice"); err == nil {
		t.Fatal("resolveAPISliceCgroup: err = nil, want an error after exhausting retries")
	}
}

// TestResolveAPISliceOnce_SingleAttemptAndNewIDAfterRecreate: the poll loop's
// resolver makes one attempt and never waits, and resolves again (same level)
// after the slice directory is removed and recreated.
func TestResolveAPISliceOnce_SingleAttemptAndNewIDAfterRecreate(t *testing.T) {
	dir := t.TempDir()
	sliceDir := dir + "/cerberusapi.slice"

	start := time.Now()
	if _, _, err := resolveAPISliceOnce(dir, "cerberusapi.slice"); err == nil {
		t.Fatal("resolveAPISliceOnce: err = nil for a missing slice directory")
	}
	if took := time.Since(start); took > apiSliceResolveInterval/2 {
		t.Errorf("resolveAPISliceOnce took %v for a missing slice, want no retry wait", took)
	}

	if err := os.Mkdir(sliceDir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	first, level, err := resolveAPISliceOnce(dir, "cerberusapi.slice")
	if err != nil || first == 0 || level != 1 {
		t.Fatalf("resolveAPISliceOnce = (%d, %d, %v), want a nonzero id at level 1", first, level, err)
	}
	// The filesystem may reuse the inode, so only that the recreated slice
	// resolves again at the same level is asserted, not that the id differs.
	if err := os.Remove(sliceDir); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := os.Mkdir(sliceDir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	second, level2, err := resolveAPISliceOnce(dir, "cerberusapi.slice")
	if err != nil || second == 0 || level2 != level {
		t.Fatalf("after recreate: (%d, %d, %v), want a nonzero id at level %d", second, level2, err, level)
	}
}
