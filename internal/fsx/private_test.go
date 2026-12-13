package fsx

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A clone made with cp -c shares every block, so deleting either copy frees almost nothing.
func TestPrivateSizeSeesClones(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	data := make([]byte, 8<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	if err := os.WriteFile(a, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/cp", "-c", a, b).CombinedOutput(); err != nil {
		t.Skipf("cp -c not supported here: %s", out)
	}
	if err := os.WriteFile(c, data, 0o644); err != nil {
		t.Fatal(err)
	}
	pa, ok := PrivateSize(a)
	if !ok {
		t.Skip("volume does not report private size")
	}
	pc, _ := PrivateSize(c)
	if pa > 1<<20 {
		t.Errorf("a clone pair: private size of a = %d, want about 0", pa)
	}
	if pc < 7<<20 {
		t.Errorf("an independent copy: private size = %d, want about 8 MB", pc)
	}
	u := Measure(dir)
	if u.Cloned < 15<<20 {
		t.Errorf("Measure.Cloned = %d, want about 16 MB shared between a and b", u.Cloned)
	}
	if u.Freeable > 10<<20 || u.Freeable < 7<<20 {
		t.Errorf("Measure.Freeable = %d, want about 8 MB (only c frees space)", u.Freeable)
	}
}

func TestMeasureWithChildrenMatchesMeasure(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{"a/1.bin", "a/sub/2.bin", "b/3.bin", "top.bin"} {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, 4096), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, kids := MeasureWithChildren(dir, 5*time.Second)
	want := Measure(dir)
	if root.Files != want.Files || root.Bytes != want.Bytes {
		t.Fatalf("root mismatch: got %+v, want %+v", root, want)
	}
	for _, k := range []string{"a", "b", "top.bin"} {
		w := Measure(filepath.Join(dir, k))
		g := kids[k]
		if g.Files != w.Files || g.Bytes != w.Bytes {
			t.Errorf("child %s mismatch: got %+v, want %+v", k, g, w)
		}
	}
}

func TestMeasureOlderWithin(t *testing.T) {
	dir := t.TempDir()
	oldFile := filepath.Join(dir, "old.bin")
	newFile := filepath.Join(dir, "new.bin")
	linkFile := filepath.Join(dir, "old-link.bin")
	if err := os.WriteFile(oldFile, make([]byte, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, make([]byte, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(oldFile, linkFile); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-30 * 24 * time.Hour)
	_ = os.Chtimes(oldFile, past, past)
	u := MeasureOlderWithin(dir, time.Now().Add(-7*24*time.Hour), 5*time.Second)
	wantOne := Measure(oldFile)
	if u.Files != 2 || u.Bytes != wantOne.Bytes || u.Shared != wantOne.Bytes {
		t.Fatalf("want hard-link dedup (%d bytes, %d shared, 2 files), got %+v", wantOne.Bytes, wantOne.Bytes, u)
	}
}

func TestStatFS(t *testing.T) {
	total, used, avail, ok := StatFS(t.TempDir())
	if !ok || total <= 0 || avail < 0 || used < 0 {
		t.Fatalf("StatFS failed: total=%d used=%d avail=%d ok=%v", total, used, avail, ok)
	}
}
