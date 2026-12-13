package state

import (
	"sync"
	"testing"
	"time"

	"github.com/RO-29/spaceaudit/internal/model"
)

func TestStateConcurrentFlock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	r := model.Report{
		Tool:        "spaceaudit",
		Version:     "test",
		GeneratedAt: time.Now(),
		Home:        home,
		Volume:      model.Volume{Total: 100, Used: 60, Available: 40},
		Findings:    []model.Finding{{ID: "f1", Title: "test", Bytes: 1024, Safety: model.Safe}},
	}
	if err := Save(r); err != nil {
		t.Fatalf("initial Save: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if err := Save(r); err != nil {
					t.Errorf("Save: %v", err)
				}
				if _, err := AppendHistory(r); err != nil {
					t.Errorf("AppendHistory: %v", err)
				}
				got, err := Load(LastPath())
				if err != nil {
					t.Errorf("Load: %v", err)
				} else if got.Tool != "spaceaudit" {
					t.Errorf("corrupt report: %+v", got)
				}
				_ = LoadHistory(50)
			}
		}()
	}
	wg.Wait()
	hist := LoadHistory(200)
	if len(hist) != 60 {
		t.Fatalf("want 60 history rows, got %d", len(hist))
	}
}
