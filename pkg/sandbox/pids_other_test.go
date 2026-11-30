//go:build !windows

package sandbox

import "testing"

func TestParseProcStatDead(t *testing.T) {
	if !parseProcStatDead([]byte("7403 (sleep) Z 7400 7403 7400 0 -1 4194304 0 0 0 0 0 0")) {
		t.Fatal("expected zombie ('Z') /proc/stat entry to be reported dead")
	}
	if parseProcStatDead([]byte("7403 (my (proc)) S 7400 7403 7400 0 -1 4194304 0 0 0 0 0 0")) {
		t.Fatal("expected sleeping ('S') /proc/stat entry with nested parens to be reported alive")
	}
}
