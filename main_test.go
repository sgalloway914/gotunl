package main

import (
	"testing"
	"time"
)

func TestTitleCase(t *testing.T) {
	for in, want := range map[string]string{"": "", "connected": "Connected", "a": "A", "Already": "Already"} {
		if got := titleCase(in); got != want {
			t.Errorf("titleCase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatSince(t *testing.T) {
	if got := formatSince(timeAgo(0)); got == "" {
		t.Error("formatSince returned empty string")
	}
}

func timeAgo(d int) time.Time { return time.Now().Add(-time.Duration(d) * time.Second) }
