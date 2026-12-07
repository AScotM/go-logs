package main

import (
	"strings"
	"testing"
	"time"
)

func TestRetention(t *testing.T) {
	a := &SyslogAnalyzer{Config: Config{MaxMemoryEntries: 2}, Store: NewLogStore()}
	for _, n := range []int64{3, 1, 4, 2} {
		a.retain(&LogEntry{Timestamp: time.Unix(n, 0), Message: "\x1b[31mtest", Service: "test"})
	}
	a.reindex()
	if len(a.Store.Entries) != 2 || a.Store.Entries[0].Timestamp.Unix() != 3 || !a.Store.Stats.Truncated {
		t.Fatal("retention")
	}
	if strings.Contains(a.Store.Entries[0].Message, "\x1b") {
		t.Fatal("escape")
	}
}
func TestTimestamp(t *testing.T) {
	p := NewLogParser(2026, false, false)
	v, e := p.parseISOTimestamp("2026-12-07T10:00:00.123456789Z")
	if e != nil || v.Nanosecond() != 123456789 {
		t.Fatal(v, e)
	}
}
func TestSeverity(t *testing.T) {
	l := LevelInfo
	e := LogEntry{Level: &l, Message: "error"}
	if e.IsError() {
		t.Fatal("explicit severity")
	}
	e.Level = nil
	e.Message = "errorless"
	if e.IsError() {
		t.Fatal("substring")
	}
}
