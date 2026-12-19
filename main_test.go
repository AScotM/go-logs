package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func fixture() *SyslogAnalyzer {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.Local)
	return &SyslogAnalyzer{
		Now: now, Config: DefaultConfig(), Parser: NewLogParser(2026, false, false), Store: NewLogStore(),
	}
}

func readSample(t *testing.T, a *SyslogAnalyzer, lines string) {
	t.Helper()
	if err := a.scan(strings.NewReader(lines), "stdin", a.Now); err != nil {
		t.Fatal(err)
	}
	a.reindex()
}

func TestMixedFormats(t *testing.T) {
	a := fixture()
	lines := []string{
		"<11>Dec 19 10:00:00 host app[45]: issue",
		"Dec 19 10:01:00 host sshd: failure",
		"2026-12-19T10:02:00.123456789Z host api: [info] error",
		"<14>1 2026-12-19T10:03:00Z host worker 33 ID - error",
		fmt.Sprintf("{\"MESSAGE\":\"bad\",\"PRIORITY\":\"3\",\"__REALTIME_TIMESTAMP\":\"%d\"}", a.Now.UnixMicro()),
		fmt.Sprintf("{\"MESSAGE\":[65,66],\"PRIORITY\":6,\"__REALTIME_TIMESTAMP\":%d}", a.Now.UnixMicro()),
	}
	readSample(t, a, strings.Join(lines, "\n"))
	if a.Scan.Matched != 6 || a.Store.Stats.ErrorCount != 3 {
		t.Fatalf("%+v %+v", a.Scan, a.Store.Stats)
	}
	if a.Store.Stats.LevelCounts[LevelInfo] != 3 {
		t.Fatal(a.Store.Stats.LevelCounts)
	}
}

func TestAccounting(t *testing.T) {
	a := fixture()
	readSample(t, a, "\ninvalid\n<192>Dec 19 10:00:00 host x: invalid\n{}\n2025-01-01T10:00:00Z host x: old\nDec 19 10:00:00 host x: ok\n")
	if a.Scan != (ScanStats{Lines: 6, Malformed: 3, Blank: 1, Outside: 1, Matched: 1}) {
		t.Fatal(a.Scan)
	}
}

func TestYearRollover(t *testing.T) {
	a := fixture()
	a.Now = time.Date(2027, 1, 1, 1, 0, 0, 0, time.Local)
	readSample(t, a, "Dec 31 23:59:59 host app: first\nJan  1 00:00:00 host app: second")
	if len(a.Store.Entries) != 2 || a.Store.Entries[0].Timestamp.Year() != 2026 || a.Store.Entries[1].Timestamp.Year() != 2027 {
		t.Fatal(a.Scan)
	}
}

func TestFiltersBeforeRetention(t *testing.T) {
	a := fixture()
	a.Config.MaxMemoryEntries = 1
	var err error
	a.Selection, err = newSelection("^app$", "error", "problem", true)
	if err != nil {
		t.Fatal(err)
	}
	readSample(t, a, "<11>Dec 19 10:00:00 host app: problem\n<11>Dec 19 10:01:00 host other: problem\n<14>Dec 19 10:01:01 host app: problem\n<11>Dec 19 10:02:00 host app: another")
	if a.Scan.Filtered != 3 || a.Scan.Matched != 1 || a.dropped != 0 {
		t.Fatal(a.Scan)
	}
}

func TestBadFilters(t *testing.T) {
	for _, args := range [][3]string{{"[", "", ""}, {"", "nonsense", ""}, {"", "", "("}} {
		if _, err := newSelection(args[0], args[1], args[2], false); err == nil {
			t.Fatal(args)
		}
	}
}

func TestEqualTimestampRetention(t *testing.T) {
	a := fixture()
	a.Config.MaxMemoryEntries = 2
	readSample(t, a, "Dec 19 10:00:00 host app: one\nDec 19 10:00:00 host app: two\nDec 19 10:00:00 host app: three")
	if a.dropped != 1 || a.Store.Entries[0].Message != "two" || a.Store.Entries[1].Message != "three" {
		t.Fatal(a.Scan)
	}
}

func TestArchives(t *testing.T) {
	var gz bytes.Buffer
	writer := gzip.NewWriter(&gz)
	text := "<11>Dec 19 10:00:00 host app: problem\n"
	if _, err := io.WriteString(writer, text); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	bz, err := base64.StdEncoding.DecodeString("QlpoOTFBWSZTWevkBxUAAAndgAAQQABgNQQAOkbcACAAMUDTQyMmIRNGmmhoGJyqwaCICiXGYMQYpmrd2xeJ3VznePi7kinChIdfIDio")
	if err != nil {
		t.Fatal(err)
	}
	a := fixture()
	for name, r := range map[string]io.Reader{"messages": strings.NewReader(text), "messages.gz": &gz, "messages.bz2": bytes.NewReader(bz)} {
		if err := a.scanArchive(r, name, a.Now); err != nil {
			t.Fatal(err)
		}
	}
	a.reindex()
	if a.Store.Stats.ErrorCount != 3 {
		t.Fatal(a.Scan)
	}
	if a.scanArchive(strings.NewReader("broken"), "bad.gz", a.Now) == nil {
		t.Fatal("corrupt gzip accepted")
	}
}

func TestDecodedLimit(t *testing.T) {
	a := fixture()
	if err := a.scanLimited(strings.NewReader("abcd"), "stdin", a.Now, 4); err != nil {
		t.Fatal(err)
	}
	if err := a.scanLimited(strings.NewReader("abcde"), "stdin", a.Now, 4); err == nil {
		t.Fatal("limit ignored")
	}
}

func TestExports(t *testing.T) {
	a := fixture()
	a.Selection, _ = newSelection("api", "", "", false)
	readSample(t, a, "2026-12-19T10:02:00.123456789Z host api: first, second\nDec 19 10:01:00 host other: hidden")
	dir := t.TempDir()
	out := filepath.Join(dir, "logs.csv")
	if err := a.ExportCSV(out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil || len(rows) != 2 || !strings.Contains(rows[1][0], ".123456789") || rows[1][5] != "first, second" {
		t.Fatal(rows, err)
	}
	out = filepath.Join(dir, "logs.json")
	if err := a.ExportJSON(out); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Summary struct {
			Total int `json:"total_entries"`
		}
		Metadata struct{ Scan ScanStats }
	}
	if err := json.Unmarshal(b, &report); err != nil || report.Summary.Total != 1 || report.Metadata.Scan.Filtered != 1 {
		t.Fatal(err, report)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
}

func TestOutputProtection(t *testing.T) {
	dir := t.TempDir()
	a := fixture()
	a.LogFile = filepath.Join(dir, "messages")
	if err := os.WriteFile(a.LogFile, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Link(a.LogFile, alias); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{a.LogFile, alias} {
		if a.ExportCSV(dest) == nil || a.ExportJSON(dest) == nil {
			t.Fatal(dest)
		}
	}
	out := filepath.Join(dir, "future")
	if checkPaths(nil, []string{out, out}) == nil {
		t.Fatal("same output allowed")
	}
	err := atomicReport(a.LogFile, func(w io.Writer) error {
		fmt.Fprint(w, "failed")
		return errors.New("simulated failure")
	})
	b, _ := os.ReadFile(a.LogFile)
	if err == nil || string(b) != "original" {
		t.Fatal(err, string(b))
	}
}

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, data := range []string{"null", "{", "{\"max_days\":0}", "{\"max_days\":2.1}", "{\"max_days\":null}", "{\"typo\":1}"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Fatal(data)
		}
	}
	if err := os.WriteFile(path, []byte("{\"max_days\":7}"), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := loadConfig(path); err != nil || c.MaxDays != 7 || c.MaxMemoryEntries != defaultMaxEntries {
		t.Fatal(c, err)
	}
}

func TestJournalAdapter(t *testing.T) {
	dir := t.TempDir()
	a := fixture()
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' '{\"__REALTIME_TIMESTAMP\":\"%d\",\"MESSAGE\":\"failure\",\"_SYSTEMD_UNIT\":\"sshd.service\"}'\n", a.Now.UnixMicro())
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if err := a.LoadJournal("sshd.service", "0"); err != nil {
		t.Fatal(err)
	}
	a.reindex()
	if a.Store.Stats.ServiceCounts["sshd.service"] != 1 {
		t.Fatal(a.Scan)
	}
}
