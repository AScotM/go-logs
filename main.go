// go-logs Lunar Edition inspects Linux syslog files and journalctl JSON.
package main

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"container/heap"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	version            = "2.0.0"
	defaultMaxDays     = 30
	defaultTruncate    = 80
	defaultLinesPerSvc = 5
	defaultMaxFileSize = 100
	defaultMaxEntries  = 100000
	defaultWrapWidth   = 40
	maxTimeSkewHours   = 24
	rsyslogdPath       = "/usr/sbin/rsyslogd"
)

var (
	terminal        = bufio.NewWriter(os.Stdout)
	defaultLogPaths = []string{
		"/var/log/messages",
		"/var/log/syslog",
		"/var/log/system.log",
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/kern.log",
		"/var/log/dmesg",
		"/var/log/debug",
	}

	monthMap = map[string]int{
		"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
		"May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
		"Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
	}

	errorIndicatorsMap = map[string]bool{
		"error": true, "failed": true, "failure": true,
		"exception": true, "critical": true, "panic": true,
		"fatal": true, "segfault": true,
	}
)

type LogLevel string

const (
	LevelEmergency LogLevel = "emerg"
	LevelAlert     LogLevel = "alert"
	LevelCritical  LogLevel = "crit"
	LevelError     LogLevel = "err"
	LevelWarning   LogLevel = "warn"
	LevelNotice    LogLevel = "notice"
	LevelInfo      LogLevel = "info"
	LevelDebug     LogLevel = "debug"
)

func (l LogLevel) IsError() bool {
	switch l {
	case LevelEmergency, LevelAlert, LevelCritical, LevelError:
		return true
	default:
		return false
	}
}

func (l LogLevel) Color() string {
	switch l {
	case LevelEmergency, LevelAlert, LevelCritical:
		return "\033[1;31m"
	case LevelError:
		return "\033[31m"
	case LevelWarning:
		return "\033[33m"
	case LevelInfo:
		return "\033[32m"
	case LevelNotice:
		return "\033[36m"
	case LevelDebug:
		return "\033[34m"
	default:
		return "\033[0m"
	}
}

func ParseLogLevel(s string) (LogLevel, bool) {
	s = strings.ToLower(s)
	switch s {
	case "emerg", "emergency":
		return LevelEmergency, true
	case "alert":
		return LevelAlert, true
	case "crit", "critical":
		return LevelCritical, true
	case "err", "error":
		return LevelError, true
	case "warn", "warning":
		return LevelWarning, true
	case "notice":
		return LevelNotice, true
	case "info":
		return LevelInfo, true
	case "debug":
		return LevelDebug, true
	default:
		return "", false
	}
}

type Config struct {
	MaxDays          int  `json:"max_days"`
	TruncateLength   int  `json:"truncate_length"`
	ShowFullLines    bool `json:"show_full_lines"`
	WrapLines        bool `json:"wrap_lines"`
	MaxLinesPerSvc   int  `json:"max_lines_per_service"`
	ColorOutput      bool `json:"color_output"`
	Verbose          bool `json:"verbose"`
	EnableAnalysis   bool `json:"enable_analysis"`
	MaxFileSizeMB    int  `json:"max_file_size_mb"`
	DetectRsyslog    bool `json:"use_rsyslog_detection"`
	MaxMemoryEntries int  `json:"max_memory_entries"`
}

func DefaultConfig() Config {
	return Config{
		MaxDays:          defaultMaxDays,
		TruncateLength:   defaultTruncate,
		ShowFullLines:    false,
		WrapLines:        false,
		MaxLinesPerSvc:   defaultLinesPerSvc,
		ColorOutput:      true,
		Verbose:          false,
		EnableAnalysis:   false,
		MaxFileSizeMB:    defaultMaxFileSize,
		DetectRsyslog:    true,
		MaxMemoryEntries: defaultMaxEntries,
	}
}

func (c Config) Validate() error {
	if c.MaxDays < 1 || c.MaxDays > 3650 {
		return errors.New("max_days must be between 1 and 3650")
	}
	if c.TruncateLength < 10 || c.TruncateLength > 1000 {
		return errors.New("truncate_length must be between 10 and 1000")
	}
	if c.MaxLinesPerSvc < 1 || c.MaxLinesPerSvc > 1000 {
		return errors.New("max_lines_per_service must be between 1 and 1000")
	}
	if c.MaxFileSizeMB < 1 || c.MaxFileSizeMB > 10240 {
		return errors.New("max_file_size_mb must be between 1 and 10240")
	}
	if c.MaxMemoryEntries < 100 || c.MaxMemoryEntries > 10000000 {
		return errors.New("max_memory_entries must be between 100 and 10000000")
	}
	return nil
}

type LogEntry struct {
	sequence  int
	Timestamp time.Time
	Service   string
	Message   string
	Level     *LogLevel
	Host      *string
	PID       *string
}

// Use whole-word heuristics only for records without explicit severity.
var errorWords = func() map[string]*regexp.Regexp {
	m := map[string]*regexp.Regexp{}
	for word := range errorIndicatorsMap {
		m[word] = regexp.MustCompile(`\b` + word + `\b`)
	}
	return m
}()

func (e *LogEntry) IsError() bool {
	if e.Level != nil {
		return (*e.Level).IsError()
	}

	msgLower := strings.ToLower(e.Message)
	for indicator := range errorIndicatorsMap {
		if errorWords[indicator].MatchString(msgLower) &&
			!strings.Contains(msgLower, "no "+indicator) &&
			!strings.Contains(msgLower, indicator+"_count=0") {
			return true
		}
	}
	return false
}

type LogParser struct {
	CurrentYear   int
	LastTimestamp time.Time
	Reference     time.Time
	Patterns      []LogPattern
	Verbose       bool
}

type LogPattern struct {
	Regex       *regexp.Regexp
	Name        string
	Description string
}

func NewLogParser(currentYear int, verbose bool, detectRsyslog bool) *LogParser {
	parser := &LogParser{
		CurrentYear: currentYear,
		Reference:   time.Now(),
		Verbose:     verbose,
	}

	parser.Patterns = compilePatterns(detectRsyslog)
	return parser
}

func compilePatterns(detectRsyslog bool) []LogPattern {
	patterns := []LogPattern{
		{
			Name:        "traditional",
			Description: "Traditional syslog format",
			Regex:       regexp.MustCompile(`^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(?P<host>[\w\-.]+)\s+(?P<service>[\w\-.\/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.+)$`),
		},
		{
			Name:        "simple",
			Description: "Simple syslog format",
			Regex:       regexp.MustCompile(`^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>[\w\-.]+)\s+(?P<service>[\w\-.\/]+):\s*(?P<message>.+)$`),
		},
		{
			Name:        "iso8601",
			Description: "ISO 8601 timestamp format",
			Regex:       regexp.MustCompile(`^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>[\w\-.]+)\s+(?P<service>[\w\-.\/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.+)$`),
		},
	}

	if detectRsyslog {
		version, err := detectRsyslogVersion()
		if err == nil && version >= 8 {
			patterns = append(patterns, LogPattern{
				Name:        "enhanced",
				Description: "Enhanced syslog format",
				Regex:       regexp.MustCompile(`^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+[\d+-:]+)\s+(?P<host>\S+)\s+(?P<service>\S+?)(?:\[(?P<pid>\d+)\])?:?\s+(?:\[(?P<level>\w+)\]\s+)?(?P<message>.+)$`),
			})
		}
	}

	return patterns
}

func detectRsyslogVersion() (int, error) {
	if _, err := os.Stat(rsyslogdPath); err != nil {
		return 0, fmt.Errorf("rsyslogd not found: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, rsyslogdPath, "-v")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("failed to execute rsyslogd: %w", err)
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.Contains(line, "rsyslogd") {
			parts := strings.Fields(line)
			for _, part := range parts {
				if strings.Contains(part, ".") {
					versionParts := strings.Split(part, ".")
					if len(versionParts) > 0 {
						major, err := strconv.Atoi(versionParts[0])
						if err == nil {
							return major, nil
						}
					}
				}
			}
		}
	}
	return 0, errors.New("could not determine rsyslog version")
}

func (p *LogParser) ParseLine(line string, now time.Time, cutoff time.Time) (*LogEntry, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, nil
	}

	for _, pattern := range p.getLikelyPatterns(line) {
		matches := pattern.Regex.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		timestamp, err := p.extractTimestamp(matches, pattern.Regex.SubexpNames(), pattern.Name)
		if err != nil {
			if p.Verbose {
				log.Printf("Failed to extract timestamp: %q", err.Error())
			}
			continue
		}

		if outside(timestamp, now, cutoff) {
			return nil, errOutside
		}

		entry := &LogEntry{
			Timestamp: timestamp,
		}

		for i, name := range pattern.Regex.SubexpNames() {
			if i == 0 || name == "" {
				continue
			}
			value := matches[i]

			switch name {
			case "service":
				entry.Service = value
			case "message":
				entry.Message = value
			case "level":
				if level, ok := ParseLogLevel(value); ok {
					entry.Level = &level
				}
			case "host":
				host := value
				entry.Host = &host
			case "pid":
				if value == "" {
					continue
				}
				pid := value
				entry.PID = &pid
			}
		}

		if entry.Level == nil && strings.HasPrefix(entry.Message, "[") {
			tag, _, found := strings.Cut(entry.Message, "]")
			if level, ok := ParseLogLevel(tag[1:]); found && ok {
				entry.Level = &level
			}
		}
		if entry.Service == "" {
			entry.Service = "unknown"
		}

		p.LastTimestamp = timestamp
		return entry, nil
	}

	return nil, nil
}

func (p *LogParser) getLikelyPatterns(line string) []LogPattern {
	if len(line) >= 3 {
		month := line[0:3]
		if _, ok := monthMap[month]; ok {
			return p.Patterns[0:2]
		}
	}

	if len(line) >= 10 && line[4] == '-' && line[7] == '-' {
		return p.Patterns[2:]
	}

	return p.Patterns
}

func (p *LogParser) extractTimestamp(matches []string, names []string, patternName string) (time.Time, error) {
	values := make(map[string]string)
	for i, name := range names {
		if i > 0 && name != "" && i < len(matches) {
			values[name] = matches[i]
		}
	}

	if strings.HasPrefix(patternName, "iso") || patternName == "enhanced" {
		tsStr, ok := values["timestamp"]
		if !ok {
			return time.Time{}, errors.New("no timestamp in match")
		}
		return p.parseISOTimestamp(tsStr)
	}

	monthStr, ok := values["month"]
	if !ok {
		return time.Time{}, errors.New("no month in match")
	}

	dayStr, ok := values["day"]
	if !ok {
		return time.Time{}, errors.New("no day in match")
	}

	timeStr, ok := values["time"]
	if !ok {
		return time.Time{}, errors.New("no time in match")
	}

	month, ok := monthMap[monthStr]
	if !ok {
		return time.Time{}, fmt.Errorf("invalid month: %s", monthStr)
	}

	day, err := strconv.Atoi(dayStr)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid day: %s", dayStr)
	}

	year := p.adjustYear(month, day)

	stamp, err := time.ParseInLocation("2006 Jan 2 15:04:05", fmt.Sprintf("%04d %s %d %s", year, monthStr, day, timeStr), time.Local)
	return stamp, err
}

func (p *LogParser) parseISOTimestamp(tsStr string) (time.Time, error) {
	tsStr = strings.Replace(tsStr, " ", "T", 1)

	formats := []string{
		"2006-01-02T15:04:05.999999Z07:00",
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04:05-07:00",
		"2006-01-02T15:04:05.999999-07:00",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05.999999-0700",
	}

	for _, format := range formats {
		t, err := time.ParseInLocation(format, tsStr, time.Local)
		if err == nil {
			return t, nil
		}
	}

	if t, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
		return t, nil
	}
	return time.Time{}, errors.New("unsupported ISO timestamp format")
}

func (p *LogParser) adjustYear(month int, day int) int {
	reference := p.Reference
	if reference.IsZero() {
		reference = time.Now()
	}
	year := reference.Year()
	candidate := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.Local)
	if candidate.After(reference.Add(36 * time.Hour)) {
		year--
	}
	if !p.LastTimestamp.IsZero() {
		previous := p.LastTimestamp
		for year > previous.Year()+1 {
			year--
		}
		for year < previous.Year()-1 {
			year++
		}
	}
	return year
}

type LogStore struct {
	Entries    []*LogEntry
	ByDate     map[string]map[string][]*LogEntry
	Stats      *Statistics
	ErrorIndex []*LogEntry
}

type Statistics struct {
	TotalEntries   int
	UniqueServices map[string]bool
	ServiceCounts  map[string]int
	LevelCounts    map[LogLevel]int
	ErrorCount     int
	HourlyCounts   [24]int
	Truncated      bool
}

func NewLogStore() *LogStore {
	return &LogStore{
		ByDate: make(map[string]map[string][]*LogEntry),
		Stats: &Statistics{
			UniqueServices: make(map[string]bool),
			ServiceCounts:  make(map[string]int),
			LevelCounts:    make(map[LogLevel]int),
		},
		ErrorIndex: make([]*LogEntry, 0),
	}
}

func (s *LogStore) AddEntry(entry *LogEntry) {
	s.Entries = append(s.Entries, entry)

	dateKey := entry.Timestamp.Format("2006-01-02")
	dateMap, exists := s.ByDate[dateKey]
	if !exists {
		dateMap = make(map[string][]*LogEntry)
		s.ByDate[dateKey] = dateMap
	}

	dateMap[entry.Service] = append(dateMap[entry.Service], entry)

	s.updateStats(entry)

	if entry.IsError() {
		s.ErrorIndex = append(s.ErrorIndex, entry)
	}
}

func (s *LogStore) updateStats(entry *LogEntry) {
	s.Stats.TotalEntries++
	s.Stats.UniqueServices[entry.Service] = true
	s.Stats.ServiceCounts[entry.Service]++

	if entry.Level != nil {
		s.Stats.LevelCounts[*entry.Level]++
	}

	if entry.IsError() {
		s.Stats.ErrorCount++
	}

	hour := entry.Timestamp.Hour()
	s.Stats.HourlyCounts[hour]++
}

func (s *LogStore) SortAll() {
	sort.Slice(s.Entries, func(i, j int) bool {
		return earlier(s.Entries[i], s.Entries[j])
	})

	for _, dateMap := range s.ByDate {
		for _, entries := range dateMap {
			sort.Slice(entries, func(i, j int) bool {
				return earlier(entries[i], entries[j])
			})
		}
	}

	sort.Slice(s.ErrorIndex, func(i, j int) bool {
		return earlier(s.ErrorIndex[i], s.ErrorIndex[j])
	})
}

// Selection is applied before retention so unrelated lines cannot evict matches.
type Selection struct {
	service, message *regexp.Regexp
	level            *LogLevel
	errorsOnly       bool
}

func newSelection(service, level, message string, errorsOnly bool) (Selection, error) {
	f := Selection{errorsOnly: errorsOnly}
	var err error
	if service != "" {
		f.service, err = regexp.Compile(service)
		if err != nil {
			return f, fmt.Errorf("service filter: %w", err)
		}
	}
	if message != "" {
		f.message, err = regexp.Compile(message)
		if err != nil {
			return f, fmt.Errorf("message filter: %w", err)
		}
	}
	if level != "" {
		parsed, ok := ParseLogLevel(level)
		if !ok {
			return f, fmt.Errorf("unknown severity %q", level)
		}
		f.level = &parsed
	}
	return f, nil
}

func (f Selection) matches(e *LogEntry) bool {
	if f.service != nil && !f.service.MatchString(e.Service) {
		return false
	}
	if f.message != nil && !f.message.MatchString(e.Message) {
		return false
	}
	if f.level != nil && (e.Level == nil || *f.level != *e.Level) {
		return false
	}
	return !f.errorsOnly || e.IsError()
}

type ScanStats struct {
	Lines     int `json:"lines"`
	Blank     int `json:"blank"`
	Malformed int `json:"malformed"`
	Outside   int `json:"outside_window"`
	Filtered  int `json:"filtered"`
	Matched   int `json:"matched"`
}

var errOutside = errors.New("outside time window")

func outside(stamp, now, cutoff time.Time) bool {
	return stamp.Before(cutoff) || stamp.After(now.Add(maxTimeSkewHours*time.Hour))
}

var severityOrder = []LogLevel{LevelEmergency, LevelAlert, LevelCritical, LevelError, LevelWarning, LevelNotice, LevelInfo, LevelDebug}
var priPrefix = regexp.MustCompile(`^<([0-9]{1,3})>`)

func journalField(data map[string]json.RawMessage, key string) string {
	raw := data[key]
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return value
	}
	if len(raw) > 0 && raw[0] == '[' {
		var octets []byte
		if json.Unmarshal(raw, &octets) == nil {
			return string(octets)
		}
	}
	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		return number.String()
	}
	return ""
}

func parseJournal(line string) (*LogEntry, error) {
	var data map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &data); err != nil {
		return nil, err
	}
	micros, err := strconv.ParseInt(journalField(data, "__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil {
		return nil, errors.New("missing or invalid journal timestamp")
	}
	service := journalField(data, "SYSLOG_IDENTIFIER")
	if service == "" {
		service = journalField(data, "_SYSTEMD_UNIT")
	}
	if service == "" {
		service = "journal"
	}
	message := journalField(data, "MESSAGE")
	if message == "" {
		return nil, errors.New("missing or empty journal message")
	}
	e := &LogEntry{Timestamp: time.UnixMicro(micros), Service: service, Message: message}
	if host := journalField(data, "_HOSTNAME"); host != "" {
		e.Host = &host
	}
	if pid := journalField(data, "_PID"); pid != "" {
		e.PID = &pid
	}
	if priority := journalField(data, "PRIORITY"); priority != "" {
		n, err := strconv.Atoi(priority)
		if err != nil || n < 0 || n > 7 {
			return nil, errors.New("invalid journal priority")
		}
		e.Level = &severityOrder[n]
	}
	return e, nil
}

var rfc5424Pattern = regexp.MustCompile(`^<([0-9]{1,3})>([1-9][0-9]*)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$`)

func (p *LogParser) ParseAnyLine(line string, now, cutoff time.Time) (*LogEntry, error) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "{") {
		e, err := parseJournal(line)
		if err != nil {
			return nil, err
		}
		if outside(e.Timestamp, now, cutoff) {
			return nil, errOutside
		}
		return e, nil
	}
	if m := rfc5424Pattern.FindStringSubmatch(line); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri > 191 {
			return nil, errors.New("syslog PRI exceeds 191")
		}
		stamp, err := time.Parse(time.RFC3339Nano, m[3])
		if err != nil {
			return nil, err
		}
		if outside(stamp, now, cutoff) {
			return nil, errOutside
		}
		e := &LogEntry{Timestamp: stamp, Service: m[5], Message: m[8], Level: &severityOrder[pri%8]}
		if m[4] != "-" {
			e.Host = &m[4]
		}
		if m[6] != "-" {
			e.PID = &m[6]
		}
		return e, nil
	}
	var level *LogLevel
	if prefix := priPrefix.FindStringSubmatch(line); prefix != nil {
		pri, _ := strconv.Atoi(prefix[1])
		if pri > 191 {
			return nil, errors.New("syslog PRI exceeds 191")
		}
		level = &severityOrder[pri%8]
		line = strings.TrimSpace(line[len(prefix[0]):])
	}
	e, err := p.ParseLine(line, now, cutoff)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, errors.New("unrecognized log record")
	}
	if level != nil {
		e.Level = level
	}
	return e, nil
}

type SyslogAnalyzer struct {
	Selection Selection
	Scan      ScanStats
	Sources   []string
	Now       time.Time
	Config    Config
	LogFile   string
	Parser    *LogParser
	Store     *LogStore
	retained  entryHeap
	dropped   int
}

func NewSyslogAnalyzer(logFile string, config Config) (*SyslogAnalyzer, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	if logFile != "" {
		if logFile != "-" && !isSafePath(logFile) {
			return nil, errors.New("unsafe log file path")
		}
	} else {
		found, err := findLogFile()
		if err != nil {
			return nil, err
		}
		logFile = found
	}

	now := time.Now()
	parser := NewLogParser(now.Year(), config.Verbose, config.DetectRsyslog)

	return &SyslogAnalyzer{
		Config:  config,
		LogFile: logFile,
		Parser:  parser,
		Store:   NewLogStore(),
	}, nil
}

func isSafePath(path string) bool {
	clean := filepath.Clean(path)
	return strings.HasPrefix(clean, "/var/log/") && clean == path
}

func findLogFile() (string, error) {
	for _, basePath := range defaultLogPaths {
		if fileExists(basePath) && isReadable(basePath) {
			return basePath, nil
		}

		extensions := []string{".1", ".2", ".3", ".0", ".gz", ".bz2"}
		for _, ext := range extensions {
			path := basePath + ext
			if fileExists(path) && isReadable(path) {
				return path, nil
			}
		}

		dir := filepath.Dir(basePath)
		base := filepath.Base(basePath)

		files, err := filepath.Glob(filepath.Join(dir, base+".*"))
		if err != nil {
			continue
		}

		for _, file := range files {
			if isReadable(file) {
				return file, nil
			}
		}
	}

	return "", errors.New("no readable log file found")
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func isReadable(path string) bool {
	if !isSafePath(path) {
		return false
	}
	root, err := os.OpenRoot("/var/log")
	if err != nil {
		return false
	}
	defer root.Close()
	name := strings.TrimPrefix(path, "/var/log/")
	info, err := root.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	file, err := root.Open(name)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

// All sources use a single clock and the same parsing and selection rules.
func (a *SyslogAnalyzer) scan(r io.Reader, source string, reference time.Time) error {
	if a.Now.IsZero() {
		a.Now = time.Now()
	}
	if reference.IsZero() {
		reference = a.Now
	}
	a.Parser.Reference = reference
	a.Parser.LastTimestamp = time.Time{}
	cutoff := a.Now.AddDate(0, 0, -a.Config.MaxDays)
	a.Sources = append(a.Sources, source)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		a.Scan.Lines++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			a.Scan.Blank++
			continue
		}
		entry, err := a.Parser.ParseAnyLine(line, a.Now, cutoff)
		if errors.Is(err, errOutside) {
			a.Scan.Outside++
			continue
		}
		if err != nil {
			a.Scan.Malformed++
			if a.Config.Verbose {
				log.Printf("%q line %d: %q", source, lineNumber, err.Error())
			}
			continue
		}
		entry.Timestamp = entry.Timestamp.Local()
		a.retain(entry)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%s near line %d: %w", source, lineNumber+1, err)
	}
	return nil
}

// Limit decompressed input independently of the size on disk. A partial
// final line at the byte boundary must not be interpreted as a full event.
func (a *SyslogAnalyzer) scanArchive(reader io.Reader, name string, reference time.Time) error {
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return err
		}
		defer gz.Close()
		reader = gz
	} else if strings.HasSuffix(name, ".bz2") {
		reader = bzip2.NewReader(reader)
	}
	limit := int64(a.Config.MaxFileSizeMB) * 1024 * 1024 * 20
	return a.scanLimited(reader, name, reference, limit)
}

func (a *SyslogAnalyzer) scanLimited(r io.Reader, name string, reference time.Time, limit int64) error {
	limited := &io.LimitedReader{R: r, N: limit}
	err := a.scan(limited, name, reference)
	if err != nil {
		return err
	}
	if limited.N == 0 {
		var extra [1]byte
		n, err := io.ReadFull(r, extra[:])
		if n > 0 {
			return fmt.Errorf("%s exceeds decoded input limit of %d bytes; report aborted", name, limit)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
	}
	return nil
}

func (a *SyslogAnalyzer) loadFile(path string) error {
	if !isSafePath(path) {
		return fmt.Errorf("expected a clean path under /var/log: %q", path)
	}
	root, err := os.OpenRoot("/var/log")
	if err != nil {
		return err
	}
	defer root.Close()
	relative := strings.TrimPrefix(path, "/var/log/")
	info, err := root.Stat(relative)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %q", path)
	}
	file, err := root.Open(relative)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(a.Config.MaxFileSizeMB)*1024*1024 {
		return fmt.Errorf("not a regular file or exceeds size limit: %q", path)
	}
	return a.scanArchive(file, path, info.ModTime())
}

func (a *SyslogAnalyzer) LoadJournal(unit, boot string) error {
	if a.Now.IsZero() {
		a.Now = time.Now()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cutoff := a.Now.AddDate(0, 0, -a.Config.MaxDays)
	args := []string{"--no-pager", "--output=json", "--since=" + cutoff.Format("2006-01-02 15:04:05")}
	if unit != "" {
		args = append(args, "--unit="+unit)
	}
	if boot != "" {
		args = append(args, "--boot="+boot)
	}
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scanErr := a.scan(pipe, "journal", a.Now)
	if scanErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return waitErr
}

// Ties use scan order so the latest matching lines survive retention.
func earlier(a, b *LogEntry) bool {
	if a.Timestamp.Equal(b.Timestamp) {
		return a.sequence < b.sequence
	}
	return a.Timestamp.Before(b.Timestamp)
}

type entryHeap []*LogEntry

func (h entryHeap) Len() int { return len(h) }

func (h entryHeap) Less(i, j int) bool { return earlier(h[i], h[j]) }

func (h entryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *entryHeap) Push(x any) { *h = append(*h, x.(*LogEntry)) }

func (h *entryHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return x
}

func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func (a *SyslogAnalyzer) retain(e *LogEntry) {
	e.Message = cleanText(e.Message)
	e.Service = cleanText(e.Service)
	if !a.Selection.matches(e) {
		a.Scan.Filtered++
		return
	}
	a.Scan.Matched++
	e.sequence = a.Scan.Lines
	if e.Host != nil {
		v := cleanText(*e.Host)
		e.Host = &v
	}
	if e.PID != nil {
		v := cleanText(*e.PID)
		e.PID = &v
	}
	if len(a.retained) < a.Config.MaxMemoryEntries {
		heap.Push(&a.retained, e)
	} else {
		a.dropped++
		if earlier(a.retained[0], e) {
			a.retained[0] = e
			heap.Fix(&a.retained, 0)
		}
	}
}

func (a *SyslogAnalyzer) reindex() {
	truncated := a.Store.Stats.Truncated || a.dropped > 0
	a.Store = NewLogStore()
	for _, e := range a.retained {
		a.Store.AddEntry(e)
	}
	a.Store.Stats.Truncated = truncated
	a.Store.SortAll()
}

func terminalOutput() bool {
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}

func scaledBar(n int, counts [24]int) int {
	peak := 0
	for _, v := range counts {
		if v > peak {
			peak = v
		}
	}
	if peak == 0 {
		return 0
	}
	return int(float64(n) / float64(peak) * 40)
}

// Terminal views share the same retained records as the exports.
func (a *SyslogAnalyzer) DisplayTree() {
	if len(a.Store.ByDate) == 0 {
		fmt.Fprintln(terminal, "No logs to display")
		return
	}

	if a.Config.ColorOutput {
		fmt.Fprintln(terminal, "\033[38;2;183;167;231mGO-LOGS / LUNAR EDITION\033[0m")
		fmt.Fprintln(terminal, "\033[38;2;135;151;177m"+strings.Repeat("=", 50)+"\033[0m")
	} else {
		fmt.Fprintln(terminal, "GO-LOGS / LUNAR EDITION")
		fmt.Fprintln(terminal, strings.Repeat("=", 50))
	}

	var dates []string
	for date := range a.Store.ByDate {
		dates = append(dates, date)
	}
	sort.Strings(dates)

	for _, date := range dates {
		if a.Config.ColorOutput {
			fmt.Fprintf(terminal, "\n\033[38;2;213;194;163m%s\033[0m\n", date)
		} else {
			fmt.Fprintf(terminal, "\n%s\n", date)
		}

		servicesMap := a.Store.ByDate[date]
		var services []string
		for service := range servicesMap {
			services = append(services, service)
		}
		sort.Strings(services)

		for i, service := range services {
			entries := servicesMap[service]
			errorCount := 0
			for _, entry := range entries {
				if entry.IsError() {
					errorCount++
				}
			}

			prefix := "├── "
			if i == len(services)-1 {
				prefix = "└── "
			}

			if a.Config.ColorOutput {
				if errorCount > 0 {
					fmt.Fprintf(terminal, "%s\033[38;2;174;215;235m%s\033[0m \033[91m[errors: %d]\033[0m\n",
						prefix, service, errorCount)
				} else {
					fmt.Fprintf(terminal, "%s\033[38;2;174;215;235m%s\033[0m\n", prefix, service)
				}
			} else {
				if errorCount > 0 {
					fmt.Fprintf(terminal, "%s%s [errors: %d]\n", prefix, service, errorCount)
				} else {
					fmt.Fprintf(terminal, "%s%s\n", prefix, service)
				}
			}

			a.displayServiceEntries(entries, i == len(services)-1)
		}
	}
}

func (a *SyslogAnalyzer) displayServiceEntries(entries []*LogEntry, lastService bool) {
	displayCount := len(entries)
	if displayCount > a.Config.MaxLinesPerSvc {
		displayCount = a.Config.MaxLinesPerSvc
	}

	for i := 0; i < displayCount; i++ {
		isLast := i == displayCount-1
		prefix := "│   ├── "
		if isLast {
			prefix = "│   └── "
		}

		a.displayLogEntry(entries[len(entries)-displayCount+i], prefix, isLast, lastService)
	}

	if len(entries) > displayCount {
		overflow := len(entries) - displayCount
		errorCount := 0
		for i := 0; i < overflow; i++ {
			if entries[i].IsError() {
				errorCount++
			}
		}

		connector := "│   └── "
		if lastService {
			connector = "    └── "
		}

		if a.Config.ColorOutput {
			if errorCount > 0 {
				fmt.Fprintf(terminal, "%s\033[38;2;135;151;177m... (%d older logs, %d errors)\033[0m\n",
					connector, overflow, errorCount)
			} else {
				fmt.Fprintf(terminal, "%s\033[38;2;135;151;177m... (%d older logs)\033[0m\n", connector, overflow)
			}
		} else {
			if errorCount > 0 {
				fmt.Fprintf(terminal, "%s... (%d older logs, %d errors)\n", connector, overflow, errorCount)
			} else {
				fmt.Fprintf(terminal, "%s... (%d older logs)\n", connector, overflow)
			}
		}
	}
}

func (a *SyslogAnalyzer) displayLogEntry(entry *LogEntry, prefix string, isLast bool, lastService bool) {
	timeStr := entry.Timestamp.Format("15:04:05")

	var levelIndicator string
	if entry.Level != nil {
		levelIndicator = fmt.Sprintf("[%s] ", *entry.Level)
	}

	colorStart := ""
	colorEnd := ""
	if a.Config.ColorOutput {
		colorEnd = "\033[0m"
		if entry.Level != nil {
			colorStart = (*entry.Level).Color()
		} else if entry.IsError() {
			colorStart = "\033[31m"
		}
	}

	if a.Config.ShowFullLines {
		fmt.Fprintf(terminal, "%s%s[%s]%s %s%s%s%s\n",
			prefix, grayStart(a.Config.ColorOutput), timeStr, grayEnd(a.Config.ColorOutput), colorStart, levelIndicator, entry.Message, colorEnd)
	} else if a.Config.WrapLines {
		wrapWidth := defaultWrapWidth
		if a.Config.TruncateLength-len(prefix)-len(timeStr)-len(levelIndicator)-4 > wrapWidth {
			wrapWidth = a.Config.TruncateLength - len(prefix) - len(timeStr) - len(levelIndicator) - 4
		}

		if wrapWidth < 20 {
			wrapWidth = defaultWrapWidth
		}

		lines := wrapText(entry.Message, wrapWidth)
		for i, line := range lines {
			if i == 0 {
				fmt.Fprintf(terminal, "%s%s[%s]%s %s%s%s%s\n",
					prefix, grayStart(a.Config.ColorOutput), timeStr, grayEnd(a.Config.ColorOutput), colorStart, levelIndicator, line, colorEnd)
			} else {
				connector := "│      "
				if lastService && isLast {
					connector = "       "
				}
				fmt.Fprintf(terminal, "%s%s%s%s%s\n", "", connector, colorStart, line, colorEnd)
			}
		}
	} else {
		message := entry.Message
		truncation := ""
		if len([]rune(message)) > a.Config.TruncateLength {
			message = string([]rune(message)[:a.Config.TruncateLength])
			truncation = "..."
		}

		fmt.Fprintf(terminal, "%s%s[%s]%s %s%s%s%s%s\n",
			prefix, grayStart(a.Config.ColorOutput), timeStr, grayEnd(a.Config.ColorOutput), colorStart, levelIndicator, message, truncation, colorEnd)
	}
}

func grayStart(enabled bool) string {
	if enabled {
		return "\033[38;2;135;151;177m"
	}
	return ""
}

func grayEnd(enabled bool) string {
	if enabled {
		return "\033[0m"
	}
	return ""
}

func wrapText(text string, width int) []string {
	if width <= 0 {
		width = defaultWrapWidth
	}

	if len(text) <= width {
		return []string{text}
	}

	var lines []string
	words := strings.Fields(text)

	if len(words) == 0 {
		return []string{text}
	}

	currentLine := words[0]

	for _, word := range words[1:] {
		if len(currentLine)+1+len(word) <= width {
			currentLine += " " + word
		} else {
			lines = append(lines, currentLine)
			currentLine = word
		}
	}

	lines = append(lines, currentLine)

	return lines
}

func (a *SyslogAnalyzer) DisplaySummary() {
	if len(a.Store.ByDate) == 0 {
		fmt.Fprintln(terminal, "No logs found")
		return
	}

	fmt.Fprintln(terminal, "\nSummary:")
	fmt.Fprintf(terminal, "  Total entries: %d\n", a.Store.Stats.TotalEntries)
	fmt.Fprintf(terminal, "  Unique services: %d\n", len(a.Store.Stats.UniqueServices))
	fmt.Fprintf(terminal, "  Error count: %d\n", a.Store.Stats.ErrorCount)
	if a.Store.Stats.Truncated {
		fmt.Fprintln(terminal, "  WARNING: entry limit reached; totals are incomplete")
	}

	type serviceCount struct {
		name  string
		count int
	}

	var topServices []serviceCount
	for service, count := range a.Store.Stats.ServiceCounts {
		topServices = append(topServices, serviceCount{service, count})
	}

	sort.Slice(topServices, func(i, j int) bool {
		if topServices[i].count == topServices[j].count {
			return topServices[i].name < topServices[j].name
		}
		return topServices[i].count > topServices[j].count
	})

	limit := 5
	if len(topServices) < limit {
		limit = len(topServices)
	}

	if limit > 0 {
		fmt.Fprintf(terminal, "  Top services: ")
		for i := 0; i < limit; i++ {
			if i > 0 {
				fmt.Fprint(terminal, ", ")
			}
			fmt.Fprintf(terminal, "%s (%d)", topServices[i].name, topServices[i].count)
		}
		fmt.Fprintln(terminal)
	}

	if len(a.Store.Stats.LevelCounts) > 0 {
		fmt.Fprintln(terminal, "  Level distribution:")

		var levels []LogLevel
		for level := range a.Store.Stats.LevelCounts {
			levels = append(levels, level)
		}
		sort.Slice(levels, func(i, j int) bool {
			return levels[i] < levels[j]
		})

		for _, level := range levels {
			count := a.Store.Stats.LevelCounts[level]
			fmt.Fprintf(terminal, "    %s: %d\n", level, count)
		}
	}
}

func (a *SyslogAnalyzer) DisplayForensics() {
	a.DisplaySummary()
	entries := a.Store.Entries
	if len(entries) == 0 {
		return
	}
	fmt.Fprintf(terminal, "Retained interval: %s to %s\n", entries[0].Timestamp.Format(time.RFC3339Nano), entries[len(entries)-1].Timestamp.Format(time.RFC3339Nano))
	fmt.Fprintf(terminal, "Error share: %.2f%%\n", 100*float64(a.Store.Stats.ErrorCount)/float64(len(entries)))
	fmt.Fprintln(terminal, "\nHourly distribution:")
	for h, count := range a.Store.Stats.HourlyCounts {
		fmt.Fprintf(terminal, "  %02d:00 %8d %s\n", h, count, strings.Repeat("#", scaledBar(count, a.Store.Stats.HourlyCounts)))
	}
	fmt.Fprintln(terminal, "\nError concentration:")
	counts := map[string]int{}
	for _, e := range a.Store.ErrorIndex {
		counts[e.Service]++
	}
	type pair struct {
		Service string
		Count   int
	}
	var ranked []pair
	for service, count := range counts {
		ranked = append(ranked, pair{service, count})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Count == ranked[j].Count {
			return ranked[i].Service < ranked[j].Service
		}
		return ranked[i].Count > ranked[j].Count
	})
	for i, e := range ranked {
		if i == 15 {
			break
		}
		fmt.Fprintf(terminal, "  %-30s %d\n", e.Service, e.Count)
	}
	if a.Store.Stats.Truncated {
		fmt.Fprintln(terminal, "WARNING: stored records capped; forensic counts are incomplete")
	}
}

func (a *SyslogAnalyzer) displayScan() {
	v := a.Scan
	fmt.Fprintf(terminal, "Scanned %d | blank %d | malformed %d | outside window %d | filtered %d\n",
		v.Lines, v.Blank, v.Malformed, v.Outside, v.Filtered)
	fmt.Fprintf(terminal, "Matched %d | retained %d | dropped %d\n", v.Matched, len(a.Store.Entries), a.dropped)
}

func (a *SyslogAnalyzer) displayErrors() {
	entries := a.Store.ErrorIndex
	if len(entries) == 0 {
		fmt.Fprintln(terminal, "No matching errors in parsed records")
		return
	}
	fmt.Fprintf(terminal, "Found %d retained errors (latest 10 shown at most)\n", len(entries))
	for _, entry := range entries[max(0, len(entries)-10):] {
		preview := entry.Message
		if !a.Config.ShowFullLines && len([]rune(preview)) > a.Config.TruncateLength {
			preview = string([]rune(preview)[:a.Config.TruncateLength]) + "..."
		}
		fmt.Fprintf(terminal, "  %s [%s] %s\n", entry.Timestamp.Format(time.RFC3339Nano), entry.Service, preview)
	}
}

// Both exporters stage the report in the destination directory. A failed
// write leaves the previous report intact.
func atomicReport(path string, write func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".go-logs-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func checkPaths(inputs, outputs []string) error {
	protected := append([]string{}, inputs...)
	for _, dest := range outputs {
		if dest == "" {
			continue
		}
		abs, err := filepath.Abs(dest)
		if err != nil {
			return err
		}
		info, err := os.Lstat(abs)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if info != nil && !info.Mode().IsRegular() {
			return fmt.Errorf("report target must be a regular file: %q", dest)
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
		if err != nil {
			return err
		}
		canonical := filepath.Join(parent, filepath.Base(abs))
		for _, input := range protected {
			if input == "" {
				continue
			}
			full, err := filepath.Abs(input)
			if err != nil {
				return err
			}
			dir, err := filepath.EvalSymlinks(filepath.Dir(full))
			if err != nil {
				return err
			}
			other, _ := os.Stat(input)
			if canonical == filepath.Join(dir, filepath.Base(full)) || (info != nil && other != nil && os.SameFile(info, other)) {
				return fmt.Errorf("report conflicts with an input or another output: %q", dest)
			}
		}
		protected = append(protected, dest)
	}
	return nil
}

func (a *SyslogAnalyzer) checkDestination(filename string) error {
	inputs := []string{}
	for _, source := range append([]string{a.LogFile}, a.Sources...) {
		if source != "" && source != "stdin" && source != "journal" && source != "-" {
			inputs = append(inputs, source)
		}
	}
	return checkPaths(inputs, []string{filename})
}

func (a *SyslogAnalyzer) ExportJSON(filename string) error {
	if err := a.checkDestination(filename); err != nil {
		return err
	}
	exportData := map[string]interface{}{
		"metadata": map[string]interface{}{
			"exported_at":   time.Now().Format(time.RFC3339Nano),
			"log_file":      a.LogFile,
			"sources":       a.Sources,
			"scan":          a.Scan,
			"dropped":       a.dropped,
			"hourly_counts": a.Store.Stats.HourlyCounts,
			"analysis_days": a.Config.MaxDays,
		},
		"summary": map[string]interface{}{
			"total_entries":   a.Store.Stats.TotalEntries,
			"unique_services": len(a.Store.Stats.UniqueServices),
			"error_count":     a.Store.Stats.ErrorCount,
			"truncated":       a.Store.Stats.Truncated,
			"service_counts":  a.Store.Stats.ServiceCounts,
			"level_counts":    a.Store.Stats.LevelCounts,
		},
	}

	return atomicReport(filename, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(exportData)
	})
}

func (a *SyslogAnalyzer) ExportCSV(filename string) error {
	if err := a.checkDestination(filename); err != nil {
		return err
	}
	return atomicReport(filename, a.writeCSV)
}

func (a *SyslogAnalyzer) writeCSV(file io.Writer) error {
	writer := csv.NewWriter(file)

	header := []string{"Timestamp", "Service", "Level", "Host", "PID", "Message"}
	if err := writer.Write(header); err != nil {
		return err
	}

	for _, entry := range a.Store.Entries {
		level := ""
		if entry.Level != nil {
			level = string(*entry.Level)
		}

		host := ""
		if entry.Host != nil {
			host = *entry.Host
		}

		pid := ""
		if entry.PID != nil {
			pid = *entry.PID
		}

		record := []string{
			entry.Timestamp.Format(time.RFC3339Nano),
			entry.Service,
			level,
			host,
			pid,
			entry.Message,
		}

		if err := writer.Write(record); err != nil {
			return err
		}
	}

	writer.Flush()
	return writer.Error()
}

func loadConfig(path string) (Config, error) {
	config := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return config, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return config, err
	}
	if raw == nil {
		return config, errors.New("expected a configuration object")
	}
	for name, value := range raw {
		if string(value) == "null" {
			return config, fmt.Errorf("null option %q", name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, err
	}
	return config, config.Validate()
}

// CLI options override the JSON configuration only when explicitly supplied.
func main() {
	defer func() {
		if err := terminal.Flush(); err != nil {
			log.Fatalf("terminal output: %v", err)
		}
	}()

	var (
		logFile        = flag.String("file", "", "path under /var/log, or - for stdin")
		maxDays        = flag.Int("days", defaultMaxDays, "days to analyze")
		truncate       = flag.Int("truncate", defaultTruncate, "truncate length")
		fullLines      = flag.Bool("full", false, "show full lines")
		wrapLines      = flag.Bool("wrap", false, "wrap long lines")
		linesPerSvc    = flag.Int("per-service", defaultLinesPerSvc, "lines per service")
		noColor        = flag.Bool("no-color", false, "disable color output")
		verbose        = flag.Bool("verbose", false, "verbose output")
		summary        = flag.Bool("summary", false, "show summary")
		systemInfo     = flag.Bool("info", false, "show system info")
		enableAnalysis = flag.Bool("analyze", false, "display the summary and forensic statistics")
		exportJSON     = flag.String("export-json", "", "export to JSON file")
		exportCSV      = flag.String("export-csv", "", "export to CSV file")
		findErrors     = flag.Bool("find-errors", false, "find error logs")
		serviceFilter  = flag.String("service", "", "filter by service regex")
		levelFilter    = flag.String("level", "", "filter by log level")
		messageFilter  = flag.String("message", "", "filter by message regex")
		maxFileSize    = flag.Int("max-size", defaultMaxFileSize, "max file size in MB")
		maxEntries     = flag.Int("max-entries", defaultMaxEntries, "max log entries")
		noDetect       = flag.Bool("no-detect", false, "disable rsyslog detection")
		configFile     = flag.String("config", "", "config file path")
		extraFiles     = flag.String("files", "", "comma-separated additional log files")
		forensics      = flag.Bool("forensics", false, "forensic statistics")
	)

	journal := flag.Bool("journal", false, "read systemd journal")
	unit := flag.String("unit", "", "journal unit")
	boot := flag.String("boot", "", "journal boot selector")
	showVersion := flag.Bool("version", false, "show Lunar Edition version")
	flag.Parse()
	if *showVersion {
		fmt.Fprintln(terminal, "go-logs Lunar Edition", version)
		return
	}
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	if *journal && *logFile != "" {
		log.Fatal("choose either -journal or -file")
	}
	if !*journal && (*unit != "" || *boot != "") {
		log.Fatal("-unit and -boot require -journal")
	}

	config := DefaultConfig()
	if *configFile != "" {
		loaded, err := loadConfig(*configFile)
		if err != nil {
			log.Fatal(err)
		}
		config = loaded
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "days":
			config.MaxDays = *maxDays
		case "truncate":
			config.TruncateLength = *truncate
		case "full":
			config.ShowFullLines = *fullLines
		case "wrap":
			config.WrapLines = *wrapLines
		case "per-service":
			config.MaxLinesPerSvc = *linesPerSvc
		case "no-color":
			config.ColorOutput = !*noColor
		case "verbose":
			config.Verbose = *verbose
		case "analyze":
			config.EnableAnalysis = *enableAnalysis
		case "max-size":
			config.MaxFileSizeMB = *maxFileSize
		case "no-detect":
			config.DetectRsyslog = !*noDetect
		case "max-entries":
			config.MaxMemoryEntries = *maxEntries
		}
	})

	if err := config.Validate(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	if *systemInfo {
		fmt.Fprintln(terminal, "System Information:")
		fmt.Fprintln(terminal, "  Log parser ready")
		fmt.Fprintln(terminal, "  Default paths:", strings.Join(defaultLogPaths, ", "))
		fmt.Fprintln(terminal, "  Rsyslog detection:", config.DetectRsyslog)
		if config.DetectRsyslog {
			version, err := detectRsyslogVersion()
			if err != nil {
				fmt.Fprintf(terminal, "  Rsyslog detection failed: %v\n", err)
			} else {
				fmt.Fprintf(terminal, "  Rsyslog version: %d\n", version)
			}
		}
		return
	}

	if _, disabled := os.LookupEnv("NO_COLOR"); disabled || !terminalOutput() {
		config.ColorOutput = false
	}

	selection, err := newSelection(*serviceFilter, *levelFilter, *messageFilter, *findErrors)
	if err != nil {
		log.Fatal(err)
	}
	var analyzer *SyslogAnalyzer
	if *journal {
		analyzer = &SyslogAnalyzer{
			Config:  config,
			LogFile: "journal",
			Parser:  NewLogParser(time.Now().Year(), config.Verbose, false),
			Store:   NewLogStore(),
		}
	} else {
		analyzer, err = NewSyslogAnalyzer(*logFile, config)
		if err != nil {
			log.Fatal(err)
		}
	}
	analyzer.Selection = selection
	analyzer.Now = time.Now()
	inputs := []string{*configFile}
	if !*journal && analyzer.LogFile != "-" {
		inputs = append(inputs, analyzer.LogFile)
	}
	var additional []string
	if *extraFiles != "" {
		for _, part := range strings.Split(*extraFiles, ",") {
			path := strings.TrimSpace(part)
			if !isSafePath(path) {
				log.Fatalf("invalid additional file %q", path)
			}
			additional = append(additional, path)
			inputs = append(inputs, path)
		}
	}
	outputs := []string{*exportJSON, *exportCSV}
	if err := checkPaths(inputs, outputs); err != nil {
		log.Fatal(err)
	}
	if analyzer.LogFile == "-" {
		stdinInfo, _ := os.Stdin.Stat()
		for _, dest := range outputs {
			info, _ := os.Stat(dest)
			if stdinInfo != nil && info != nil && os.SameFile(stdinInfo, info) {
				log.Fatal("output matches standard input")
			}
		}
	}
	switch {
	case *journal:
		err = analyzer.LoadJournal(*unit, *boot)
	case analyzer.LogFile == "-":
		err = analyzer.scanArchive(os.Stdin, "stdin", analyzer.Now)
	default:
		err = analyzer.loadFile(analyzer.LogFile)
	}
	if err != nil {
		log.Fatal(err)
	}
	for _, path := range additional {
		if err := analyzer.loadFile(path); err != nil {
			log.Fatal(err)
		}
	}
	analyzer.reindex()
	analyzer.displayScan()
	switch {
	case *forensics || config.EnableAnalysis:
		analyzer.DisplayForensics()
	case *summary:
		analyzer.DisplaySummary()
	case *findErrors:
		analyzer.displayErrors()
	default:
		analyzer.DisplayTree()
	}
	if err := terminal.Flush(); err != nil {
		log.Fatalf("terminal output: %v", err)
	}
	if *exportJSON != "" {
		if err := analyzer.ExportJSON(*exportJSON); err != nil {
			log.Fatalf("JSON export: %v", err)
		}
	}
	if *exportCSV != "" {
		if err := analyzer.ExportCSV(*exportCSV); err != nil {
			log.Fatalf("CSV export: %v", err)
		}
	}
}
