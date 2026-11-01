package main

import (
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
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
	MaxDays          int
	TruncateLength   int
	ShowFullLines    bool
	WrapLines        bool
	MaxLinesPerSvc   int
	ColorOutput      bool
	Verbose          bool
	EnableAnalysis   bool
	MaxFileSizeMB    int
	DetectRsyslog    bool
	MaxMemoryEntries int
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
	Timestamp time.Time
	Service   string
	Message   string
	Level     *LogLevel
	Host      *string
	PID       *string
	RawLine   string
}

func (e *LogEntry) IsError() bool {
	if e.Level != nil && (*e.Level).IsError() {
		return true
	}

	msgLower := strings.ToLower(e.Message)
	for indicator := range errorIndicatorsMap {
		if strings.Contains(msgLower, indicator) && !strings.Contains(msgLower, "no "+indicator) && !strings.Contains(msgLower, indicator+"_count=0") {
			return true
		}
	}
	return false
}

type LogParser struct {
	CurrentYear   int
	LastMonth     *int
	LastYear      int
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
		LastYear:    currentYear,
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

	cmd := exec.Command(rsyslogdPath, "-v")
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
	if len(line) < 20 {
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
				log.Printf("Failed to extract timestamp: %v", err)
			}
			continue
		}

		if timestamp.Before(cutoff) || timestamp.After(now.Add(maxTimeSkewHours*time.Hour)) {
			return nil, nil
		}

		entry := &LogEntry{
			Timestamp: timestamp,
			RawLine:   line,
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
				pid := value
				entry.PID = &pid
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

	timeParts := strings.Split(timeStr, ".")
	baseTime := timeParts[0]

	var microsec int64
	if len(timeParts) > 1 {
		micro, err := strconv.ParseInt(timeParts[1], 10, 64)
		if err == nil {
			microsec = micro
			if len(timeParts[1]) < 6 {
				microsec *= int64(math.Pow10(6 - len(timeParts[1])))
			}
		}
	}

	timeComponents := strings.Split(baseTime, ":")
	if len(timeComponents) != 3 {
		return time.Time{}, fmt.Errorf("invalid time format: %s", baseTime)
	}

	hour, err := strconv.Atoi(timeComponents[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid hour: %s", timeComponents[0])
	}

	minute, err := strconv.Atoi(timeComponents[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid minute: %s", timeComponents[1])
	}

	second, err := strconv.Atoi(timeComponents[2])
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid second: %s", timeComponents[2])
	}

	loc := time.Local
	timestamp := time.Date(year, time.Month(month), day, hour, minute, second, int(microsec*1000), loc)
	return timestamp, nil
}

func (p *LogParser) parseISOTimestamp(tsStr string) (time.Time, error) {
	tsStr = strings.Replace(tsStr, " ", "T", 1)

	formats := []string{
		"2006-01-02T15:04:05.999999Z",
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04:05-07:00",
		"2006-01-02T15:04:05.999999-07:00",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05.999999-0700",
	}

	for _, format := range formats {
		t, err := time.Parse(format, tsStr)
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
	p.LastMonth = &month
	p.LastYear = year
	return year
}

type LogStore struct {
	Entries      []*LogEntry
	ByDate       map[string]map[string][]*LogEntry
	Stats        *Statistics
	MemoryWarned bool
	ErrorIndex   []*LogEntry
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
		return s.Entries[i].Timestamp.Before(s.Entries[j].Timestamp)
	})

	for _, dateMap := range s.ByDate {
		for _, entries := range dateMap {
			sort.Slice(entries, func(i, j int) bool {
				return entries[i].Timestamp.Before(entries[j].Timestamp)
			})
		}
	}

	sort.Slice(s.ErrorIndex, func(i, j int) bool {
		return s.ErrorIndex[i].Timestamp.Before(s.ErrorIndex[j].Timestamp)
	})
}

func (s *LogStore) FindErrors(serviceFilter *regexp.Regexp, levelFilter *LogLevel, messageFilter *regexp.Regexp) []*LogEntry {
	if serviceFilter == nil && levelFilter == nil && messageFilter == nil {
		return s.ErrorIndex
	}

	var filtered []*LogEntry

	for _, entry := range s.ErrorIndex {
		if serviceFilter != nil && !serviceFilter.MatchString(entry.Service) {
			continue
		}

		if levelFilter != nil {
			if entry.Level == nil || *entry.Level != *levelFilter {
				continue
			}
		}

		if messageFilter != nil && !messageFilter.MatchString(entry.Message) {
			continue
		}

		filtered = append(filtered, entry)
	}

	return filtered
}

type SyslogAnalyzer struct {
	Config      Config
	LogFile     string
	Parser      *LogParser
	Store       *LogStore
	LinesRead   int
	EntriesRead int
}

func NewSyslogAnalyzer(logFile string, config Config) (*SyslogAnalyzer, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	if logFile != "" {
		if !isSafePath(logFile) {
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
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}

	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		resolvedPath = absPath
	}

	safeRoots := []string{
		"/var/log",
	}

	for _, root := range safeRoots {
		rel, err := filepath.Rel(root, resolvedPath)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)) {
			return true
		}
	}

	return false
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
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	file.Close()
	return true
}

func (a *SyslogAnalyzer) LoadLogs() error {
	if a.LogFile == "" {
		return errors.New("no log file specified")
	}

	if !fileExists(a.LogFile) {
		return fmt.Errorf("log file does not exist: %s", a.LogFile)
	}

	fileInfo, err := os.Stat(a.LogFile)
	if err != nil {
		return err
	}

	if fileInfo.Size() > int64(a.Config.MaxFileSizeMB)*1024*1024 {
		return fmt.Errorf("file too large (max: %d MB)", a.Config.MaxFileSizeMB)
	}

	now := time.Now()
	cutoff := now.AddDate(0, 0, -a.Config.MaxDays)

	file, err := os.Open(a.LogFile)
	if err != nil {
		return err
	}
	defer file.Close()

	var reader io.Reader = file

	switch {
	case strings.HasSuffix(a.LogFile, ".gz"):
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		defer gzReader.Close()
		reader = gzReader

	case strings.HasSuffix(a.LogFile, ".bz2"):
		reader = bzip2.NewReader(file)
	}

	reader = io.LimitReader(reader, int64(a.Config.MaxFileSizeMB)*1024*1024*20)
	scanner := bufio.NewScanner(reader)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 10*1024*1024)

	a.LinesRead = 0
	a.EntriesRead = 0
	a.Store = NewLogStore()

	samplingRate := 1
	if a.Config.MaxMemoryEntries > 0 && fileInfo.Size() > 100*1024*1024 {
		estimatedEntries := int(fileInfo.Size() / 200)
		if estimatedEntries > a.Config.MaxMemoryEntries {
			samplingRate = (estimatedEntries + a.Config.MaxMemoryEntries - 1) / a.Config.MaxMemoryEntries
			if a.Config.Verbose {
				log.Printf("Large file detected, sampling at 1:%d", samplingRate)
			}
		}
	}

	lineCount := 0
	for scanner.Scan() {
		a.LinesRead++
		lineCount++

		if samplingRate > 1 && lineCount%samplingRate != 0 {
			continue
		}

		line := scanner.Text()

		entry, err := a.Parser.ParseAnyLine(line, now, cutoff)
		if err != nil && a.Config.Verbose {
			log.Printf("Parse error: %v", err)
		}

		if entry != nil {
			if a.EntriesRead < a.Config.MaxMemoryEntries {
				a.Store.AddEntry(entry)
				a.EntriesRead++
			} else if !a.Store.MemoryWarned {
				a.Store.Stats.Truncated = true
				log.Printf("Warning: Memory limit reached (%d entries). Using sampled data.", a.Config.MaxMemoryEntries)
				a.Store.MemoryWarned = true
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}

	a.Store.SortAll()
	return nil
}

func (a *SyslogAnalyzer) DisplayTree() {
	if len(a.Store.ByDate) == 0 {
		fmt.Println("No logs to display")
		return
	}

	if a.Config.ColorOutput {
		fmt.Println("\033[1;34mSyslog Analysis Tree\033[0m")
		fmt.Println("\033[90m" + strings.Repeat("=", 50) + "\033[0m")
	} else {
		fmt.Println("Syslog Analysis Tree")
		fmt.Println(strings.Repeat("=", 50))
	}

	var dates []string
	for date := range a.Store.ByDate {
		dates = append(dates, date)
	}
	sort.Strings(dates)

	for _, date := range dates {
		if a.Config.ColorOutput {
			fmt.Printf("\n\033[1;33m%s\033[0m\n", date)
		} else {
			fmt.Printf("\n%s\n", date)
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
					fmt.Printf("%s\033[1;36m%s\033[0m \033[91m[errors: %d]\033[0m\n",
						prefix, service, errorCount)
				} else {
					fmt.Printf("%s\033[1;36m%s\033[0m\n", prefix, service)
				}
			} else {
				if errorCount > 0 {
					fmt.Printf("%s%s [errors: %d]\n", prefix, service, errorCount)
				} else {
					fmt.Printf("%s%s\n", prefix, service)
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

		a.displayLogEntry(entries[i], prefix, isLast, lastService)
	}

	if len(entries) > displayCount {
		overflow := len(entries) - displayCount
		errorCount := 0
		for i := displayCount; i < len(entries); i++ {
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
				fmt.Printf("%s\033[90m... (%d more logs, %d errors)\033[0m\n",
					connector, overflow, errorCount)
			} else {
				fmt.Printf("%s\033[90m... (%d more logs)\033[0m\n", connector, overflow)
			}
		} else {
			if errorCount > 0 {
				fmt.Printf("%s... (%d more logs, %d errors)\n", connector, overflow, errorCount)
			} else {
				fmt.Printf("%s... (%d more logs)\n", connector, overflow)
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
		fmt.Printf("%s%s[%s]%s %s%s%s%s\n",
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
				fmt.Printf("%s%s[%s]%s %s%s%s%s\n",
					prefix, grayStart(a.Config.ColorOutput), timeStr, grayEnd(a.Config.ColorOutput), colorStart, levelIndicator, line, colorEnd)
			} else {
				connector := "│      "
				if lastService && isLast {
					connector = "       "
				}
				fmt.Printf("%s%s%s%s%s\n", prefix[:1], connector, colorStart, line, colorEnd)
			}
		}
	} else {
		message := entry.Message
		truncation := ""
		if len(message) > a.Config.TruncateLength {
			message = message[:a.Config.TruncateLength]
			truncation = "..."
		}

		fmt.Printf("%s%s[%s]%s %s%s%s%s%s\n",
			prefix, grayStart(a.Config.ColorOutput), timeStr, grayEnd(a.Config.ColorOutput), colorStart, levelIndicator, message, truncation, colorEnd)
	}
}

func grayStart(enabled bool) string {
	if enabled {
		return "\033[90m"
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
		fmt.Println("No logs found")
		return
	}

	fmt.Println("\nSummary:")
	fmt.Printf("  Total entries: %d\n", a.Store.Stats.TotalEntries)
	fmt.Printf("  Unique services: %d\n", len(a.Store.Stats.UniqueServices))
	fmt.Printf("  Error count: %d\n", a.Store.Stats.ErrorCount)
	if a.Store.Stats.Truncated {
		fmt.Println("  WARNING: entry limit reached; totals are incomplete")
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
		return topServices[i].count > topServices[j].count
	})

	limit := 5
	if len(topServices) < limit {
		limit = len(topServices)
	}

	if limit > 0 {
		fmt.Printf("  Top services: ")
		for i := 0; i < limit; i++ {
			if i > 0 {
				fmt.Print(", ")
			}
			fmt.Printf("%s (%d)", topServices[i].name, topServices[i].count)
		}
		fmt.Println()
	}

	if len(a.Store.Stats.LevelCounts) > 0 {
		fmt.Println("  Level distribution:")

		var levels []LogLevel
		for level := range a.Store.Stats.LevelCounts {
			levels = append(levels, level)
		}
		sort.Slice(levels, func(i, j int) bool {
			return levels[i] < levels[j]
		})

		for _, level := range levels {
			count := a.Store.Stats.LevelCounts[level]
			fmt.Printf("    %s: %d\n", level, count)
		}
	}
}

func (a *SyslogAnalyzer) FindErrors(serviceFilterStr, levelFilterStr, messageFilterStr string) []*LogEntry {
	var serviceRegex *regexp.Regexp
	var err error

	if serviceFilterStr != "" {
		serviceRegex, err = regexp.Compile(serviceFilterStr)
		if err != nil {
			log.Printf("Invalid service regex: %v", err)
			return []*LogEntry{}
		}
	}

	var levelFilter *LogLevel
	if levelFilterStr != "" {
		if level, ok := ParseLogLevel(levelFilterStr); ok {
			levelFilter = &level
		} else {
			log.Printf("Invalid level: %s", levelFilterStr)
			return []*LogEntry{}
		}
	}

	var messageRegex *regexp.Regexp
	if messageFilterStr != "" {
		messageRegex, err = regexp.Compile(messageFilterStr)
		if err != nil {
			log.Printf("Invalid message regex: %v", err)
			return []*LogEntry{}
		}
	}

	return a.Store.FindErrors(serviceRegex, levelFilter, messageRegex)
}

func (a *SyslogAnalyzer) ExportJSON(filename string) error {
	exportData := map[string]interface{}{
		"metadata": map[string]interface{}{
			"exported_at":   time.Now().Format(time.RFC3339),
			"log_file":      a.LogFile,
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

	jsonData, err := json.MarshalIndent(exportData, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filename, jsonData, 0600)
}

func (a *SyslogAnalyzer) ExportCSV(filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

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
			entry.Timestamp.Format(time.RFC3339),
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

func main() {
	var (
		logFile        = flag.String("file", "", "log file path")
		maxDays        = flag.Int("days", defaultMaxDays, "days to analyze")
		truncate       = flag.Int("truncate", defaultTruncate, "truncate length")
		fullLines      = flag.Bool("full", false, "show full lines")
		wrapLines      = flag.Bool("wrap", false, "wrap long lines")
		linesPerSvc    = flag.Int("per-service", defaultLinesPerSvc, "lines per service")
		noColor        = flag.Bool("no-color", false, "disable color output")
		verbose        = flag.Bool("verbose", false, "verbose output")
		summary        = flag.Bool("summary", false, "show summary")
		systemInfo     = flag.Bool("info", false, "show system info")
		enableAnalysis = flag.Bool("analyze", false, "enable analysis")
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

	flag.Parse()

	config := DefaultConfig()
	if *configFile != "" {
		config = loadConfig(*configFile)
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
	config.EnableAnalysis = config.EnableAnalysis || *summary || *forensics || *exportJSON != "" || *exportCSV != ""

	if err := config.Validate(); err != nil {
		log.Fatalf("Invalid configuration: %v", err)
	}

	if *systemInfo {
		fmt.Println("System Information:")
		fmt.Println("  Log parser ready")
		fmt.Println("  Default paths:", strings.Join(defaultLogPaths, ", "))
		fmt.Println("  Rsyslog detection:", config.DetectRsyslog)
		if config.DetectRsyslog {
			version, err := detectRsyslogVersion()
			if err != nil {
				fmt.Printf("  Rsyslog detection failed: %v\n", err)
			} else {
				fmt.Printf("  Rsyslog version: %d\n", version)
			}
		}
		return
	}

	analyzer, err := NewSyslogAnalyzer(*logFile, config)
	if err != nil {
		log.Fatal(err)
	}

	if err := analyzer.LoadLogs(); err != nil {
		log.Fatal(err)
	}

	if *extraFiles != "" {
		if err := analyzer.LoadAdditionalFiles(strings.Split(*extraFiles, ",")); err != nil {
			log.Fatal(err)
		}
	}
	if *forensics {
		analyzer.DisplayForensics()
	} else if *findErrors {
		errors := analyzer.FindErrors(*serviceFilter, *levelFilter, *messageFilter)
		if len(errors) > 0 {
			fmt.Printf("\nFound %d error logs:\n", len(errors))
			showCount := 10
			if len(errors) < showCount {
				showCount = len(errors)
			}
			for i := len(errors) - showCount; i < len(errors); i++ {
				entry := errors[i]
				preview := entry.Message
				if len(preview) > 100 {
					preview = preview[:100] + "..."
				}
				fmt.Printf("  %s [%s] %s\n",
					entry.Timestamp.Format("15:04:05"), entry.Service, preview)
			}
		} else {
			fmt.Println("No error logs found matching the filters")
		}
	} else if *summary {
		analyzer.DisplaySummary()
	} else {
		analyzer.DisplayTree()
	}

	if *exportJSON != "" {
		if err := analyzer.ExportJSON(*exportJSON); err != nil {
			log.Printf("Failed to export JSON: %v", err)
		} else {
			log.Printf("Exported to %s", *exportJSON)
		}
	}

	if *exportCSV != "" {
		if err := analyzer.ExportCSV(*exportCSV); err != nil {
			log.Printf("Failed to export CSV: %v", err)
		} else {
			log.Printf("Exported to %s", *exportCSV)
		}
	}
}

func loadConfig(filename string) Config {
	config := DefaultConfig()

	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("Warning: Could not read config file: %v", err)
		return config
	}

	var configMap map[string]interface{}
	if err := json.Unmarshal(data, &configMap); err != nil {
		log.Printf("Warning: Invalid config JSON: %v", err)
		return config
	}

	if val, ok := configMap["max_days"].(float64); ok && val >= 1 && val <= 3650 {
		config.MaxDays = int(val)
	}
	if val, ok := configMap["truncate_length"].(float64); ok && val >= 10 && val <= 1000 {
		config.TruncateLength = int(val)
	}
	if val, ok := configMap["max_lines_per_service"].(float64); ok && val >= 1 && val <= 1000 {
		config.MaxLinesPerSvc = int(val)
	}
	if val, ok := configMap["max_file_size_mb"].(float64); ok && val >= 1 && val <= 10240 {
		config.MaxFileSizeMB = int(val)
	}
	if val, ok := configMap["max_memory_entries"].(float64); ok && val >= 100 && val <= 10000000 {
		config.MaxMemoryEntries = int(val)
	}

	if val, ok := configMap["show_full_lines"].(bool); ok {
		config.ShowFullLines = val
	}
	if val, ok := configMap["wrap_lines"].(bool); ok {
		config.WrapLines = val
	}
	if val, ok := configMap["color_output"].(bool); ok {
		config.ColorOutput = val
	}
	if val, ok := configMap["verbose"].(bool); ok {
		config.Verbose = val
	}
	if val, ok := configMap["enable_analysis"].(bool); ok {
		config.EnableAnalysis = val
	}
	if val, ok := configMap["use_rsyslog_detection"].(bool); ok {
		config.DetectRsyslog = val
	}

	return config
}

func (a *SyslogAnalyzer) LoadAdditionalFiles(paths []string) error {
	now := time.Now()
	cutoff := now.AddDate(0, 0, -a.Config.MaxDays)
	for _, path := range paths {
		if !isSafePath(path) {
			return fmt.Errorf("unsafe path: %s", path)
		}
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("not a regular file: %s", path)
		}
		if info.Size() > int64(a.Config.MaxFileSizeMB)*1024*1024 {
			return fmt.Errorf("file exceeds limit: %s", path)
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		var reader io.Reader = file
		var gz *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			gz, err = gzip.NewReader(file)
			if err != nil {
				file.Close()
				return err
			}
			reader = gz
		}
		if strings.HasSuffix(path, ".bz2") {
			reader = bzip2.NewReader(file)
		}
		scanner := bufio.NewScanner(io.LimitReader(reader, int64(a.Config.MaxFileSizeMB)*1024*1024*20))
		scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)
		for scanner.Scan() {
			a.LinesRead++
			entry, err := a.Parser.ParseAnyLine(scanner.Text(), now, cutoff)
			if err != nil {
				if a.Config.Verbose {
					log.Printf("parse %s: %v", path, err)
				}
				continue
			}
			if entry == nil {
				continue
			}
			if a.EntriesRead >= a.Config.MaxMemoryEntries {
				a.Store.Stats.Truncated = true
				continue
			}
			a.Store.AddEntry(entry)
			a.EntriesRead++
		}
		err = scanner.Err()
		if gz != nil {
			gz.Close()
		}
		file.Close()
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
	}
	a.Store.SortAll()
	return nil
}

var rfc5424Pattern = regexp.MustCompile(`^<([0-9]{1,3})>([1-9][0-9]*)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$`)

func (p *LogParser) ParseAnyLine(line string, now, cutoff time.Time) (*LogEntry, error) {
	if strings.HasPrefix(line, "{") {
		var data map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &data) == nil {
			var message, unit, identifier, host, pid, priority, ts string
			json.Unmarshal(data["MESSAGE"], &message)
			json.Unmarshal(data["SYSLOG_IDENTIFIER"], &identifier)
			json.Unmarshal(data["_SYSTEMD_UNIT"], &unit)
			json.Unmarshal(data["_HOSTNAME"], &host)
			json.Unmarshal(data["_PID"], &pid)
			json.Unmarshal(data["PRIORITY"], &priority)
			json.Unmarshal(data["__REALTIME_TIMESTAMP"], &ts)
			if message != "" {
				micros, err := strconv.ParseInt(ts, 10, 64)
				if err != nil {
					return nil, nil
				}
				stamp := time.UnixMicro(micros)
				if stamp.Before(cutoff) || stamp.After(now.Add(24*time.Hour)) {
					return nil, nil
				}
				service := identifier
				if service == "" {
					service = unit
				}
				if service == "" {
					service = "journal"
				}
				e := &LogEntry{Timestamp: stamp, Service: service, Message: message, RawLine: line}
				if host != "" {
					e.Host = &host
				}
				if pid != "" {
					e.PID = &pid
				}
				if n, err := strconv.Atoi(priority); err == nil && n >= 0 && n <= 7 {
					level := []LogLevel{LevelEmergency, LevelAlert, LevelCritical, LevelError, LevelWarning, LevelNotice, LevelInfo, LevelDebug}[n]
					e.Level = &level
				}
				return e, nil
			}
		}
	}
	if m := rfc5424Pattern.FindStringSubmatch(line); m != nil {
		pri, _ := strconv.Atoi(m[1])
		if pri > 191 {
			return nil, nil
		}
		stamp, err := time.Parse(time.RFC3339Nano, m[3])
		if err != nil {
			return nil, nil
		}
		if stamp.Before(cutoff) || stamp.After(now.Add(24*time.Hour)) {
			return nil, nil
		}
		e := &LogEntry{Timestamp: stamp, Service: m[5], Message: m[8], RawLine: line}
		if m[4] != "-" {
			host := m[4]
			e.Host = &host
		}
		if m[6] != "-" {
			pid := m[6]
			e.PID = &pid
		}
		level := []LogLevel{LevelEmergency, LevelAlert, LevelCritical, LevelError, LevelWarning, LevelNotice, LevelInfo, LevelDebug}[pri%8]
		e.Level = &level
		return e, nil
	}
	return p.ParseLine(line, now, cutoff)
}

func (a *SyslogAnalyzer) DisplayForensics() {
	a.DisplaySummary()
	fmt.Println("\nHourly distribution:")
	for h, count := range a.Store.Stats.HourlyCounts {
		fmt.Printf("  %02d:00 %8d %s\n", h, count, strings.Repeat("#", min(50, count/10)))
	}
	fmt.Println("\nError concentration:")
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
		fmt.Printf("  %-30s %d\n", e.Service, e.Count)
	}
	if a.Store.Stats.Truncated {
		fmt.Println("WARNING: stored records capped; forensic counts are incomplete")
	}
}
