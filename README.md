# go-logs — Lunar Edition 2.0.0

A Linux terminal tool for reviewing syslog files, rotated archives and the
systemd journal. All runtime code is in main.go. It uses Go 1.27 and the
standard library. Journal mode calls the system journalctl command.

## Build and test

```bash
go build -o go-logs main.go
go test ./...
go vet ./...
./go-logs -version
```

The optional race check uses the Go race detector and requires a supported
system with cgo and a C compiler.

```bash
go test -race ./...
```

## Try a local sample

This example supplies two current records on standard input. The first is
an error and the second is informational. Neither writes to the system log.

```bash
stamp=$(LC_ALL=C date '+%b %e %T')
printf '<11>%s host sshd[51]: authentication failed\n<14>%s host sshd[52]: ready\n' "$stamp" "$stamp" |
  ./go-logs -file - -find-errors -service '^sshd$'
```

Expect two scanned, one filtered and one retained. Use -file - for plain
text or journal JSON lines piped from another tool.

## Common commands

```bash
./go-logs -journal -days 7 -forensics
./go-logs -journal -unit sshd.service -boot 0 -find-errors
./go-logs -file /var/log/messages -summary
./go-logs -file /var/log/messages -files /var/log/messages.1,/var/log/messages.2.gz -analyze
./go-logs -journal -service '^sshd' -message '(?i)failed' -export-json summary.json -export-csv events.csv
./go-logs -config config.example.json -journal -days 2 -summary
./go-logs -help
```

The journal and system log files reflect the permissions of the caller.
An empty journal can indicate limited visibility. Try journalctl directly
under the same account to check what is visible.

## Input and parsing

- Without -file or -journal the program looks for a readable system log.
  Explicit paths must be clean absolute paths under /var/log. File access
  uses os.OpenRoot. Additional files are supplied with -files. Avoid listing
  the same events twice. There is no automatic deduplication.
- Files ending in .gz or .bz2 are decompressed in Go. The default on-disk
  limit is 100 MiB per file. The decoded limit for each file or stdin is
  20 times -max-size. Exceeding it aborts the report. Individual records
  must fit the 10 MiB scanner buffer. Journal reads have a five-minute deadline.
- Traditional syslog accepts English month names, an optional PRI prefix,
  a hostname and a service tag. The year is inferred from file modification
  time or scan time for stdin. Old or copied archives can have ambiguous years.
- ISO timestamps may include offsets and fractional seconds. RFC 5424
  requires a usable timestamp. Structured data stays in the message.
  Journal input uses one JSON object per line with __REALTIME_TIMESTAMP
  in microseconds. MESSAGE can be a string or byte array.
- The time window starts -days calendar days before the scan, default 30.
  A 24-hour future tolerance allows for clock skew. Times are displayed in
  the local zone. Use TZ=UTC for a common time zone across hosts.

## Selection and reporting

-service and -message accept Go regular expressions. Use ^ and $ for exact
matches. -level matches an explicit severity. Accepted short names are
emerg, alert, crit, err, warn, notice, info and debug.

-find-errors selects emergency through error. Without explicit severity,
it falls back to keyword matching. The filter can miss unusual wording.
An explicit PRI takes precedence over a bracketed level or message text.
Filters combine with logical AND and apply before the retention limit.

The scan line distinguishes blank, malformed or unsupported, out-of-window
and filtered lines. Use -verbose for parse diagnostics. Matched equals
retained plus dropped. The default cap is the newest 100000 matching
events. Equal timestamps favor later input lines. Storage is bounded by
record count, so large individual messages can still consume significant RAM.

| Option | Effect |
| --- | --- |
| -summary | Service counts and severity distribution |
| -forensics or -analyze | Summary, time span, error share, hourly counts and errors by service |
| -find-errors | Select errors and show the latest ten unless a report view is selected |
| -per-service | Latest rows per service and day in tree view, default 5 |
| -truncate, -full, -wrap | Control message display in the tree |
| -max-entries | Retention limit from 100 through 10000000 |
| -no-color | Disable color, also automatic for redirected output or NO_COLOR |
| -no-detect | Skip optional rsyslog detection |
| -info | Display parser and system log discovery settings |

## Exports and automation

JSON contains source names, scan accounting and retained summary statistics.
CSV contains all retained matching rows with RFC3339Nano timestamps.
Terminal row limits do not restrict exports. Control characters are replaced
with spaces. Keep original logs for exact byte-level analysis. Treat CSV
messages as untrusted text when importing them into a spreadsheet.

Use distinct input, configuration and report paths. Both exports use private
temporary files and atomic replacement. Each report is committed separately.
If the second report fails the first can still exist. Exit zero means the
scan completed, including an empty selection. Invalid options, configuration,
source reads or report writes return nonzero. Inspect malformed and dropped
counts before drawing conclusions.

## Editing the project

Copy config.example.json and adjust its values. Unknown keys, nulls and
invalid ranges are rejected. Explicit CLI flags override valid file settings.
Start with DefaultConfig for defaults, ParseAnyLine for format handling,
Selection.matches for filters and scan for shared input accounting.
The test suite includes generated archive data and a simulated journalctl.
It requires no access to production logs.

## License

GPL-3.0-only. See LICENSE.
