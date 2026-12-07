# go-logs — Lunar Edition

Linux syslog and systemd journal forensic analyzer. Standard library only, single main.go. Target Go 1.27; tested with Go 1.23.2.

## Build

```sh
go build -o go-logs main.go
go test main.go main_test.go
```

## Usage

```sh
./go-logs -journal -days 7 -forensics
./go-logs -journal -unit sshd.service -boot 0 -find-errors
./go-logs -file /var/log/messages -summary
./go-logs -file /var/log/messages -files /var/log/messages.1 -forensics
./go-logs -journal -export-json summary.json -export-csv events.csv
./go-logs -help
```

Journal access depends on system permissions. Explicit file paths remain restricted to /var/log. Gzip and bzip2 are supported. The newest records are retained using a bounded min-heap; statistics describe retained records, not all scanned records. Truncation is reported. JSON exports summaries; CSV exports retained events. Terminal controls are sanitized, and redirected output disables color. The NO_COLOR environment variable also disables color.

Journal reads have a five-minute deadline. File rotation discovery is not automatic across all archives; specify additional files with -files. Error classification uses explicit severity when present, otherwise keyword heuristics. RFC 5424 structured data remains part of the message. Memory is bounded by entry count, not total bytes.

License: GPL-3.0-only.
