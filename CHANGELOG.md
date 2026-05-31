# Changelog

## [0.0.5] — 2026-05-31

### Added
- `POST /api/report` — CLI submits pre-computed scan reports, returns `201 {id, url}`
- `GET /api/report/{id}` — alias for `/report/{id}` under API prefix
- `GET /api/skills`, `GET /api/alternatives`, `POST /api/scan-upload` — stubs
- CORS middleware (all origins, GET/POST/OPTIONS)
- Request logging middleware (method, path, status, duration)
- Panic recovery middleware (returns JSON 500 on crash)
- `PostinstallHookRule` — parses `package.json` lifecycle scripts (Severity 50)

### Security
- HTTP read/write/idle timeouts on proxy and API servers (30s/60s/120s)
- Worker pool capped at max 64 goroutines
- Score clamped to 0–100 after boosts (was unbounded above 100)
- `crypto/rand.Read` error handled in UUID generation (panics on entropy exhaustion)
- Unix file mode sanitized on tar extraction (strips setuid/setgid with `&0755`)
- Symlinks skipped during `filepath.WalkDir` (prevents `/etc/shadow` leaks)
- Binary file detection (null-byte check) in scanner pool worker
- Extension filter applied in in-memory tarball scan
- Path traversal validation on `report.Load()` — rejects non-UUID IDs
- Request body size limit (1 MB) on all API POST endpoints
- Save failures now return HTTP 500 (was silently logged to stderr)
- Structured JSON error envelope on all API responses (`{"error": "..."}`)

### Rules
- **NetworkAccess**: removed bare `https?://` false-positive pattern; added `https.request`/`https.get`
- **Obfuscation**: Shannon entropy >4.5 required before flagging long lines (>500 chars)
- **ChildProcess**: added `fork()`, `execSync()`, `spawnSync()` patterns
- **DynamicEval**: added indirect eval `[0,eval]`, computed property `['eval']`, `setTimeout('...')`, `setInterval('...')`

### Changed
- `summarize()` aggregates by severity count (e.g. "2 critical, 1 high signal(s) detected")
- Shared HTTP client with connection pooling for proxy upstream (keep-alive, 100 idle connections, TLS session reuse)
- JSON field normalization: `report_id` → `id` across all structures and responses
- `report.Save()` errors propagate to API response (was silently logged)

### Fixed
- Report ID validation prevents directory traversal in `report.Load()`
- Test updated for new summarize output and score clamping

## [0.0.4-alpha] — 2026-05-27

### Fixed
- HTTP client timeout (30s) — prevents hang on slow upstream registry
- Response body size limit (100MB LimitReader) — prevents OOM on oversized tarballs
- Hop-by-hop header filter: TE, Trailer, Upgrade now stripped from forwarded responses

### Added
- Combination boost scoring: base64+eval +30, network+env +25
- Critical signal override: severity ≥ 80 → instant BLOCKED
- SHA256 tarball result caching with configurable TTL (`.safeskill/cache/{hash}.json`)
- JSON config file support (`.safeskill/config.json`) with CLI flag override merge
- ANSI color output for scan status (green SAFE, yellow WARNING, red BLOCKED)
- Interactive block prompt in proxy mode (`[f]orce  [a]bort`)
- Performance benchmarks: Walk, Pool, ExtractTarball, FullPipeline
- Edge case tests: 1000-file tar bomb, 50MB total size limit, concurrent proxy (10 goroutines), 500-file walk
- 9 combination boost table tests covering all pair combinations and critical override
- README: install guide, config schema, rule authoring, agent integration examples

## [0.0.3-alpha] — 2026-05-27

### Added
- HTTP API server on configurable port (9090) with graceful shutdown
- `POST /scan` — submit package path, returns full scan report JSON
- `POST /scan-install` — submit from proxy flow, returns compact `{report_id, action, risk}`
- `GET /report/{id}` — fetch past scan report by UUID v4
- Report persistence: JSON files on disk (`.safeskill/reports/{uuid}.json`)
- UUID v4 report IDs (replaced 8-byte hex) with RFC 4122 version/variant bits
- `Save(dir, *Report)` and `Load(dir, id)` functions on report package
- CLI: `safeskill api start [--port] [--reports-dir] [--workers]`
- CLI: `safeskill report <id>` — load and print saved report
- Proxy auto-persists scan reports to disk after every tarball intercept
- 9 unit tests covering API handlers (scan, scan-install, report, errors, config)
- 6 integration tests covering API pipeline (safe/suspicious scan, report round-trip, not found, disk persistence)

## [0.0.2-alpha] — 2026-05-27

### Added
- HTTP reverse proxy server with configurable port and upstream registry (`proxy start`)
- NPM tarball detection via URL pattern (`.tgz`, `.tar.gz`) and Content-Type header
- Streaming tar+gzip extraction with safety guards:
  - Zip-slip path traversal protection
  - Maximum extraction depth (10 levels)
  - Per-file size limit (1 MB)
  - Total extraction size limit (50 MB)
  - Symlink escape detection
- Scan pipeline integration: fetch upstream → extract → Walk → Pool → Aggregate → Classify
- Block behavior: HTTP 403 with JSON response body (`reason`, `status`, `risk`, `signals`, `report_id`)
- Allow behavior: forward original upstream response unmodified, hop-by-hop headers stripped
- Subcommand CLI dispatch (`scan` + `proxy start`) via stdlib `flag` with per-command flag sets
- Structured per-package logging to stderr (`[package] STATUS risk=N files=M`)
- 35 unit tests covering proxy components (tarball detection, extraction, response builders, pipeline)
- 5 integration tests (mock upstream, proxy start/stop, block/allow/passthrough verification)

## [0.0.1-alpha] — 2026-05-26

### Added
- Go module bootstrap (`safeskill`) with zero external dependencies
- Shared types package: `Rule` interface, `Signal` struct, severity constants
- 6 detection rules:
  - `ShellExec` — curl|sh, wget|bash, exec, spawn, child_process
  - `DynamicEval` — eval(), new Function()
  - `NetworkAccess` — fetch, axios, XMLHttpRequest, external URLs
  - `EnvAccess` — process.env, os.environ, getenv()
  - `Obfuscation` — base64 patterns, lines >500 characters
  - `PostinstallHook` — npm lifecycle scripts in package.json
- Rule registry (`BuiltinRules()`) for pluggable detection
- Scanner engine with concurrent worker pool (buffered channels, sync.WaitGroup)
- File traversal (`Walk`) with source extension filtering and size limits
- Signal aggregation with deduplication and severity-sorted output
- Decision engine: additive scoring → SAFE (0–29) / WARNING (30–69) / BLOCKED (70+)
- JSON report output with `report_id`, `risk`, `status`, `signals`, `summary`
- CLI: `safeskill scan <path>` with `--workers` and `--output` flags
- 42 unit tests across all rules + 8 boundary tests for classification + 2 integration scenarios
- Full test pass and zero vet warnings
