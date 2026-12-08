# Changelog

## [1.0.0] — 2026-12-08

### Security
- **Report path traversal fix:** Enforced strict lowercase UUID v4 + containment checks in `report.Save` and `report.Load`; `GET /report/{id}` returns `400` on invalid IDs.
- **No HTTP registry downgrade:** Removed `http://registry.npmjs.org/` downgrade in `proxy setup`; upstream remains HTTPS and sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) are stripped on non-HTTPS upstreams and cross-host redirects (`https -> http` redirects refused).
- **Loopback API + Bearer Auth:** API & proxy default to `127.0.0.1`; API enforces per-session `crypto/rand` bearer auth, `Host` validation, strict `Origin` allowlisting, `1 MB` body limits, and HTTP server timeouts.
- **Fail-closed posture:** Aborts on malformed `.safeskill/config.json` or invalid `cache.ttl`; blocks `.tgz` URLs with unrecognized `Content-Type` by default (`--allow-unknown-type` opt-in); propagates `WalkDir`/read errors and counts skipped entries.
- **Resource & integrity hardening:** Bounded proxy concurrency (`MaxConcurrentScans`), in-flight byte budget (`MaxInFlightBytes`), `0700`/`0600` report/cache permissions, token redaction in report signals/snippets, and HMAC-SHA256 cache verification.
- **npm packaging integrity:** Added `SHA256SUMS` verification in `install.js` and cross-platform `bin/safeskill.js` shim.

### Added
- **Manifest & lifecycle intelligence (`internal/manifest/`):** Structural `package.json` parsing (ignores metadata URLs; scans `preinstall`–`prepublishOnly` hooks including `node -e`, `curl|python`, `iwr|iex`, and local script targets).
- **Capability vs. threat correlation:** Added `SensitiveCredAccess` (`SS-CRED-001`), `SuspiciousEndpoint` (`SS-NET-002`), `CIWorkflowAbuse` (`SS-CI-001`), `PythonExecRisk` (`SS-PY-001`), JS comment stripping, benign `process.env` allowlist (`NODE_ENV`, `CI`, etc.), and same-file correlation scoring with `FileConfig.Rules` overrides.
- **Obfuscation, decoding & large-file defense:** Charset-gated Shannon entropy (`ObfuscationRule`), minified bundle path awareness, bounded decode-and-rescan (`\xNN`, `\uNNNN`, `fromCharCode`, `atob`/`Buffer.from`, string concat), 8 KB binary sniff, and `>1 MB` `OversizedFile` head+tail scanning.
- **Forensics, CI & formats:** Per-file `line`/`col`/`snippet`/`count` in `Signal` and `Report`, `.safeskill/allow.json` expiring suppressions, `--format {json,pretty,sarif}` (SARIF 2.1.0), `--explain`, `--fail-on` exit codes (`0/1/2/3`), and unified `.safeskill/config.json` loading.
- **Proxy wrap improvements:** Scoped env-var injection (`npm_config_registry`, `npm_config_replace_registry_host=always`) without mutating `~/.npmrc`, plus lockfile/`.npmrc` warnings.
- **Testing & CI:** 34-fixture MITRE ATT&CK / OWASP dual-axis corpus (`100%` recall, `0%` benign FP), multi-pipeline adversarial mutation harness, native Go fuzz targets, and `.github/workflows/ci.yml`.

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
