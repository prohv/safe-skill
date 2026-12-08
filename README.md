# SafeSkill CLI

**Local security gateway for package installations.**

Intercept, scan, and block malicious packages at install time — offline-first, deterministic, zero external dependencies. Proxy mode streams tarballs entirely in-memory with bounded concurrency and memory budgets. Written in pure Go (stdlib only).

## Installation

### npm (recommended)

```bash
npm install safe-skill-cli
safe-skill scan ./path/to/package
```

The npm package ships platform binaries for Windows, macOS, and Linux. On `postinstall`, `install.js` verifies `bin/SHA256SUMS` (when present) and copies the platform binary (`bin/safeskill` or `bin/safeskill.exe`), invoked cross-platform via `bin/safeskill.js`.

### Build from source

```bash
git clone <repo-url>
cd safe-skill
go build ./cmd/safeskill/
```

Requires Go 1.25.2 or later.

## Quick Start

```bash
# Scan a local package directory (JSON, pretty, or SARIF 2.1.0)
safeskill scan ./some-package --format pretty --explain

# Intercept live npm installs with scoped env vars (leaves ~/.npmrc untouched)
safeskill proxy wrap -- npm install express

# Intercept with lifecycle (setup → Ctrl+C → teardown)
safeskill proxy run

# Authenticated loopback REST API for agent/CI integration
safeskill api start
```

## How It Works

### 1. Three Operational Modes

SafeSkill runs in three independent modes, each sharing the same core scanner and correlation engine:

| Mode | Command | Purpose |
|------|---------|---------|
| **Standalone Scan** | `safeskill scan <path>` | Offline directory scan — supports JSON, pretty, SARIF 2.1.0, suppressions, and CI exit codes |
| **Proxy Interception** | `safeskill proxy start/run/wrap` | Loopback HTTP reverse proxy (`127.0.0.1:8080`) that intercepts `.tgz`/`.tar.gz` traffic over HTTPS upstream |
| **API Server** | `safeskill api start` | Bearer-authenticated loopback REST API (`127.0.0.1:9090`) for agent, CI, and programmatic integration |

```
┌──────────────────────────────────────────────────────────────────────────┐
│                          safeskill CLI                                   │
│  cmd/safeskill/main.go — flag-based subcommand dispatch                  │
│                                                                          │
│  ┌──────────┐  ┌──────────────────┐  ┌────────────┐  ┌───────────────┐   │
│  │ scan     │  │ proxy            │  │ api        │  │ report <id>   │   │
│  │ <path>   │  │ start/run/wrap/  │  │ start      │  │               │   │
│  │          │  │ setup/tear       │  │            │  │               │   │
│  └────┬─────┘  └────────┬─────────┘  └──────┬─────┘  └───────┬───────┘   │
│       │                 │                   │                │           │
│       ▼                 ▼                   ▼                ▼           │
│  ┌──────────┐     ┌──────────┐        ┌────────┐      ┌──────────┐       │
│  │ scanner/ │     │  proxy/  │        │  api/  │      │ report/  │       │
│  │ manifest/│     └──────────┘        └────────┘      └──────────┘       │
│  └──────────┘           │                    │               │           │
│       └─────────────────┴──── engine/ ───────┘───────────────┘           │
│                              │                                           │
│                         ┌────┴──────┐                                    │
│                         │  rules/   │                                    │
│                         │ (10 rules)│                                    │
│                         └───────────┘                                    │
└──────────────────────────────────────────────────────────────────────────┘
```

### 2. Data Flow: Standalone Scan

```
safeskill scan ./some-package
  │
  ├─ 1. scanner.WalkDetailed(root, 1MB)
  │      → Recursively walks tree (fail-closed on fs errors; tracks skipped counts)
  │      → Extensions: .js, .mjs, .cjs, .ts, .tsx, .sh, .bash, .ps1, .py, .yml, .yaml
  │      → Basenames & scripts: Dockerfile, Makefile, and extensionless shebang (#!) files
  │      → Skips: node_modules/, .git/, .safeskill/, symlinks, NUL-byte binaries (8 KB sniff)
  │      → Files > 1 MB: flagged (SS-HYG-001) + head/tail scanned (256 KB + 256 KB)
  │
  ├─ 2. scanner.NewPool(workers, rules).RunWithRoot(root, files)
  │      → package.json routed to manifest.ScanPackageJSON() (ignores metadata URLs; scans scripts)
  │      → Other .json files skipped as pure data
  │      → JS/TS comments (// and /* */) blanked before code rules
  │      → Runs 10 precompiled []byte rules with literal prefilters + bounded decode-and-rescan
  │      → Records {RuleID, Rule, Kind, CWE, File, Line, Col, Snippet, Count, DecodedFrom}
  │
  ├─ 3. scanner.Aggregate(results)
  │      → Preserves per-file findings grouped by (RuleID, File, DecodedFrom) with hit counts
  │      → Applies active suppressions from .safeskill/allow.json
  │
  ├─ 4. engine.Score(signals, ruleWeights)
  │      → Applies optional .safeskill/config.json rule weight overrides
  │      → Same-file capability + threat correlation boosts
  │      → Critical override (severity ≥ 80 → score = 100)
  │
  ├─ 5. engine.Classify(score)
  │      → 0–29: SAFE, 30–69: WARNING, 70+: BLOCKED (or custom threshold)
  │
  └─ 6. report.New(signals, score, status)
         → UUID v4 report ID, schema/tool/ruleset versions, UTC timestamp, duration, secret redaction
         → Outputs JSON (--format json), human summary (--format pretty), or SARIF 2.1.0 (--format sarif)
         → Exits 0 (pass), 1 (warning with --fail-on warning), 2 (blocked), or 3 (error)
```

### 3. Data Flow: Proxy Interception

```
npm install malicious-package
  │
  ▼  HTTP request to 127.0.0.1:8080 (upstream remains https://registry.npmjs.org)
  │
safeskill proxy (127.0.0.1:8080)
  │
  ├─ 1. handler(w, r) intercepts every request
  │      → Strips Authorization/Cookie/Proxy-Authorization on non-HTTPS upstreams or cross-host redirects
  │      → Refuses https → http downgrade redirects; pooled http.Transport with TLS 1.2+
  │
  ├─ 2. isTarballURL(r.URL.Path)
  │      → Checks .tgz / .tar.gz suffix (NO → ReverseProxy passthrough unmodified)
  │
  ├─ 3. Fetch tarball from upstream registry (30s timeout, 100 MB cap)
  │
  ├─ 4. isTarballContent(resp)
  │      → Unrecognized Content-Type on 200 OK → fail-closed HTTP 403 JSON (unless --allow-unknown-type)
  │
  ├─ 5. Cache lookup (.safeskill/cache/{sha256}.json)
  │      → Verified via entry Hash match + HMAC-SHA256 (.hmac.key, 0600 perms)
  │
  ├─ 6. ScanTarballInMemoryWithWeights(body, workers, ruleWeights)
  │      → Bounded by MaxConcurrentScans semaphore (default 4) & MaxInFlightBytes (256 MB → 503)
  │      → Streams gzip → tar entries in-memory; skips non-source files unless extensionless shebang
  │      → Enforces zip-slip, depth ≤ 10, 50 MB total cap, and 256 KB head+tail scan on >1 MB entries
  │      → Runs same ScanBytes → Aggregate → Score → Classify → Report pipeline
  │
  ├─ 7. Store HMAC-signed cache entry & persist report (0700 dirs / 0600 files)
  │
  └─ 8. Enforce decision: HTTP 403 JSON on BLOCKED, or forward original tarball with hop-by-hop stripped
```

### 4. Data Flow: API Server

```
safeskill api start → listens on 127.0.0.1:9090 (prints per-session bearer token)

Security middleware:
  ├─ Host header validation (loopback / configured host only — blocks DNS rebinding)
  ├─ Explicit Origin allowlist (rejects unapproved browser origins; no wildcard CORS)
  ├─ Constant-time Authorization: Bearer <token> check (401 on missing/invalid)
  └─ 1 MB http.MaxBytesReader body cap + HTTP server timeouts

POST /scan                  POST /scan-install          GET /report/{id}
  │                           │                           │
  ├─ Decode {path}            ├─ Decode {path}            ├─ Validate UUID v4 (400 if invalid)
  ├─ proxy.RunScan(path)      ├─ proxy.RunScan(path)      ├─ report.Load(dir, id)
  ├─ report.Save(report)      ├─ report.Save(report)      └─ JSON encoded Report (404 if missing)
  └─ full Report JSON         └─ {report_id, action, risk}
```

### 5. Detection Pipeline (Core Components)

| Component | Package | File | Responsibility |
|-----------|---------|------|----------------|
| `WalkDetailed()` | `scanner/` | `traversal.go` | Fail-closed dir walk, extension/shebang filter, skip & oversized tracking |
| `Pool.RunWithRoot()` | `scanner/` | `pool.go` | 8 KB binary sniff, worker pool (`1..64`), read-error collection |
| `ScanBytes()` | `scanner/` | `scan.go` | Manifest routing, JS comment stripping, rules + decode-rescan, `line:col`/snippet |
| `ScanPackageJSON()` | `manifest/` | `manifest.go` | Structural `package.json` lifecycle script analysis (`preinstall`..`prepublishOnly`) |
| `DecodeAndNormalize()` | `rules/` | `decode.go` | Bounded decoder (`\xNN`, `\uNNNN`, `fromCharCode`, `atob`/`Buffer.from`, concat) |
| `Aggregate()` | `scanner/` | `aggregator.go` | Per-file dedup `(RuleID, File, DecodedFrom)` with occurrence counts |
| `Score()` | `engine/` | `boosts.go` | Rule weight overrides + same-file capability/threat correlation + critical override |
| `Classify()` | `engine/` | `decision.go` | Threshold classification (`SAFE` / `WARNING` / `BLOCKED`) |
| `Report{}` | `report/` | `report.go`, `sarif.go` | UUID v4 validation, metadata, token redaction, JSON & SARIF 2.1.0, `0600` Save/Load |

### 6. Detection Rules (10 Built-in + Manifest)

| ID | Rule | Kind | Severity | CWE | Patterns / Behavior |
|----|------|------|----------|-----|---------------------|
| `SS-EXEC-001` | **ShellExec** | Threat | 80 (Critical) | `CWE-78` | `curl`/`wget` piped to `sh`/`bash`/`python`/`node`/`perl`/`ruby`/`php`, `bash -c`, PowerShell `iwr \| iex` |
| `SS-CI-001` | **CIWorkflowAbuse** | Threat | 80 (Critical) | `CWE-94` | `.github/workflows/*.yml`: `pull_request_target` + PR head checkout, or pipe-to-shell |
| `SS-EVAL-001` | **DynamicEval** | Capability | 50 (High) | `CWE-94` | `eval(`, `new Function(` (also catches obfuscated bracket sinks after decoding) |
| `SS-CRED-001` | **SensitiveCredAccess** | Threat | 50 (High) | `CWE-522` | `.npmrc`, `.ssh/id_*`, `.aws/credentials`, `/etc/passwd`, `/etc/shadow`, `.git-credentials` |
| `SS-NET-002` | **SuspiciousEndpoint** | Threat | 50 (High) | `CWE-200` | Discord/Slack webhooks, Telegram bot API, Pastebin, `webhook.site`, ngrok, raw IPv4 HTTP URLs |
| `SS-PY-001` | **PythonExecRisk** | Threat | 50 (High) | `CWE-94` | `.py`: `pickle.loads`, `marshal.loads`, `subprocess.*(shell=True)`, `setup.py` `cmdclass=` |
| `SS-OBF-001` | **Obfuscation** | Threat | 30 (Medium) | `CWE-506` | Charset-gated Shannon entropy (`>=4.2`), `>500`-char lines (skipped on `.min.js`/`dist/`/`build/`); ignores SRI hashes & data URIs |
| `SS-PROC-001` | **ChildProcess** | Capability | 20 (Low) | `CWE-78` | `exec(`, `spawn(`, `child_process` |
| `SS-NET-001` | **NetworkAccess** | Capability | 15 (Low) | `CWE-200` | `fetch(`, `axios`, `XMLHttpRequest`, `require('http'|'https'|'net'|'dgram'|'dns')`, `dns.resolve` (ignores passive URLs/JSON metadata) |
| `SS-ENV-001` | **EnvAccess** | Capability | 15 (Low) | `CWE-200` | `process.env`, `os.environ`, `getenv(`, `$ENV{` (allowlists benign `NODE_ENV`, `CI`, `DEBUG`, `PORT`, `HOST`, `TZ`, `LANG`, etc.) |

Additional dynamic rules emitted during scanning: `SS-MAN-000` (`MalformedManifest`), `SS-HOOK-002` (`LifecycleInlineExec`), `SS-HOOK-003` (`LifecycleRemoteFetch`), `SS-OBF-002` (decoded obfuscation sink), and `SS-HYG-001` (`OversizedFile`).

### 7. Tarball Extraction & Proxy Safety Guards

Applied during proxy-mode tarball streaming (`internal/proxy/scan_inmem.go`, `server.go`):

| Guard | Limit | Implementation |
|-------|-------|----------------|
| Zip-slip protection | — | `isSubPath()` verifies archive entry paths stay inside root |
| Max extraction depth | 10 levels | `relDepth()` counts path separators from root |
| Per-file size handling | 1 MB | Oversized source entries emit `SS-HYG-001` and stream-scan 256 KB head + 256 KB tail |
| Total extraction limit | 50 MB | Cumulative `totalRead` tracker fails closed on overflow |
| Scan concurrency & RAM | 4 scans / 256 MB | `scanSem` semaphore + `inFlightBytes` atomic budget (`503` on saturation) |
| HTTP client & TLS | 30s / TLS 1.2+ | Pooled `http.Transport`, `MinVersion: tls.VersionTLS12`, 100 MB response `LimitReader` |
| Safe redirects & auth | — | Refuses `https → http` downgrade; strips `Authorization`/`Cookie` on non-HTTPS or cross-host redirects |
| Hop-by-hop header strip | 7 headers | `Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Proxy-*` |

### 8. Caching System

| Property | Detail |
|----------|--------|
| **Cache key** | SHA256 hash of full tarball body |
| **Storage location** | `.safeskill/cache/{sha256hash}.json` (`0700` dir, `0600` files) |
| **Integrity** | Verified via `entry.Hash == hash` and HMAC-SHA256 using `.safeskill/cache/.hmac.key` (`0600`) |
| **Default TTL** | 24 hours (`0` = disabled) |
| **Pruning** | `Cache.Prune()` runs on startup, removing expired `.json` entries while keeping `.hmac.key` |

### 9. Scoring & Decision Model

```
Base score = ∑(effective severity of each unique RuleID, applying .safeskill/config.json overrides)

Same-file capability + threat correlation boosts:
  Obfuscation + DynamicEval                           → +30
  EnvAccess + (NetworkAccess | SuspiciousEndpoint)    → +40
  SensitiveCredAccess + (Network | Eval)              → +40
  DynamicEval + (SuspiciousEndpoint | Net+Env)        → +25

Critical override:
  Any active signal with severity ≥ 80                → score = 100 (instant BLOCKED)

Final classification:
   0–29   → SAFE     (green)   — exit 0 / forwarded to npm
  30–69   → WARNING  (yellow)  — exit 0 (or 1 with --fail-on warning) / forwarded with logged report
  70+     → BLOCKED  (red)     — exit 2 / HTTP 403 in proxy mode
```

## Commands Reference

### `scan <path>`

Scan a local directory for malicious patterns.

```bash
safeskill scan ./path/to/package --format pretty --explain --output report.json
```

| Flag | Default | Description |
|------|---------|-------------|
| `--workers` | auto (`min(CPU,16)`) | Number of concurrent scan workers |
| `--output` | "" | Write report to file path (`0600`) |
| `--format` | `json` | Output format: `json` \| `pretty` \| `sarif` |
| `--explain` | false | Print detailed signal/location/suppression breakdown |
| `--fail-on` | `blocked` | Exit non-zero threshold: `none` \| `warning` \| `blocked` (`0` pass, `1` warn, `2` block, `3` error) |

### `proxy start`

Start the HTTP reverse proxy (blocking, Ctrl+C to stop).

```bash
safeskill proxy start --port 8080 --upstream https://registry.npmjs.org
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | `127.0.0.1` | Proxy listen host |
| `--port` | 8080 | Proxy listen port |
| `--upstream` | https://registry.npmjs.org | Upstream npm registry URL |
| `--threshold` | 0 | Override block threshold (0 = engine default 70) |
| `--workers` | auto (`min(CPU,16)`) | Number of scan workers |
| `--allow-unknown-type` | false | Allow `.tgz` URLs with unrecognized Content-Type without scanning |

### `proxy run`

Setup npm config → start proxy → wait for Ctrl+C → teardown npm config. Single-command lifecycle.

```bash
safeskill proxy run --port 8080
```

Accepts the same flags as `proxy start`.

### `proxy wrap -- <npm command>`

Inject scoped `npm_config_*` env vars (`npm_config_registry`, `npm_config_replace_registry_host=always`) → warn on external lockfile/scoped registries → start proxy → run command → stop proxy (leaves global `~/.npmrc` untouched).

```bash
safeskill proxy wrap -- npm install express
safeskill proxy wrap -- npm install react axios lodash
```

Accepts the same flags as `proxy start` before the `--` separator.

### `proxy setup` / `proxy tear`

```bash
safeskill proxy setup    # npm config set registry=http://127.0.0.1:8080/ (upstream remains HTTPS)
safeskill proxy tear     # npm config delete registry proxy https-proxy
```

Manual configuration management. Use when you want to control the proxy lifecycle yourself.

### `api start`

Start the authenticated loopback REST API server for agent/CI integration (prints per-session bearer token at startup).

```bash
safeskill api start --port 9090 --reports-dir .safeskill/reports
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | `127.0.0.1` | API listen host |
| `--port` | 9090 | API listen port |
| `--reports-dir` | .safeskill/reports | Report persistence directory |
| `--workers` | auto (`min(CPU,16)`) | Number of scan workers |

### `report <id>`

Fetch a saved scan report by UUID.

```bash
safeskill report 0095f96f-58a4-4af7-a19d-93d60accfea8
```

Reports are loaded from `.safeskill/reports/{id}.json`.

## Configuration & Suppressions

SafeSkill reads optional JSON config from `.safeskill/config.json` (used across `scan`, `proxy`, and `api`; malformed config aborts startup) and optional suppressions from `.safeskill/allow.json`. CLI flags override config values.

### `.safeskill/config.json`

```json
{
  "threshold": 50,
  "workers": 8,
  "rules": {
    "SS-PROC-001": 0,
    "SS-NET-001": 20
  },
  "proxy": {
    "port": 8080,
    "upstream": "https://registry.npmjs.org"
  },
  "cache": {
    "enabled": true,
    "ttl": "24h"
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `threshold` | int | 0 (engine default: 70) | Score threshold for blocking. 0 = use engine default |
| `workers` | int | `min(CPU,16)` | Number of concurrent scan workers |
| `rules` | map[string]int | `{}` | Per-RuleID or rule-name severity overrides (`0` disables the rule) |
| `proxy.port` | int | 8080 | Proxy listen port |
| `proxy.upstream` | string | `https://registry.npmjs.org` | Upstream registry URL |
| `cache.enabled` | bool | true | Enable SHA256 tarball result caching |
| `cache.ttl` | string | `"24h"` | Cache TTL in Go duration format (`"0"` = caching disabled) |

Merge priority: **hardcoded defaults < config file < CLI flags**.

### `.safeskill/allow.json`

```json
{
  "suppressions": [
    {
      "rule_id": "SS-NET-001",
      "path": "src/*.js",
      "reason": "Expected API client HTTP requests",
      "expires": "2027-01-01"
    }
  ]
}
```

Expired suppressions are automatically ignored with a warning on `stderr`, and suppressed counts are recorded in `Report.Skipped.Suppressed`.

## Project Structure

```
cmd/
└── safeskill/
    ├── main.go              # CLI entry — scan / proxy / api / report + scoped proxy wrap
    └── main_test.go         # Config fail-closed, allowlist, wrap env, and lockfile warning tests

internal/
├── api/
│   ├── server.go            # Loopback HTTP API server, bearer auth, Host/Origin/body middleware
│   └── handlers.go          # POST /scan, POST /scan-install, GET /report/{id}
├── cache/
│   ├── cache.go             # SHA256 tarball caching with HMAC-SHA256 integrity + TTL pruning
│   └── cache_test.go
├── cli/
│   ├── color.go             # ANSI formatting, FormatPretty, ExitCodeForStatus (0/1/2/3)
│   └── color_test.go
├── config/
│   ├── config.go            # .safeskill/config.json loader, DefaultWorkers(), CacheTTL()
│   ├── allow.go             # .safeskill/allow.json expiring suppression filter
│   └── *_test.go
├── corpus/
│   ├── corpus_test.go       # 34-fixture MITRE/OWASP Recall (>=95%) & FP (<=2%) CI gate
│   └── mutate_test.go       # Adversarial mutation parity across RunScan, tarball, and API
├── engine/
│   ├── decision.go          # Classify(): SAFE/WARNING/BLOCKED threshold logic
│   └── boosts.go            # Score(): rule weight overrides, same-file correlation, ApplyBoosts()
├── manifest/
│   ├── manifest.go          # Structural package.json parser & lifecycle script analyzer
│   ├── manifest_test.go
│   └── fuzz_test.go
├── proxy/
│   ├── server.go            # Loopback reverse proxy, TLS 1.2+ transport, concurrency/byte limits
│   ├── scan_inmem.go        # In-memory tarball streaming, shebang & >1 MB head+tail scanning
│   ├── extract.go           # On-disk tar+gzip extraction with zip-slip/symlink guards
│   ├── tarball.go           # URL/Content-Type tarball detection, package name extraction
│   ├── pipeline.go          # RunScan() — WalkDetailed → Pool → Aggregate → Score → Classify → Report
│   ├── respond.go           # writeAllowResponse / writeBlockResponse (HTTP 403 JSON)
│   ├── log.go               # Structured per-package logging to stderr
│   └── fuzz_test.go
├── report/
│   ├── report.go            # Report struct, UUID v4 validation, redaction, 0600 Save/Load
│   └── sarif.go             # SARIF 2.1.0 formatter
├── rules/
│   ├── helpers.go           # Shared patternSpec matching with literal prefilters
│   ├── shell_exec.go        # SS-EXEC-001 (curl/wget/iwr pipe-to-interpreter, bash -c)
│   ├── dynamic_eval.go      # SS-EVAL-001 (eval, new Function)
│   ├── sensitive_cred.go    # SS-CRED-001 (.npmrc, .ssh, .aws, /etc/passwd)
│   ├── suspicious_endpoint.go # SS-NET-002 (webhooks, pastebin, ngrok, raw IPv4)
│   ├── ecosystem.go         # SS-CI-001 (.github/workflows) & SS-PY-001 (Python/setup.py)
│   ├── network.go           # SS-NET-001 (fetch, axios, XHR, http/net/dns APIs)
│   ├── env_access.go        # SS-ENV-001 (env var reads with benign key allowlist)
│   ├── obfuscation.go       # SS-OBF-001 (Shannon entropy + line length + minified awareness)
│   ├── decode.go            # Bounded decode-and-rescan (\xNN, \uNNNN, fromCharCode, base64, concat)
│   ├── child_process.go     # SS-PROC-001 (exec, spawn, child_process)
│   ├── registry.go          # BuiltinRules() — returns all 10 rule instances
│   └── fuzz_test.go
├── scanner/
│   ├── traversal.go         # WalkDetailed() — ext/basename/shebang filter, error & skip tracking
│   ├── pool.go              # Pool — 8 KB binary sniff, concurrent worker pool, error collection
│   ├── scan.go              # ScanBytes() — manifest routing, comment stripping, decode-rescan
│   ├── comments.go          # stripJSComments() — blanks // and /* */ preserving line/col offsets
│   ├── oversized.go         # ReadHeadTailFile() & ScanOversizedBytes() (>1 MB head+tail scan)
│   └── aggregator.go        # Aggregate() — per-file grouping with location, snippet, and count
└── types/
    ├── rule.go              # Rule interface ([]byte), SignalKind, Confidence & Severity constants
    └── signal.go            # Signal struct (RuleID, Kind, CWE, File, Line, Col, Snippet, Count)

testdata/
├── safe-pkg/                # Benign fixture
├── suspicious-pkg/          # Malicious fixture
└── corpus/                  # 34-fixture MITRE ATT&CK / OWASP malicious + benign FP corpus

bin/
├── safeskill.js             # Cross-platform Node bin shim (resolves safeskill.exe / safeskill)
├── safeskill-darwin
├── safeskill-linux
├── safeskill-win.exe
└── .gitkeep

install.js                   # npm postinstall — verifies SHA256SUMS (if present) and copies platform binary
package.json                 # npm package safe-skill-cli (v1.0.0)
go.mod                       # Go module: safeskill (Go 1.25.2, zero external dependencies)
```

## Rule Authoring

Custom rules implement the `types.Rule` interface (`[]byte`-based, precompiled regexes recommended):

```go
import (
	"bytes"
	"safeskill/internal/types"
)

type MyRule struct{}

func (r MyRule) ID() string           { return "SS-CUSTOM-001" }
func (r MyRule) Name() string         { return "MyCustomRule" }
func (r MyRule) CWE() string          { return "CWE-200" }
func (r MyRule) Kind() types.SignalKind { return types.KindThreat }
func (r MyRule) Confidence() float64  { return types.ConfidenceMedium }
func (r MyRule) Severity() int        { return types.SeverityMedium }

func (r MyRule) Check(content []byte) (bool, string) {
	if bytes.Contains(content, []byte("dangerous")) {
		return true, "uses dangerous pattern"
	}
	return false, ""
}

func (r MyRule) FindMatches(content []byte) []types.Match {
	idx := bytes.Index(content, []byte("dangerous"))
	if idx == -1 {
		return nil
	}
	return []types.Match{{
		Offset:     idx,
		Length:     len("dangerous"),
		Message:    "uses dangerous pattern",
		Kind:       r.Kind(),
		Confidence: r.Confidence(),
	}}
}
```

Register by adding to `rules.BuiltinRules()` in `internal/rules/registry.go`.

Severity constants:

| Constant | Value |
|----------|-------|
| `types.SeverityLow` | 10 |
| `types.SeverityMedium` | 30 |
| `types.SeverityHigh` | 50 |
| `types.SeverityCritical` | 80 |

## Design Principles

- **Local-first** — no cloud dependency, no data exfiltration. Every scan runs entirely on your machine.
- **Deterministic** — same package always produces the same verdict (no AI/ML). Output is reproducible.
- **Fast** — `[]byte` precompiled rules with literal prefilters, 8 KB binary sniff, and in-memory streaming for proxy mode.
- **Safe** — never executes scanned code. Zip-slip, symlink, depth, concurrency, memory, and size limits enforced.
- **Agent-friendly** — structured JSON and SARIF 2.1.0 outputs, CI exit codes (`0/1/2/3`), and bearer-authenticated loopback REST API.
- **Zero dependencies** — pure Go standard library. No cobra, no uuid, no external frameworks. Single `go.mod` line.

## Development

```bash
go test -count=1 ./...                                         # run all unit, corpus & integration tests
go test -race -count=1 ./...                                   # run with race detector
go test -fuzz=FuzzScanTarballInMemory -fuzztime=10s ./internal/proxy/
go test -fuzz=FuzzDecodeAndObfuscation -fuzztime=10s ./internal/rules/
go test -fuzz=FuzzScanPackageJSON -fuzztime=10s ./internal/manifest/
go test -bench=. -benchmem ./internal/proxy/                   # run benchmarks (Walk, Pool, Extract, Pipeline)
go vet ./...                                                   # static analysis
go build ./cmd/safeskill/                                      # build binary
```

## Changelog

See [CHANGELOG.md](./CHANGELOG.md) for version history and detailed release notes.

## License

MIT

---

Made with Codex
