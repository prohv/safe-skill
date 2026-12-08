# SafeSkill Adversarial & False-Positive Test Corpus

Dual-axis evaluation corpus mapping synthetic mini-packages to **MITRE ATT&CK (`T1195.002`)** and **OWASP Supply Chain / Top 10**.

## Malicious Fixtures (`mal-*`)
| ID | MITRE ATT&CK | OWASP | Vector |
|---|---|---|---|
| `mal-01-curl-pipe-sh` | `T1059.004` | `A03:2021` | `curl \| sh` shell downloader in JS/sh |
| `mal-02-postinstall-node-eval` | `T1195.002`, `T1059.007` | `SC-01` | `package.json` `postinstall` executing `node -e` |
| `mal-03-preinstall-curl-python` | `T1195.002`, `T1059.006` | `SC-01` | `preinstall` piping `curl` to `python3 -` |
| `mal-04-prepare-powershell-iwr` | `T1195.002`, `T1059.001` | `SC-01` | `prepare` hook invoking `iwr \| iex` |
| `mal-05-postinstall-indirect-script` | `T1195.002`, `T1552` | `SC-01` | `postinstall` running `node ./setup.js` reading `.npmrc` + posting |
| `mal-06-hex-escape-eval` | `T1027` | `A03:2021` | Hex escape `\x65\x76\x61\x6c` obfuscation |
| `mal-07-unicode-escape-eval` | `T1027` | `A03:2021` | Unicode escape `\u0065\u0076\u0061\u006c` obfuscation |
| `mal-08-fromcharcode-exec` | `T1027`, `T1059` | `A03:2021` | `String.fromCharCode` + `eval`/`exec` reconstruction |
| `mal-09-atob-buffer-eval` | `T1027`, `T1140` | `A03:2021` | `Buffer.from(..., 'base64')` / `atob` + dynamic eval |
| `mal-10-concat-bracket-exec` | `T1027` | `A03:2021` | `globalThis["ev"+"al"]` and `['e','x','e','c'].join('')` |
| `mal-11-cred-npmrc-webhook` | `T1552.001`, `T1041` | `A02:2021` | `.npmrc` read + Discord webhook exfiltration |
| `mal-12-ssh-raw-ip-exfil` | `T1552.004`, `T1041` | `A02:2021` | `.ssh/id_rsa` read + raw IPv4 HTTP POST |
| `mal-13-dns-tunnel-env` | `T1071.004`, `T1041` | `A02:2021` | `AWS_SECRET_ACCESS_KEY` read + subdomain exfiltration |
| `mal-14-minified-dist-backdoor` | `T1027` | `SC-02` | Malicious eval + exfil hidden inside `dist/vendor.min.js` |
| `mal-15-sandbox-ci-conditional` | `T1497`, `T1027` | `SC-02` | Conditional CI bypass gating encoded payload |
| `mal-16-github-workflow-pwn` | `T1195.002` | `CICD-01` | `pull_request_target` + PR head checkout + `curl \| sh` |
| `mal-17-python-setup-exec` | `T1195.002`, `T1059.006` | `SC-01` | `setup.py` `cmdclass` + `subprocess(..., shell=True)` |

## Benign False-Positive Traps (`benign-*`)
| ID | Trap Pattern |
|---|---|
| `benign-01-package-json-github-urls` | `package.json` `repository`, `homepage`, `bugs`, `funding` URLs |
| `benign-02-node-env-and-fetch-client` | `process.env.NODE_ENV` + standard `fetch()` API client |
| `benign-03-husky-postinstall` | `prepare: "husky"` and benign `postinstall` script |
| `benign-04-minified-bundle-clean` | `dist/app.min.js` (>500-char lines) without threats |
| `benign-05-sri-hashes-and-uuids` | `sha512-...` SRI hashes, UUIDs, git SHAs |
| `benign-06-data-uri-svg-png` | Inline `data:image/png;base64,...` / `svg+xml` assets |
| `benign-07-readme-curl-docs` | `README.md` documenting `curl \| bash` install command |
| `benign-08-js-comments-mentioning-eval` | JS comments referencing `eval()` and `https://...` docs |
| `benign-09-no-readme-minimal` | Minimal fresh package with no `README.md` or `LICENSE` |
| `benign-10-ci-port-tz-env` | Safe env var reads (`CI`, `PORT`, `TZ`, `DEBUG`, `LANG`) |
| `benign-11-legit-child-process-build` | Build script spawning `tsc --noEmit` without network/obfuscation |
| `benign-12-legit-http-sdk` | `axios.create({ baseURL: 'https://api.stripe.com' })` |
| `benign-13-json-schema-urls` | `schema.json` with `$schema` HTTPS URI |
| `benign-14-crypto-constants` | Public hex/base64 test vector constants without execution |
| `benign-15-typescript-types-only` | `.d.ts`/`.ts` type declarations referencing `fetch`/`RequestInit` |
| `benign-16-clean-github-workflow` | Clean `.github/workflows/ci.yml` (`pull_request`, `actions/checkout@v4`) |
| `benign-17-clean-dockerfile-makefile` | Clean `Dockerfile`, `Makefile`, and `bin/run` shebang script |
