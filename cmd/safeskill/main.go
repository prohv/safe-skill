package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"safeskill/internal/api"
	"safeskill/internal/cli"
	"safeskill/internal/config"
	"safeskill/internal/engine"
	"safeskill/internal/proxy"
	"safeskill/internal/report"
	"safeskill/internal/rules"
	"safeskill/internal/scanner"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "proxy":
		runProxy(os.Args[2:])
	case "api":
		runAPI(os.Args[2:])
	case "report":
		runReport(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "usage: safeskill <command> [flags]\n")
	fmt.Fprintf(os.Stderr, "commands:\n")
	fmt.Fprintf(os.Stderr, "  scan <path>   scan a package directory\n")
	fmt.Fprintf(os.Stderr, "  proxy start   start the proxy server\n")
	fmt.Fprintf(os.Stderr, "  proxy run     setup + start + teardown on exit\n")
	fmt.Fprintf(os.Stderr, "  proxy wrap    setup + proxy + npm install + teardown\n")
	fmt.Fprintf(os.Stderr, "  proxy setup   configure npm to use the proxy\n")
	fmt.Fprintf(os.Stderr, "  proxy tear    restore npm config to defaults\n")
	fmt.Fprintf(os.Stderr, "  api start     start the API server\n")
	fmt.Fprintf(os.Stderr, "  report <id>   fetch a scan report\n")
}

func runScan(args []string) {
	fileCfg, err := config.LoadOptional(".safeskill/config.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(3)
	}
	allowCfg, err := config.LoadAllow(".safeskill/allow.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading allowlist: %v\n", err)
		os.Exit(3)
	}

	defaultWorkers := config.DefaultWorkers()
	if fileCfg != nil && fileCfg.Workers > 0 {
		defaultWorkers = fileCfg.Workers
	}

	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	workers := fs.Int("workers", defaultWorkers, "number of concurrent workers")
	output := fs.String("output", "", "write report to file")
	format := fs.String("format", "json", "output format: json | pretty | sarif")
	explain := fs.Bool("explain", false, "include detailed explanation in output")
	failOn := fs.String("fail-on", "blocked", "exit non-zero on: none | warning | blocked")
	fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "usage: safeskill scan <path> [flags]\n")
		os.Exit(3)
	}

	r, warnings, err := executeScan(fs.Arg(0), *workers, fileCfg, allowCfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(3)
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}

	j, err := r.JSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(3)
	}

	outText := j
	switch *format {
	case "pretty":
		fmt.Print(cli.FormatPretty(r, *explain))
	case "sarif":
		sarifOut, err := r.SARIF()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(3)
		}
		outText = sarifOut
		fmt.Println(sarifOut)
	case "json":
		if cli.IsTerminal() && *explain {
			fmt.Print(cli.FormatPretty(r, true))
		}
		fmt.Println(j)
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported format %q (expected json, pretty, or sarif)\n", *format)
		os.Exit(3)
	}

	if *output != "" {
		if err := os.WriteFile(*output, []byte(outText+"\n"), 0600); err != nil {
			fmt.Fprintf(os.Stderr, "error writing output: %v\n", err)
			os.Exit(3)
		}
	}

	if code := cli.ExitCodeForStatus(r.Status, *failOn); code != 0 {
		os.Exit(code)
	}
}

func executeScan(path string, workers int, fileCfg *config.FileConfig, allowCfg *config.AllowFile) (*report.Report, []string, error) {
	start := time.Now()
	files, stats, err := scanner.WalkDetailed(path, 1<<20)
	if err != nil {
		return nil, nil, err
	}

	builtin := rules.BuiltinRules()
	pool := scanner.NewPool(workers, builtin)
	results := pool.RunWithRoot(path, files)
	if err := scanner.CollectErrors(results); err != nil {
		return nil, nil, err
	}
	for _, p := range stats.Oversized {
		rel := p
		if r, err := filepath.Rel(path, p); err == nil {
			rel = r
		}
		head, tail, size, err := scanner.ReadHeadTailFile(p)
		if err != nil {
			return nil, nil, err
		}
		if sigs := scanner.ScanOversizedBytes(rel, head, tail, size, builtin); len(sigs) > 0 {
			results = append(results, scanner.Result{Path: filepath.ToSlash(rel), Signals: sigs})
		}
	}

	signals, _ := scanner.Aggregate(results)
	var suppressed int
	var warnings []string
	if allowCfg != nil {
		signals, suppressed, warnings = allowCfg.FilterSignals(signals, time.Now().UTC())
	}

	var ruleWeights map[string]int
	var thresholdOverride int
	if fileCfg != nil {
		ruleWeights = fileCfg.Rules
		thresholdOverride = fileCfg.Threshold
	}

	score := engine.Score(signals, ruleWeights)
	status := engine.Classify(score)
	if thresholdOverride > 0 {
		if score >= thresholdOverride {
			status = engine.StatusBlocked
		} else if status == engine.StatusBlocked {
			status = engine.StatusWarning
		}
	}

	r := report.New(signals, score, status)
	r.DurationMs = time.Since(start).Milliseconds()
	if stats.SymlinksSkipped > 0 || stats.OversizedSkipped > 0 || stats.ErrorCount > 0 || suppressed > 0 {
		r.Skipped = &report.SkippedCounts{
			Symlinks:   stats.SymlinksSkipped,
			Oversized:  stats.OversizedSkipped,
			Errors:     stats.ErrorCount,
			Suppressed: suppressed,
		}
	}
	return r, warnings, nil
}

func runProxy(args []string) {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: safeskill proxy start [flags]\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy run   [flags]  (setup + start + tear)\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy wrap  [flags] -- <npm cmd>\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy setup\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy tear\n")
		os.Exit(1)
	}

	switch args[0] {
	case "start":
		runProxyStart(args[1:])
	case "run":
		runProxyRun(args[1:])
	case "wrap":
		runProxyWrap(args[1:])
	case "setup":
		runProxySetupCmd(args[1:])
	case "tear":
		runProxyTear()
	default:
		fmt.Fprintf(os.Stderr, "usage: safeskill proxy start [flags]\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy run   [flags]  (setup + start + tear)\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy wrap  [flags] -- <npm cmd>\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy setup\n")
		fmt.Fprintf(os.Stderr, "       safeskill proxy tear\n")
		os.Exit(1)
	}
}

func newProxyServer(args []string) (*proxy.Server, error) {
	fileCfg, err := config.Load(".safeskill/config.json")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load config: %w", err)
	}

	defaultPort := 8080
	defaultUpstream := "https://registry.npmjs.org"
	defaultThreshold := 0
	defaultWorkers := config.DefaultWorkers()
	defaultCacheTTL := 24 * time.Hour

	var ruleWeights map[string]int
	if fileCfg != nil {
		if fileCfg.Proxy.Port > 0 {
			defaultPort = fileCfg.Proxy.Port
		}
		if fileCfg.Proxy.Upstream != "" {
			defaultUpstream = fileCfg.Proxy.Upstream
		}
		if fileCfg.Threshold > 0 {
			defaultThreshold = fileCfg.Threshold
		}
		if fileCfg.Workers > 0 {
			defaultWorkers = fileCfg.Workers
		}
		if fileCfg.Cache.TTL != "" {
			ttl, err := fileCfg.CacheTTL()
			if err != nil {
				return nil, fmt.Errorf("config: %w", err)
			}
			defaultCacheTTL = ttl
		}
		ruleWeights = fileCfg.Rules
	}

	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	host := fs.String("host", "127.0.0.1", "proxy listen host")
	port := fs.Int("port", defaultPort, "proxy listen port")
	upstream := fs.String("upstream", defaultUpstream, "upstream npm registry URL")
	threshold := fs.Int("threshold", defaultThreshold, "override block threshold (0 = use engine default 70)")
	workers := fs.Int("workers", defaultWorkers, "number of scan workers")
	allowUnknownType := fs.Bool("allow-unknown-type", false, "allow tarball URLs with unrecognized Content-Type without scanning (insecure)")
	fs.Parse(args)

	return proxy.New(proxy.Config{
		Host:             *host,
		Port:             *port,
		Upstream:         *upstream,
		Workers:          *workers,
		Threshold:        *threshold,
		CacheTTL:         defaultCacheTTL,
		AllowUnknownType: *allowUnknownType,
		RuleWeights:      ruleWeights,
	})
}

func runProxyStart(args []string) {
	srv, err := newProxyServer(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runProxyRun(args []string) {
	srv, err := newProxyServer(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	runProxySetup(srv.Port())

	srv.ListenAndServeAsync()
	log.Println("proxy running in background — Ctrl+C to stop and restore npm config")

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)
	<-quit

	log.Println("stopping proxy...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)

	runProxyTear()
}

func runProxySetupCmd(args []string) {
	fs := flag.NewFlagSet("proxy setup", flag.ExitOnError)
	port := fs.Int("port", 8080, "local proxy listen port")
	fs.Parse(args)
	runProxySetup(*port)
}

func runProxySetup(port int) {
	localRegistry := fmt.Sprintf("http://127.0.0.1:%d/", port)
	if err := exec.Command("npm", "config", "set", "registry", localRegistry).Run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: npm not found or failed\n")
		os.Exit(1)
	}
	exec.Command("npm", "config", "delete", "proxy").Run()
	exec.Command("npm", "config", "delete", "https-proxy").Run()
	fmt.Printf("npm configured: registry=%s (upstream remains HTTPS)\n", localRegistry)
}

func runProxyTear() {
	exec.Command("npm", "config", "delete", "registry").Run()
	exec.Command("npm", "config", "delete", "proxy").Run()
	exec.Command("npm", "config", "delete", "https-proxy").Run()
	fmt.Println("npm config restored to defaults")
}

func splitWrap(args []string) (proxyArgs, cmdArgs []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func runProxyWrap(args []string) {
	proxyArgs, cmdArgs := splitWrap(args)
	if len(cmdArgs) == 0 {
		fmt.Fprintf(os.Stderr, "usage: safeskill proxy wrap [flags] -- <npm command>\n")
		os.Exit(1)
	}

	srv, err := newProxyServer(proxyArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	for _, w := range checkLockfileWarnings(".") {
		log.Printf("warning: %s", w)
	}

	srv.ListenAndServeAsync()
	log.Println("proxy ready (scoped env, global npm config untouched) — running npm, stand by...")

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = buildWrapEnv(os.Environ(), srv.Port())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	exitCode := 0
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil {
			exitCode = cmd.ProcessState.ExitCode()
		} else {
			fmt.Fprintf(os.Stderr, "error running %s: %v\n", cmdArgs[0], err)
			exitCode = 1
		}
	}

	log.Println("npm finished, stopping proxy...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(ctx)

	os.Exit(exitCode)
}

func buildWrapEnv(baseEnv []string, port int) []string {
	filtered := make([]string, 0, len(baseEnv)+4)
	for _, kv := range baseEnv {
		lower := strings.ToLower(kv)
		if strings.HasPrefix(lower, "npm_config_registry=") ||
			strings.HasPrefix(lower, "npm_config_replace_registry_host=") ||
			strings.HasPrefix(lower, "npm_config_proxy=") ||
			strings.HasPrefix(lower, "npm_config_https_proxy=") {
			continue
		}
		filtered = append(filtered, kv)
	}
	localReg := fmt.Sprintf("http://127.0.0.1:%d/", port)
	return append(filtered,
		"npm_config_registry="+localReg,
		"npm_config_replace_registry_host=always",
		"npm_config_proxy=",
		"npm_config_https_proxy=",
	)
}

var lockfileResolvedRe = regexp.MustCompile(`"resolved"\s*:\s*"https?://([^"/]+)`)

func checkLockfileWarnings(dir string) []string {
	var warnings []string
	if data, err := os.ReadFile(filepath.Join(dir, "package-lock.json")); err == nil {
		for _, m := range lockfileResolvedRe.FindAllSubmatch(data, -1) {
			if len(m) > 1 && string(m[1]) != "registry.npmjs.org" {
				warnings = append(warnings, "package-lock.json contains external resolved URLs outside registry.npmjs.org; those may bypass registry proxy")
				break
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "pnpm-lock.yaml")); err == nil {
		warnings = append(warnings, "pnpm-lock.yaml detected; verify registry config or scoped registries are routed through SafeSkill")
	}
	if _, err := os.Stat(filepath.Join(dir, "yarn.lock")); err == nil {
		warnings = append(warnings, "yarn.lock detected; ensure npm_config_registry / yarn registry points to SafeSkill")
	}
	if data, err := os.ReadFile(filepath.Join(dir, ".npmrc")); err == nil {
		if strings.Contains(string(data), ":registry=") {
			warnings = append(warnings, ".npmrc contains scoped :registry= entries that may bypass the default proxy registry")
		}
	}
	return warnings
}

func runAPI(args []string) {
	if len(args) < 1 || args[0] != "start" {
		fmt.Fprintf(os.Stderr, "usage: safeskill api start [flags]\n")
		os.Exit(3)
	}

	fileCfg, err := config.LoadOptional(".safeskill/config.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		os.Exit(3)
	}
	defaultWorkers := config.DefaultWorkers()
	if fileCfg != nil && fileCfg.Workers > 0 {
		defaultWorkers = fileCfg.Workers
	}

	fs := flag.NewFlagSet("api start", flag.ExitOnError)
	host := fs.String("host", "127.0.0.1", "api listen host")
	port := fs.Int("port", 9090, "api listen port")
	reportsDir := fs.String("reports-dir", ".safeskill/reports", "reports directory")
	workers := fs.Int("workers", defaultWorkers, "number of scan workers")
	fs.Parse(args[1:])

	srv := api.New(api.Config{
		Host:       *host,
		Port:       *port,
		ReportsDir: *reportsDir,
		Workers:    *workers,
	})

	if err := srv.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func runReport(args []string) {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: safeskill report <id>\n")
		os.Exit(1)
	}

	r, err := report.Load(".safeskill/reports", args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: report not found\n")
		os.Exit(1)
	}

	j, err := r.JSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(j)
}
