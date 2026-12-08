package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"time"

	"safeskill/internal/cache"
	"safeskill/internal/engine"
	"safeskill/internal/report"
)

const (
	defaultMaxConcurrentScans = 4
	defaultMaxInFlightBytes   = 256 << 20 // 256 MB
	maxProxyTarballBytes      = maxTotalExtract * 2
)

type Config struct {
	Host               string
	Port               int
	Upstream           string
	Workers            int
	Threshold          int
	CacheTTL           time.Duration
	AllowUnknownType   bool
	MaxConcurrentScans int
	MaxInFlightBytes   int64
	CacheDir           string
	ReportsDir         string
	RuleWeights        map[string]int
}

type Server struct {
	cfg           Config
	srv           *http.Server
	proxy         *httputil.ReverseProxy
	upstreamURL   *url.URL
	cc            *cache.Cache
	scanSem       chan struct{}
	inFlightBytes atomic.Int64
	httpClient    *http.Client
}

func New(cfg Config) (*Server, error) {
	u, err := url.Parse(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream URL %q: must use http or https with host", cfg.Upstream)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = transport
	rp.ErrorLog = log.New(os.Stderr, "[proxy] ", log.LstdFlags)
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = u.Host
		if u.Scheme != "https" {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Proxy-Authorization")
		}
	}

	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	cfg.Workers = clampWorkers(cfg.Workers)
	if cfg.MaxConcurrentScans <= 0 {
		cfg.MaxConcurrentScans = defaultMaxConcurrentScans
	}
	if cfg.MaxInFlightBytes <= 0 {
		cfg.MaxInFlightBytes = defaultMaxInFlightBytes
	}
	if cfg.CacheDir == "" {
		cfg.CacheDir = ".safeskill/cache"
	}
	if cfg.ReportsDir == "" {
		cfg.ReportsDir = ".safeskill/reports"
	}

	mux := http.NewServeMux()
	s := &Server{
		cfg:         cfg,
		proxy:       rp,
		upstreamURL: u,
		scanSem:     make(chan struct{}, cfg.MaxConcurrentScans),
		httpClient: &http.Client{
			Transport:     transport,
			Timeout:       30 * time.Second,
			CheckRedirect: safeRedirectPolicy(u),
		},
		srv: &http.Server{
			Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       60 * time.Second,
		},
	}

	mux.HandleFunc("/", s.handler)
	s.cc = cache.New(cfg.CacheDir, cache.Config{TTL: cfg.CacheTTL})
	return s, nil
}

func safeRedirectPolicy(upstream *url.URL) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
			return fmt.Errorf("refusing https->http downgrade redirect to %s", req.URL.Host)
		}
		if req.URL.Scheme != "https" || (upstream != nil && req.URL.Host != upstream.Host) {
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			req.Header.Del("Proxy-Authorization")
		}
		return nil
	}
}

func (s *Server) Start() error {
	s.ListenAndServeAsync()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)
	<-quit

	log.Println("proxy shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func (s *Server) LogListen() {
	log.Printf("proxy listening on %s, upstream %s", s.srv.Addr, s.cfg.Upstream)
}

func (s *Server) ListenAndServeAsync() {
	go func() {
		s.LogListen()
		if err := s.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("proxy server error: %v", err)
		}
	}()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

func (s *Server) Port() int {
	return s.cfg.Port
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.srv.Handler.ServeHTTP(w, r)
}

func (s *Server) handler(w http.ResponseWriter, r *http.Request) {
	if isTarballURL(r.URL.Path) {
		s.handleTarball(w, r)
		return
	}
	s.proxy.ServeHTTP(w, r)
}

func (s *Server) handleTarball(w http.ResponseWriter, r *http.Request) {
	upstreamURL := *r.URL
	upstreamURL.Scheme = s.upstreamURL.Scheme
	upstreamURL.Host = s.upstreamURL.Host

	req, err := http.NewRequestWithContext(r.Context(), r.Method, upstreamURL.String(), r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusInternalServerError)
		return
	}
	req.Host = s.upstreamURL.Host

	headersToCopy := []string{"Accept", "Accept-Encoding", "User-Agent"}
	if s.upstreamURL.Scheme == "https" {
		headersToCopy = append(headersToCopy, "Authorization")
	}
	for _, key := range headersToCopy {
		if v := r.Header.Get(key); v != "" {
			req.Header.Set(key, v)
		}
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		writeAllowResponse(w, resp.StatusCode, resp.Header, resp.Body)
		return
	}
	if !isTarballContent(resp) {
		if s.cfg.AllowUnknownType {
			writeAllowResponse(w, resp.StatusCode, resp.Header, resp.Body)
			return
		}
		pkgName := packageNameFromURL(r.URL.Path)
		LogIntercept(pkgName, "BLOCKED", 100, 0)
		writeBlockResponse(w, nil, fmt.Sprintf("unexpected content-type %q for tarball URL", resp.Header.Get("Content-Type")))
		return
	}

	if resp.ContentLength > maxProxyTarballBytes {
		http.Error(w, "tarball exceeds maximum size limit", http.StatusRequestEntityTooLarge)
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProxyTarballBytes+1))
	if err != nil {
		http.Error(w, "read error", http.StatusInternalServerError)
		return
	}
	if int64(len(body)) > maxProxyTarballBytes {
		http.Error(w, "tarball exceeds maximum size limit", http.StatusRequestEntityTooLarge)
		return
	}

	bodySize := int64(len(body))
	if s.inFlightBytes.Add(bodySize) > s.cfg.MaxInFlightBytes {
		s.inFlightBytes.Add(-bodySize)
		http.Error(w, "proxy memory budget exceeded; retry later", http.StatusServiceUnavailable)
		return
	}
	defer s.inFlightBytes.Add(-bodySize)

	var result *ScanResult

	if s.cc != nil && s.cfg.CacheTTL > 0 {
		h := cache.Hash(body)
		if rpt, ok := s.cc.Check(h); ok {
			result = &ScanResult{
				Signals: rpt.Signals,
				Score:   rpt.Risk,
				Status:  rpt.Status,
				Report:  rpt,
			}
		}
	}

	if result == nil {
		select {
		case s.scanSem <- struct{}{}:
		case <-r.Context().Done():
			http.Error(w, "request cancelled", http.StatusRequestTimeout)
			return
		}
		result, err = ScanTarballInMemoryWithWeights(body, s.cfg.Workers, s.cfg.RuleWeights)
		<-s.scanSem
		if err != nil {
			http.Error(w, "scan error: "+err.Error(), http.StatusInternalServerError)
			return
		}

		if s.cc != nil && s.cfg.CacheTTL > 0 {
			if err := s.cc.Store(cache.Hash(body), result.Report); err != nil {
				log.Printf("proxy: cache store: %v", err)
			}
		}

		if err := report.Save(s.cfg.ReportsDir, result.Report); err != nil {
			log.Printf("proxy: save report: %v", err)
		}
	}

	pkgName := packageNameFromURL(r.URL.Path)

	blocked := result.Status == engine.StatusBlocked
	if s.cfg.Threshold > 0 {
		blocked = result.Score >= s.cfg.Threshold
	}

	if blocked {
		LogIntercept(pkgName, "BLOCKED", result.Score, len(result.Signals))
		writeBlockResponse(w, result, "")
		return
	}

	LogIntercept(pkgName, result.Status, result.Score, len(result.Signals))
	writeAllowResponse(w, resp.StatusCode, resp.Header, bytes.NewReader(body))
}
