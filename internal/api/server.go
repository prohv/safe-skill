package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

const maxAPIBodyBytes = 1 << 20 // 1 MB

type Config struct {
	Host           string
	Port           int
	ReportsDir     string
	Workers        int
	AuthToken      string
	AllowedOrigins []string
}

type Server struct {
	cfg   Config
	srv   *http.Server
	token string
}

func New(cfg Config) *Server {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port == 0 {
		cfg.Port = 9090
	}
	if cfg.ReportsDir == "" {
		cfg.ReportsDir = ".safeskill/reports"
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	} else if cfg.Workers > 64 {
		cfg.Workers = 64
	}
	token := cfg.AuthToken
	if token == "" {
		token = generateToken()
	}

	mux := http.NewServeMux()
	s := &Server{
		cfg:   cfg,
		token: token,
	}
	s.srv = &http.Server{
		Addr:              net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		Handler:           s.securityMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	mux.HandleFunc("POST /scan", s.handleScan)
	mux.HandleFunc("POST /scan-install", s.handleScanInstall)
	mux.HandleFunc("GET /report/{id}", s.handleReport)
	return s
}

// Token returns the bearer token required by the API server.
func (s *Server) Token() string {
	return s.token
}

func generateToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("api: generate token: %v", err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	allowedOrigins := make(map[string]bool, len(s.cfg.AllowedOrigins))
	for _, o := range s.cfg.AllowedOrigins {
		allowedOrigins[o] = true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !allowedOrigins[origin] {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}

		if !s.authorized(r.Header.Get("Authorization")) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="safeskill"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(hostHeader string) bool {
	if hostHeader == "" {
		return true
	}
	host := hostHeader
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	switch host {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	cfgHost := strings.Trim(strings.ToLower(s.cfg.Host), "[]")
	return cfgHost != "" && cfgHost != "0.0.0.0" && cfgHost != "::" && host == cfgHost
}

func (s *Server) authorized(header string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := strings.TrimPrefix(header, prefix)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) == 1
}

func (s *Server) Start() error {
	go func() {
		log.Printf("api listening on %s", s.srv.Addr)
		log.Printf("api bearer token: %s", s.token)
		if err := s.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("api server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)
	<-quit

	log.Println("api shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.srv.Handler.ServeHTTP(w, r)
}
