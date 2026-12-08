package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"safeskill/internal/report"
)

func TestHandleScan_SafePkg(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`{"path":"../../testdata/safe-pkg"}`)
	req := httptest.NewRequest("POST", "/scan", body)
	rec := httptest.NewRecorder()

	srv.handleScan(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}

	var rpt report.Report
	if err := json.NewDecoder(rec.Body).Decode(&rpt); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if rpt.ID == "" {
		t.Error("report_id is empty")
	}
	if rpt.Risk != 0 {
		t.Errorf("risk = %d, want 0", rpt.Risk)
	}
	if rpt.Status != "SAFE" {
		t.Errorf("status = %q, want SAFE", rpt.Status)
	}
	if len(rpt.Signals) != 0 {
		t.Errorf("signals = %v, want empty", rpt.Signals)
	}

	entries, err := os.ReadDir(srv.cfg.ReportsDir)
	if err != nil {
		t.Fatalf("read reports dir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("reports dir has %d entries, want 1", len(entries))
	}
}

func TestHandleScan_SuspiciousPkg(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`{"path":"../../testdata/suspicious-pkg"}`)
	req := httptest.NewRequest("POST", "/scan", body)
	rec := httptest.NewRecorder()

	srv.handleScan(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}

	var rpt report.Report
	if err := json.NewDecoder(rec.Body).Decode(&rpt); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if rpt.ID == "" {
		t.Error("report_id is empty")
	}
	if rpt.Risk < 30 {
		t.Errorf("risk = %d, want >= 30", rpt.Risk)
	}
	if rpt.Status != "BLOCKED" {
		t.Errorf("status = %q, want BLOCKED", rpt.Status)
	}
	if len(rpt.Signals) == 0 {
		t.Error("expected signals, got none")
	}
}

func TestHandleScanInstall(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`{"path":"../../testdata/safe-pkg"}`)
	req := httptest.NewRequest("POST", "/scan-install", body)
	rec := httptest.NewRecorder()

	srv.handleScanInstall(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}

	var resp struct {
		ReportID string `json:"report_id"`
		Action   string `json:"action"`
		Risk     int    `json:"risk"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.ReportID == "" {
		t.Error("report_id is empty")
	}
	if resp.Action != "SAFE" {
		t.Errorf("action = %q, want SAFE", resp.Action)
	}
	if resp.Risk != 0 {
		t.Errorf("risk = %d, want 0", resp.Risk)
	}
}

func TestHandleReport_Found(t *testing.T) {
	reportsDir := t.TempDir()
	srv := New(Config{ReportsDir: reportsDir, Workers: 2})

	r := report.New(nil, 0, "SAFE")
	if err := report.Save(reportsDir, r); err != nil {
		t.Fatalf("save report: %v", err)
	}

	req := httptest.NewRequest("GET", "/report/"+r.ID, nil)
	req.SetPathValue("id", r.ID)
	rec := httptest.NewRecorder()

	srv.handleReport(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}

	var loaded report.Report
	if err := json.NewDecoder(rec.Body).Decode(&loaded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if loaded.ID != r.ID {
		t.Errorf("id = %q, want %q", loaded.ID, r.ID)
	}
}

func TestHandleReport_NotFound(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})

	missingID := "00000000-0000-4000-8000-000000000000"
	req := httptest.NewRequest("GET", "/report/"+missingID, nil)
	req.SetPathValue("id", missingID)
	rec := httptest.NewRecorder()

	srv.handleReport(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}

	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "not found") {
		t.Errorf("body = %q, want 'not found'", string(body))
	}
}

func TestHandleReport_InvalidID(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})

	for _, id := range []string{"nonexistent", "../secret", `..\secret`, "a/b"} {
		req := httptest.NewRequest("GET", "/report/"+id, nil)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()

		srv.handleReport(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("id=%q status = %d, want 400", id, rec.Code)
		}
	}
}

func TestHandleScan_InvalidJSON(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`not json`)
	req := httptest.NewRequest("POST", "/scan", body)
	rec := httptest.NewRecorder()

	srv.handleScan(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestHandleScan_MissingPath(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`{"path":""}`)
	req := httptest.NewRequest("POST", "/scan", body)
	rec := httptest.NewRecorder()

	srv.handleScan(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestHandleScanInstall_MissingPath(t *testing.T) {
	srv := New(Config{ReportsDir: t.TempDir(), Workers: 2})
	body := strings.NewReader(`{}`)
	req := httptest.NewRequest("POST", "/scan-install", body)
	rec := httptest.NewRecorder()

	srv.handleScanInstall(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestConfigDefaults(t *testing.T) {
	srv := New(Config{})
	if srv.cfg.Host != "127.0.0.1" {
		t.Errorf("host = %q, want 127.0.0.1", srv.cfg.Host)
	}
	if srv.cfg.Port != 9090 {
		t.Errorf("port = %d, want 9090", srv.cfg.Port)
	}
	if srv.cfg.ReportsDir != ".safeskill/reports" {
		t.Errorf("reports dir = %q, want .safeskill/reports", srv.cfg.ReportsDir)
	}
	if srv.cfg.Workers != 4 {
		t.Errorf("workers = %d, want 4", srv.cfg.Workers)
	}
	if len(srv.Token()) != 64 {
		t.Errorf("token len = %d, want 64 hex chars", len(srv.Token()))
	}
	if srv.srv.ReadHeaderTimeout == 0 || srv.srv.ReadTimeout == 0 || srv.srv.WriteTimeout == 0 {
		t.Errorf("expected HTTP server timeouts to be configured")
	}
}

func TestSecurityMiddleware(t *testing.T) {
	srv := New(Config{
		ReportsDir:     t.TempDir(),
		Workers:        2,
		AllowedOrigins: []string{"http://localhost:3000"},
	})

	t.Run("rejects missing or wrong bearer token", func(t *testing.T) {
		for _, auth := range []string{"", "Bearer wrong", "Basic abc"} {
			req := httptest.NewRequest("POST", "/scan", strings.NewReader(`{"path":"../../testdata/safe-pkg"}`))
			req.Host = "127.0.0.1:9090"
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("auth=%q status = %d, want 401", auth, rec.Code)
			}
		}
	})

	t.Run("rejects non-loopback host header", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/report/00000000-0000-4000-8000-000000000000", nil)
		req.Host = "evil.example.com:9090"
		req.Header.Set("Authorization", "Bearer "+srv.Token())
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("rejects disallowed origin and echoes allowed origin", func(t *testing.T) {
		req := httptest.NewRequest("POST", "/scan", strings.NewReader(`{"path":"../../testdata/safe-pkg"}`))
		req.Host = "localhost:9090"
		req.Header.Set("Authorization", "Bearer "+srv.Token())
		req.Header.Set("Origin", "https://evil.com")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("disallowed origin status = %d, want 403", rec.Code)
		}

		req2 := httptest.NewRequest("POST", "/scan", strings.NewReader(`{"path":"../../testdata/safe-pkg"}`))
		req2.Host = "localhost:9090"
		req2.Header.Set("Authorization", "Bearer "+srv.Token())
		req2.Header.Set("Origin", "http://localhost:3000")
		rec2 := httptest.NewRecorder()
		srv.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Errorf("allowed origin status = %d, want 200", rec2.Code)
		}
		if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
			t.Errorf("ACAO = %q, want http://localhost:3000", got)
		}
	})

	t.Run("rejects oversized request body", func(t *testing.T) {
		huge := `{"path":"` + strings.Repeat("a", maxAPIBodyBytes+10) + `"}`
		req := httptest.NewRequest("POST", "/scan", strings.NewReader(huge))
		req.Host = "127.0.0.1:9090"
		req.Header.Set("Authorization", "Bearer "+srv.Token())
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized body status = %d, want 413", rec.Code)
		}
	})
}
