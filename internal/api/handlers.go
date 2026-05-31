package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"safeskill/internal/proxy"
	"safeskill/internal/report"
	"safeskill/internal/types"
)

func writeJSONError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Path == "" {
		writeJSONError(w, "path is required", http.StatusBadRequest)
		return
	}

	result, err := proxy.RunScan(filepath.Clean(req.Path), s.cfg.Workers)
	if err != nil {
		writeJSONError(w, fmt.Sprintf("scan error: %v", err), http.StatusInternalServerError)
		return
	}

	if err := report.Save(s.cfg.ReportsDir, result.Report); err != nil {
		writeJSONError(w, fmt.Sprintf("failed to save report: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result.Report)
}

func (s *Server) handleScanInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if req.Path == "" {
		writeJSONError(w, "path is required", http.StatusBadRequest)
		return
	}

	result, err := proxy.RunScan(filepath.Clean(req.Path), s.cfg.Workers)
	if err != nil {
		writeJSONError(w, fmt.Sprintf("scan error: %v", err), http.StatusInternalServerError)
		return
	}

	if err := report.Save(s.cfg.ReportsDir, result.Report); err != nil {
		writeJSONError(w, fmt.Sprintf("failed to save report: %v", err), http.StatusInternalServerError)
		return
	}

	resp := map[string]interface{}{
		"id":     result.Report.ID,
		"action":    result.Status,
		"risk":      result.Score,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, "report id required", http.StatusBadRequest)
		return
	}

	rpt, err := report.Load(s.cfg.ReportsDir, id)
	if err != nil {
		writeJSONError(w, "report not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rpt)
}

func (s *Server) handleSubmitReport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req struct {
		ID      string         `json:"id"`
		Risk    int            `json:"risk"`
		Status  string         `json:"status"`
		Summary string         `json:"summary"`
		Signals []types.Signal `json:"signals"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.ID == "" {
		writeJSONError(w, "id is required", http.StatusBadRequest)
		return
	}
	if req.Risk < 0 || req.Risk > 100 {
		writeJSONError(w, "risk must be between 0 and 100", http.StatusBadRequest)
		return
	}
	req.Status = strings.ToUpper(req.Status)
	if req.Status != "SAFE" && req.Status != "WARN" && req.Status != "BLOCKED" {
		writeJSONError(w, "status must be SAFE, WARN, or BLOCKED", http.StatusBadRequest)
		return
	}
	if req.Summary == "" {
		writeJSONError(w, "summary is required", http.StatusBadRequest)
		return
	}

	rpt := &report.Report{
		ID:      req.ID,
		Risk:    req.Risk,
		Status:  req.Status,
		Summary: req.Summary,
		Signals: req.Signals,
	}

	if err := report.Save(s.cfg.ReportsDir, rpt); err != nil {
		writeJSONError(w, fmt.Sprintf("failed to save report: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"id":  rpt.ID,
		"url": "/report/" + rpt.ID,
	})
}

func (s *Server) handleSkills(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode([]interface{}{})
}

func (s *Server) handleAlternatives(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode([]interface{}{})
}

func (s *Server) handleScanUpload(w http.ResponseWriter, r *http.Request) {
	writeJSONError(w, "not implemented", http.StatusNotImplemented)
}
