package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"feed-to-pwn/internal/storage"
)

// Server wires HTTP routes to storage (read/search only; feed + scans run in background).
type Server struct {
	Store      *storage.Store
	HostTTL    time.Duration
	Logger     *log.Logger
	WebFS      http.Handler
	WebMountOK bool
}

// NewMux builds the application router (Go 1.22+ patterns).
func (s *Server) NewMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	mux.HandleFunc("GET /api/v1/cves", s.handleCVEList)
	mux.HandleFunc("GET /api/v1/cves/{id}", s.handleCVEGet)
	mux.HandleFunc("GET /api/v1/cves/{id}/findings", s.handleFindingsByCVE)
	mux.HandleFunc("GET /api/v1/plans/{cve_id}", s.handlePlanGet)
	mux.HandleFunc("GET /api/v1/search/cve", s.handleSearchCVE)
	mux.HandleFunc("GET /api/v1/search/ip", s.handleSearchIP)
	mux.HandleFunc("GET /api/v1/findings", s.handleFindings)
	mux.HandleFunc("GET /api/v1/hosts", s.handleHosts)
	mux.HandleFunc("GET /api/v1/scan-jobs", s.handleScanJobs)

	if s.WebMountOK && s.WebFS != nil {
		mux.Handle("GET /app/", http.StripPrefix("/app", s.WebFS))
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/app/", http.StatusFound)
		})
	}
	return mux
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.Store.ListProcessedHostSummaries(r.Context(), limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleScanJobs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := s.Store.ListScanJobsRecent(r.Context(), limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": jobs})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := s.Store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "db": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.Store.Stats(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleCVEList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.Store.ListCVEs(r.Context(), limit, offset, q)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) handleCVEGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	b, err := s.Store.GetIntel(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) handlePlanGet(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cve_id")
	b, err := s.Store.GetPlanJSON(r.Context(), cveID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) handleSearchCVE(w http.ResponseWriter, r *http.Request) {
	val := strings.TrimSpace(r.URL.Query().Get("value"))
	if val == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing value"})
		return
	}
	http.Redirect(w, r, "/api/v1/cves/"+val, http.StatusFound)
}

func (s *Server) handleSearchIP(w http.ResponseWriter, r *http.Request) {
	val := strings.TrimSpace(r.URL.Query().Get("value"))
	if val == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing value"})
		return
	}
	host := val
	if h, _, err := net.SplitHostPort(val); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	rows, err := s.Store.ListHostServicesByIP(r.Context(), host, s.HostTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	confirmedFindings, _ := s.Store.ListFindingsByIPKind(r.Context(), host, "confirmed", 200, 0)
	contextSignals, _ := s.Store.ListFindingsByIPKind(r.Context(), host, "context", 200, 0)
	groupedConfirmed := groupFindingsByToolAndCVE(confirmedFindings)
	groupedContext := groupFindingsByToolAndCVE(contextSignals)
	confirmed := confirmedCVEIDsFromFindings(confirmedFindings)
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":                    host,
		"services":              rows,
		"findings":              confirmedFindings,
		"findings_grouped":      groupedConfirmed,
		"context_signals":       contextSignals,
		"context_grouped":       groupedContext,
		"cves_confirmed":        confirmed,
		"confirmed_count":       len(confirmedFindings),
		"context_signals_count": len(contextSignals),
	})
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	cveID := strings.TrimSpace(r.URL.Query().Get("cve_id"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = "confirmed"
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	switch {
	case ip != "":
		if parsed := net.ParseIP(ip); parsed != nil {
			ip = parsed.String()
		}
		rows, err := s.Store.ListFindingsByIPKind(r.Context(), ip, kind, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ip": ip, "kind": kind, "items": rows})
		return
	case cveID != "":
		rows, err := s.Store.ListFindingsByCVEKind(r.Context(), cveID, kind, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"cve_id": cveID, "kind": kind, "items": rows})
		return
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "provide ip or cve_id"})
		return
	}
}

func (s *Server) handleFindingsByCVE(w http.ResponseWriter, r *http.Request) {
	cveID := strings.TrimSpace(r.PathValue("id"))
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = "confirmed"
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	rows, err := s.Store.ListFindingsByCVEKind(r.Context(), cveID, kind, limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cve_id": cveID, "kind": kind, "items": rows})
}
