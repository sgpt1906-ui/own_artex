package server

// Experimental authenticated bridge to a separately provisioned private analysis
// controller. It never proxies worker/administration routes or accepts a target
// URL from a request. Absent configuration means the feature is unavailable.
import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

func (s *Server) registerAnalysisRoutes(mux *apiMux) {
	s.handle(mux, "POST /api/lab/{action...}", perm.Authenticated, s.analysisRequest)
	s.handle(mux, "PUT /api/lab/samples/upload", perm.Authenticated, s.analysisRequest)
}

func analysisRoute(method, action string) bool {
	if method == http.MethodPut {
		return action == "samples/upload"
	}
	if method != http.MethodPost {
		return false
	}
	switch action {
	case "capabilities", "samples/import", "samples/list", "sessions/create", "sessions/reserve", "sessions/list", "sessions/catalog", "extensions/list", "extensions/get", "plans/create", "plans/list", "plans/status", "plans/cancel":
		return true
	}
	parts := strings.Split(action, "/")
	if len(parts) != 3 || parts[0] != "sessions" {
		return false
	}
	// Controller validates canonical UUIDs as well; reject path syntax here.
	if len(parts[1]) != 36 || strings.ContainsAny(parts[1], "%?#\\") {
		return false
	}
	switch parts[2] {
	case "status", "events", "transition", "submit", "batch", "operation", "evidence", "artifacts", "extension-put", "extension-invoke", "finding-put", "finalize", "findings", "report", "reports", "tool-start", "tool-status", "tools", "tool-cancel":
		return true
	}
	return false
}

func (s *Server) analysisRequest(w http.ResponseWriter, r *http.Request) {
	origin := os.Getenv("ARTEX_ANALYSIS_URL")
	secretPath := os.Getenv("ARTEX_ANALYSIS_TOKEN_FILE")
	if origin == "" || secretPath == "" {
		writeErr(w, 503, "Analysis integration is not enabled")
		return
	}
	action := r.PathValue("action")
	if r.Method == http.MethodPut {
		action = "samples/upload"
	}
	if !analysisRoute(r.Method, action) || r.URL.RawQuery != "" {
		writeErr(w, 404, "Analysis route unavailable")
		return
	}
	target, err := url.Parse(origin)
	if err != nil || target.Hostname() == "" || target.User != nil || target.RawQuery != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") || (target.Scheme != "http" && target.Scheme != "https") {
		writeErr(w, 503, "Analysis configuration unavailable")
		return
	}
	info, err := os.Lstat(secretPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 512 {
		writeErr(w, 503, "Analysis credentials unavailable")
		return
	}
	raw, err := os.ReadFile(secretPath)
	token := strings.TrimSpace(string(raw))
	if err != nil || len(token) < 40 || strings.ContainsAny(token, " \r\n\t") {
		writeErr(w, 503, "Analysis credentials unavailable")
		return
	}
	limit := int64(65536)
	if r.Method == http.MethodPut {
		limit = 512 * 1024 * 1024
	}
	if r.ContentLength < 0 || r.ContentLength > limit {
		writeErr(w, 413, "Analysis request exceeds capacity")
		return
	}
	target.Path = "/v1/" + action
	upstream, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		writeErr(w, 400, "Invalid analysis request")
		return
	}
	upstream.ContentLength = r.ContentLength
	upstream.Header.Set("Authorization", "Bearer "+token)
	if r.Method == http.MethodPut {
		upstream.Header.Set("Content-Type", "application/octet-stream")
	} else {
		upstream.Header.Set("Content-Type", "application/json")
	}
	// Do not use environment proxies or follow a redirect with a bearer token.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 2 * time.Minute, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	response, err := client.Do(upstream)
	if err != nil {
		writeErr(w, 502, "Private analysis controller unavailable")
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		writeErr(w, 502, "Private analysis controller authorization unavailable")
		return
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		writeErr(w, 502, "Analysis redirect rejected")
		return
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1024*1024+1))
	if err != nil || len(data) > 1024*1024 {
		writeErr(w, 502, "Analysis response exceeds capacity")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(data)
}
