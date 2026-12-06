package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalysisRouteAllowlist(t *testing.T) {
	for _, path := range []string{"capabilities", "samples/import", "sessions/create", "sessions/list", "sessions/12345678-1234-4234-8234-123456789012/status", "sessions/12345678-1234-4234-8234-123456789012/finalize"} {
		if !analysisRoute("POST", path) {
			t.Errorf("rejected allowed path %s", path)
		}
	}
	for _, path := range []string{"worker/123/claim", "admin/keys", "sessions/../../worker/claim", "https://private", "sessions/x/status", "sessions/12345678-1234-4234-8234-123456789012/exec"} {
		if analysisRoute("POST", path) {
			t.Errorf("allowed forbidden path %s", path)
		}
	}
	if !analysisRoute("PUT", "samples/upload") || analysisRoute("GET", "capabilities") {
		t.Fatal("method policy mismatch")
	}
}

func TestAnalysisDisabledByDefault(t *testing.T) {
	t.Setenv("ARTEX_ANALYSIS_URL", "")
	recorder := httptest.NewRecorder()
	(&Server{}).analysisRequest(recorder, httptest.NewRequest("POST", "/api/lab/capabilities", strings.NewReader("{}")))
	if recorder.Code != 503 {
		t.Fatalf("status %d", recorder.Code)
	}
}

func TestAnalysisForwardingDoesNotForwardBrowserCredentials(t *testing.T) {
	token := strings.Repeat("x", 64)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/capabilities" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" {
			t.Error("credential or route separation failed")
		}
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != "{}" {
			t.Error("request body changed")
		}
		w.Header().Set("Set-Cookie", "must-not-forward=1")
		_, _ = w.Write([]byte(`{"unknown_file_execution":false}`))
	}))
	defer upstream.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_ANALYSIS_URL", upstream.URL)
	t.Setenv("ARTEX_ANALYSIS_TOKEN_FILE", file)
	request := httptest.NewRequest("POST", "/api/lab/capabilities", strings.NewReader("{}"))
	request.SetPathValue("action", "capabilities")
	request.Header.Set("Authorization", "Bearer browser-secret")
	request.Header.Set("Cookie", "browser-cookie=1")
	recorder := httptest.NewRecorder()
	(&Server{}).analysisRequest(recorder, request)
	if recorder.Code != 200 || recorder.Header().Get("Set-Cookie") != "" {
		t.Fatalf("status/headers %d %v", recorder.Code, recorder.Header())
	}
}

func TestAnalysisRejectsRedirectsAndPublicTokenFiles(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.invalid/")
		w.WriteHeader(302)
	}))
	defer upstream.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_ANALYSIS_URL", upstream.URL)
	t.Setenv("ARTEX_ANALYSIS_TOKEN_FILE", file)
	call := func() int {
		request := httptest.NewRequest("POST", "/api/lab/capabilities", strings.NewReader("{}"))
		request.SetPathValue("action", "capabilities")
		recorder := httptest.NewRecorder()
		(&Server{}).analysisRequest(recorder, request)
		return recorder.Code
	}
	if call() != 502 {
		t.Fatal("redirect not rejected")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if call() != 503 {
		t.Fatal("public token not rejected")
	}
}

func TestAnalysisUpstreamAuthFailureDoesNotInvalidateBrowserSession(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer upstream.Close()
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(strings.Repeat("x", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_ANALYSIS_URL", upstream.URL)
	t.Setenv("ARTEX_ANALYSIS_TOKEN_FILE", file)
	request := httptest.NewRequest("POST", "/api/lab/capabilities", strings.NewReader("{}"))
	request.SetPathValue("action", "capabilities")
	recorder := httptest.NewRecorder()
	(&Server{}).analysisRequest(recorder, request)
	if recorder.Code != 502 {
		t.Fatalf("upstream credential failure forwarded as browser auth failure: %d", recorder.Code)
	}
}
