package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func hermesMCPTestToken() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
}

func TestNewAPIClientRequiresLoopbackAndCapability(t *testing.T) {
	token := hermesMCPTestToken()
	for _, raw := range []string{
		"https://127.0.0.1:8787",
		"http://example.test:8787",
		"http://127.0.0.1:8787/path",
		"http://user@127.0.0.1:8787",
		"http://127.0.0.1:8787/?token=x",
	} {
		if _, err := newAPIClient(raw, token); err == nil {
			t.Errorf("newAPIClient(%q) succeeded, want error", raw)
		}
	}
	for _, malformed := range []string{"", "short", base64.RawURLEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := newAPIClient(mcpAPIURL, malformed); err == nil {
			t.Errorf("newAPIClient with capability %q succeeded, want error", malformed)
		}
	}
	if _, err := newAPIClient(mcpAPIURL, token); err != nil {
		t.Fatalf("valid loopback client rejected: %v", err)
	}
}

func TestAPIClientAuthenticatesAndDecodesPausedTasks(t *testing.T) {
	token := hermesMCPTestToken()
	authHeader := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader <- r.Header.Get("Authorization")
		if r.Method != http.MethodGet || r.URL.Path != "/internal/hermes/tasks" {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"tasks":[{"id":"42","name":"Paused task","status":"paused","paused":true,"busy":false}]}`)
	}))
	defer server.Close()

	client, err := newAPIClient(server.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := client.listPausedTasks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := <-authHeader; got != "Bearer "+token {
		t.Fatalf("Authorization=%q, want bearer capability", got)
	}
	if len(tasks) != 1 || tasks[0].ID != "42" || !tasks[0].Paused || tasks[0].Busy {
		t.Fatalf("unexpected task list: %+v", tasks)
	}
}

func TestAPIClientDoesNotFollowRedirectOrLeakCapabilityInErrors(t *testing.T) {
	token := hermesMCPTestToken()
	var redirectCalls atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectCalls.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("capability leaked to redirect destination: %q", r.Header.Get("Authorization"))
		}
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/steal", http.StatusFound)
	}))
	defer origin.Close()

	client, err := newAPIClient(origin.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.do(context.Background(), http.MethodGet, "/redirect", nil, nil); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect was not refused: %v", err)
	}
	if calls := redirectCalls.Load(); calls != 0 {
		t.Fatalf("redirect destination was called %d times", calls)
	}

	errorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "bad capability: "+token)
	}))
	defer errorServer.Close()
	errorClient, err := newAPIClient(errorServer.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := errorClient.do(context.Background(), http.MethodGet, "/error", nil, nil); err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("HTTP error exposed capability or missed expected response: %v", err)
	}
}

func TestHandleRequestMCPMethodsAndNotifications(t *testing.T) {
	token := hermesMCPTestToken()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/internal/hermes/tasks" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"tasks":[]}`)
	}))
	defer server.Close()
	client, err := newAPIClient(server.URL, token)
	if err != nil {
		t.Fatal(err)
	}

	initialized := handleRequest(context.Background(), client, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage(`"init"`), Method: "initialize"})
	if initialized.Error != nil || initialized.Result == nil || string(initialized.ID) != `"init"` {
		t.Fatalf("initialize response=%+v", initialized)
	}
	listed := handleRequest(context.Background(), client, rpcRequest{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "tools/list"})
	if listed.Error != nil {
		t.Fatalf("tools/list error=%+v", listed.Error)
	}
	result, ok := listed.Result.(map[string]any)
	if !ok || len(result["tools"].([]map[string]any)) != 2 {
		t.Fatalf("tools/list result=%#v", listed.Result)
	}

	called := handleRequest(context.Background(), client, rpcRequest{
		JSONRPC: "2.0", ID: json.RawMessage(`2`), Method: "tools/call",
		Params: json.RawMessage(`{"name":"artex_list_paused_tasks","arguments":{}}`),
	})
	if called.Error != nil {
		t.Fatalf("tools/call error=%+v", called.Error)
	}
	callResult, ok := called.Result.(toolCallResult)
	if !ok || callResult.IsError || len(callResult.Content) != 1 || callResult.Content[0]["text"] != "[]" {
		t.Fatalf("tools/call result=%#v", called.Result)
	}

	if response := handleRequest(context.Background(), client, rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"}); response.JSONRPC != "" {
		t.Fatalf("notification unexpectedly produced a response: %+v", response)
	}
	invalid := handleRequest(context.Background(), client, rpcRequest{JSONRPC: "2.0", Method: "ping"})
	if invalid.Error == nil || invalid.Error.Code != -32600 || string(invalid.ID) != "null" {
		t.Fatalf("request without id was not rejected correctly: %+v", invalid)
	}
}

func TestServeParseErrorsDoNotEchoInput(t *testing.T) {
	token := hermesMCPTestToken()
	client, err := newAPIClient(mcpAPIURL, token)
	if err != nil {
		t.Fatal(err)
	}
	input := "{not-json and secret " + token + "}\n[]\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
	var output bytes.Buffer
	if err := serve(strings.NewReader(input), &output, client); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), token) || strings.Contains(output.String(), "not-json") {
		t.Fatalf("parse error echoed untrusted input: %s", output.String())
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d responses, want two (notification is silent): %s", len(lines), output.String())
	}
	var parseResp, invalidResp rpcResponse
	if err := json.Unmarshal([]byte(lines[0]), &parseResp); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &invalidResp); err != nil {
		t.Fatal(err)
	}
	if parseResp.Error == nil || parseResp.Error.Code != -32700 || invalidResp.Error == nil || invalidResp.Error.Code != -32600 {
		t.Fatalf("unexpected protocol errors: parse=%+v invalid=%+v", parseResp.Error, invalidResp.Error)
	}
}
