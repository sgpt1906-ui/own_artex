// Command artex-hermes-mcp is a deliberately small stdio MCP adapter for the
// Hermes gateway. It has no runner credentials and never starts a local shell:
// the ARTEX server accepts its loopback-only requests and delegates commands
// to the authenticated runner after checking task state and approved scope.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	protocolVersion = "2024-11-05"
	maxLineBytes    = 1 << 20
	maxBodyBytes    = 2 << 20
	maxCommandBytes = 16 << 10
	defaultTimeout  = 60_000
	maxTimeout      = 300_000
	mcpAPIURL       = "http://127.0.0.1:8787"
	cleanEnvMarker  = "ARTEX_HERMES_MCP_CLEAN"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallResult struct {
	Content []map[string]string `json:"content"`
	IsError bool                `json:"isError,omitempty"`
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

type workerTask struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"`
	Paused bool   `json:"paused"`
	Busy   bool   `json:"busy"`
}

type execRequest struct {
	Command   string `json:"command"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

type execResponse struct {
	TaskID     string `json:"task_id"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

func newAPIClient(raw, token string) (*apiClient, error) {
	if strings.TrimSpace(raw) == "" {
		raw = mcpAPIURL
	}
	capability, capabilityErr := base64.RawURLEncoding.DecodeString(token)
	if capabilityErr != nil || len(capability) != 32 {
		return nil, errors.New("ARTEX_HERMES_API_TOKEN must be a 256-bit base64url capability")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("ARTEX_HERMES_API_URL must be a loopback HTTP URL")
	}
	if u.Scheme != "http" || u.Host == "" {
		return nil, errors.New("ARTEX_HERMES_API_URL must be a loopback HTTP URL")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("ARTEX_HERMES_API_URL must use a loopback IP")
	}
	return &apiClient{
		baseURL: strings.TrimRight(u.String(), "/"),
		token:   token,
		http: &http.Client{
			Timeout: 6 * time.Minute,
			Transport: &http.Transport{
				Proxy:                 nil,
				MaxIdleConns:          4,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: 15 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *apiClient) redact(value string) string {
	if c.token != "" {
		value = strings.ReplaceAll(value, c.token, "[REDACTED]")
	}
	return value
}

func (c *apiClient) do(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		b, err := json.Marshal(input)
		if err != nil {
			return errors.New("invalid request")
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return errors.New("could not create ARTEX request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("ARTEX local API unavailable: %s", c.redact(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil || len(raw) > maxBodyBytes {
		return errors.New("ARTEX local API response exceeded its limit")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := strings.TrimSpace(c.redact(string(raw)))
		if len(message) > 512 {
			message = message[:512]
		}
		if message == "" {
			message = http.StatusText(resp.StatusCode)
		}
		return fmt.Errorf("ARTEX local API returned HTTP %d: %s", resp.StatusCode, message)
	}
	if output == nil {
		return nil
	}
	if err := json.Unmarshal(raw, output); err != nil {
		return errors.New("ARTEX local API returned invalid JSON")
	}
	return nil
}

func (c *apiClient) listPausedTasks(ctx context.Context) ([]workerTask, error) {
	var out struct {
		Tasks []workerTask `json:"tasks"`
	}
	if err := c.do(ctx, http.MethodGet, "/internal/hermes/tasks", nil, &out); err != nil {
		return nil, err
	}
	if out.Tasks == nil {
		out.Tasks = []workerTask{}
	}
	return out.Tasks, nil
}

func (c *apiClient) exec(ctx context.Context, taskID string, input execRequest) (execResponse, error) {
	var out execResponse
	if err := c.do(ctx, http.MethodPost, "/internal/hermes/tasks/"+url.PathEscape(taskID)+"/exec", input, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *apiClient) call(ctx context.Context, name string, raw json.RawMessage) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		raw = json.RawMessage(`{}`)
	}
	switch name {
	case "artex_list_paused_tasks":
		var args struct{}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		return c.listPausedTasks(ctx)
	case "artex_worker_exec":
		var args struct {
			TaskID    string `json:"task_id"`
			Command   string `json:"command"`
			TimeoutMS int    `json:"timeout_ms,omitempty"`
		}
		if err := decodeArgs(raw, &args); err != nil {
			return nil, err
		}
		args.TaskID = strings.TrimSpace(args.TaskID)
		if args.TaskID == "" || len(args.TaskID) > 19 {
			return nil, errors.New("task_id must be a positive numeric ARTEX task ID")
		}
		for _, r := range args.TaskID {
			if r < '0' || r > '9' {
				return nil, errors.New("task_id must be a positive numeric ARTEX task ID")
			}
		}
		if args.TaskID == "0" || strings.Trim(args.TaskID, "0") == "" {
			return nil, errors.New("task_id must be a positive numeric ARTEX task ID")
		}
		if len(args.Command) == 0 || len(args.Command) > maxCommandBytes || strings.IndexByte(args.Command, 0) >= 0 {
			return nil, fmt.Errorf("command must be 1..%d bytes and contain no NUL", maxCommandBytes)
		}
		if args.TimeoutMS == 0 {
			args.TimeoutMS = defaultTimeout
		}
		if args.TimeoutMS < 1_000 || args.TimeoutMS > maxTimeout {
			return nil, fmt.Errorf("timeout_ms must be between 1000 and %d", maxTimeout)
		}
		callCtx, cancel := context.WithTimeout(ctx, time.Duration(args.TimeoutMS+15_000)*time.Millisecond)
		defer cancel()
		return c.exec(callCtx, args.TaskID, execRequest{Command: args.Command, TimeoutMS: args.TimeoutMS})
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func decodeArgs(raw json.RawMessage, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return fmt.Errorf("invalid tool arguments: %w", err)
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("invalid trailing tool arguments")
	}
	return nil
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "artex_list_paused_tasks",
			"description": "List tasks explicitly paused by an operator since this ARTEX process started. Restored and safety-paused tasks are not eligible. Worker commands require the task to remain paused, unqueued, and unfinished.",
			"annotations": map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		},
		{
			"name":        "artex_worker_exec",
			"description": "Run a command only in an unfinished task explicitly paused by an operator during this ARTEX process. It runs through the authenticated ARTEX runner, never in the ARTEX app container, and egress uses the task's current operator-approved scope. Resume/admission is blocked until the runner command finishes.",
			"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": true},
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id":    map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,18}$", "description": "Positive numeric ARTEX task ID from artex_list_paused_tasks"},
					"command":    map[string]any{"type": "string", "minLength": 1, "maxLength": maxCommandBytes, "description": "Shell command to run in the selected ARTEX task worker"},
					"timeout_ms": map[string]any{"type": "integer", "minimum": 1000, "maximum": maxTimeout, "default": defaultTimeout},
				},
				"required":             []string{"task_id", "command"},
				"additionalProperties": false,
			},
		},
	}
}

func validRPCID(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var id any
	if dec.Decode(&id) != nil || dec.Decode(new(any)) != io.EOF {
		return false
	}
	switch value := id.(type) {
	case string:
		return true
	case json.Number:
		return !strings.ContainsAny(string(value), ".eE")
	default:
		return false
	}
}

func invalidRPCRequest(id json.RawMessage) rpcResponse {
	if !validRPCID(id) {
		id = json.RawMessage("null")
	}
	return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32600, Message: "Invalid Request"}}
}

func handleRequest(ctx context.Context, client *apiClient, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return invalidRPCRequest(req.ID)
	}
	if len(req.ID) == 0 {
		if strings.HasPrefix(req.Method, "notifications/") {
			return rpcResponse{}
		}
		return invalidRPCRequest(nil)
	}
	if !validRPCID(req.ID) || strings.HasPrefix(req.Method, "notifications/") {
		return invalidRPCRequest(req.ID)
	}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]string{"name": "artex-hermes-mcp", "version": "0.1.0"},
		}
	case "notifications/initialized":
		return rpcResponse{}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": toolDefinitions()}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := decodeArgs(req.Params, &params); err != nil || params.Name == "" {
			resp.Error = &rpcError{Code: -32602, Message: "Invalid tool call parameters"}
			return resp
		}
		result, err := client.call(ctx, params.Name, params.Arguments)
		if err != nil {
			resp.Result = toolCallResult{Content: []map[string]string{{"type": "text", "text": err.Error()}}, IsError: true}
			return resp
		}
		text, err := json.Marshal(result)
		if err != nil {
			resp.Result = toolCallResult{Content: []map[string]string{{"type": "text", "text": "Could not encode tool result"}}, IsError: true}
			return resp
		}
		resp.Result = toolCallResult{Content: []map[string]string{{"type": "text", "text": string(text)}}}
	default:
		resp.Error = &rpcError{Code: -32601, Message: "Method not found"}
	}
	return resp
}

func serve(in io.Reader, out io.Writer, client *apiClient) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxLineBytes)
	writer := bufio.NewWriter(out)
	defer writer.Flush()
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if !json.Valid(line) {
			// Parse errors have no reliable ID. The raw input is never echoed to
			// stderr or stdout.
			if err := writeRPC(writer, rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: -32700, Message: "Parse error"}}); err != nil {
				return err
			}
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := writeRPC(writer, invalidRPCRequest(nil)); err != nil {
				return err
			}
			continue
		}
		response := handleRequest(context.Background(), client, req)
		if len(response.JSONRPC) == 0 {
			continue
		}
		if err := writeRPC(writer, response); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read MCP input: %w", err)
	}
	return nil
}

func writeRPC(w *bufio.Writer, response rpcResponse) error {
	b, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("encode MCP response: %w", err)
	}
	if _, err := w.Write(b); err != nil {
		return err
	}
	if err := w.WriteByte('\n'); err != nil {
		return err
	}
	return w.Flush()
}

func cleanEnvironmentPresent(apiURL, token string) bool {
	path := "/usr/bin:/bin"
	if os.PathSeparator == '\\' {
		path = `C:\Windows\System32`
	}
	allowed := map[string]string{
		"PATH":                   path,
		"LANG":                   "C.UTF-8",
		"ARTEX_HERMES_API_URL":   apiURL,
		"ARTEX_HERMES_API_TOKEN": token,
		cleanEnvMarker:           "1",
	}
	for _, item := range os.Environ() {
		key, value, ok := strings.Cut(item, "=")
		want, known := allowed[key]
		if !ok || !known || value != want {
			return false
		}
		delete(allowed, key)
	}
	return len(allowed) == 0
}

func main() {
	client, err := newAPIClient(os.Getenv("ARTEX_HERMES_API_URL"), os.Getenv("ARTEX_HERMES_API_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-hermes-mcp:", err)
		os.Exit(2)
	}
	if err := reexecWithCleanEnvironment(client.baseURL, client.token); err != nil {
		fmt.Fprintln(os.Stderr, "artex-hermes-mcp: could not start with a clean environment")
		os.Exit(2)
	}
	if err := serve(os.Stdin, os.Stdout, client); err != nil {
		fmt.Fprintln(os.Stderr, "artex-hermes-mcp:", err)
		os.Exit(1)
	}
}
