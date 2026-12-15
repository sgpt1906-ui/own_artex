package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

func hermesWorkerTestServer(m *Manager, runner *stubSandboxClient) *Server {
	s := newAdmissionTestServer(m, nil)
	s.ctx = context.Background()
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = runner
	s.engine.SetSandbox(runner, sandbox.ModeRequired, m.dir)
	WithHermesEnabled(true)(s)
	return s
}

func hermesWorkerRequest(handler http.Handler, method, path, remoteAddr, token string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RemoteAddr = remoteAddr
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

func TestHermesWorkerRoutesRequireLoopbackAndCapability(t *testing.T) {
	runner := &stubSandboxClient{}
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: runner}
	WithHermesEnabled(true)(s)
	token := s.HermesWorkerToken()
	if token == "" {
		t.Fatal("enabled Hermes adapter has no capability token")
	}
	handler := s.handlerFor(newAPIMux())

	for name, tc := range map[string]struct {
		remote string
		token  string
		want   int
	}{
		"missing capability": {remote: "127.0.0.1:1234", want: http.StatusUnauthorized},
		"wrong capability":   {remote: "127.0.0.1:1234", token: "wrong-token", want: http.StatusUnauthorized},
		"non-loopback peer":  {remote: "192.0.2.8:1234", token: token, want: http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			w := hermesWorkerRequest(handler, http.MethodGet, "/internal/hermes/tasks", tc.remote, tc.token, nil)
			if w.Code != tc.want {
				t.Fatalf("status=%d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}

	// A valid capability reaches the registered internal handler (which then
	// fails closed because this access-control-only fixture has no manager).
	w := hermesWorkerRequest(handler, http.MethodGet, "/internal/hermes/tasks", "[::1]:1234", token, nil)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "task manager") {
		t.Fatalf("valid loopback request did not reach Hermes handler: status=%d body=%s", w.Code, w.Body.String())
	}

	s.hermesEnabled = false
	w = hermesWorkerRequest(handler, http.MethodGet, "/internal/hermes/tasks", "127.0.0.1:1234", token, nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("disabled Hermes route status=%d, want 404", w.Code)
	}
}

func TestHermesWorkerListExcludesSafetyAndRestoredPauses(t *testing.T) {
	m, _, task := newSandboxPauseTestTask(t)
	runner := &stubSandboxClient{}
	s := hermesWorkerTestServer(m, runner)
	t.Cleanup(func() { s.engine.StopTask(task.ID) })
	if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortSandboxUnavailable); err != nil {
		t.Fatal(err)
	}

	handler := s.handlerFor(newAPIMux())
	w := hermesWorkerRequest(handler, http.MethodGet, "/internal/hermes/tasks", "127.0.0.1:1234", s.HermesWorkerToken(), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list status=%d: %s", w.Code, w.Body.String())
	}
	var list struct {
		Tasks []hermesWorkerTask `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Tasks) != 0 {
		t.Fatalf("safety-paused task was offered to Hermes: %+v", list.Tasks)
	}

	body, _ := json.Marshal(hermesWorkerExecRequest{Command: "true", TimeoutMS: 1000})
	w = hermesWorkerRequest(handler, http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", "127.0.0.1:1234", s.HermesWorkerToken(), body)
	if w.Code != http.StatusConflict {
		t.Fatalf("safety-paused task execution status=%d, want 409: %s", w.Code, w.Body.String())
	}
	if len(runner.execs) != 0 {
		t.Fatalf("runner called for an ineligible pause: %+v", runner.execs)
	}

	// A fresh server process has no in-memory operator-pause capability even if
	// PostgreSQL restores the paused bit. Restored pauses must stay ineligible.
	restored := hermesWorkerTestServer(m, runner)
	t.Cleanup(func() { restored.engine.StopTask(task.ID) })
	restored.engine.Pause(task.ID, agent.AbortPausedOnReload)
	restoredHandler := restored.handlerFor(newAPIMux())
	w = hermesWorkerRequest(restoredHandler, http.MethodGet, "/internal/hermes/tasks", "127.0.0.1:1234", restored.HermesWorkerToken(), nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Tasks) != 0 {
		t.Fatalf("restored pause was offered to Hermes: status=%d body=%s tasks=%+v", w.Code, w.Body.String(), list.Tasks)
	}
}

func TestHermesWorkerExecPreservesPauseBarrierUntilRunnerReturns(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	runner := &stubSandboxClient{}
	s = hermesWorkerTestServer(m, runner)
	t.Cleanup(func() { s.engine.StopTask(task.ID) })
	if _, err := m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'worker.example.test', 'manual', true)`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatalf("operator pause failed: %v", err)
	}

	entered := make(chan sandbox.ExecRequest, 1)
	release := make(chan struct{})
	runner.execFn = func(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		if taskID != task.ID {
			t.Errorf("runner task id=%q, want %q", taskID, task.ID)
		}
		entered <- req
		select {
		case <-release:
			return sandbox.ExecResponse{ExitCode: 0, Stdout: "done", DurationMS: 17}, nil
		case <-ctx.Done():
			return sandbox.ExecResponse{}, ctx.Err()
		}
	}

	handler := s.handlerFor(newAPIMux())
	body, err := json.Marshal(hermesWorkerExecRequest{Command: "printf done", TimeoutMS: 5000})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:2222"
	request.Header.Set("Authorization", "Bearer "+s.HermesWorkerToken())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(response, request)
		close(done)
	}()

	var execRequest sandbox.ExecRequest
	select {
	case execRequest = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Hermes handler did not reach runner")
	}
	if execRequest.Workdir != "/workspace" || execRequest.TimeoutMS != 5000 || len(execRequest.Argv) != 3 || execRequest.Argv[0] != "bash" || execRequest.Argv[1] != "-lc" || execRequest.Argv[2] != "printf done" {
		t.Fatalf("unexpected runner request: %+v", execRequest)
	}
	foundScope := false
	for _, domain := range execRequest.ScopeDomains {
		if domain == "worker.example.test" {
			foundScope = true
		}
	}
	if !foundScope {
		t.Fatalf("runner did not receive the operator-approved scope: %+v", execRequest.ScopeDomains)
	}
	if s.engine.inflightCount(task.ID) != 1 {
		t.Fatalf("runner command was not tracked as inflight: %d", s.engine.inflightCount(task.ID))
	}

	// Concurrent commands and every admission/resume path must see the same
	// concMu-protected barrier until the external runner operation has returned.
	busyBody, _ := json.Marshal(hermesWorkerExecRequest{Command: "false", TimeoutMS: 1000})
	busy := hermesWorkerRequest(handler, http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", "127.0.0.1:2223", s.HermesWorkerToken(), busyBody)
	if busy.Code != http.StatusConflict {
		t.Fatalf("second command status=%d, want 409: %s", busy.Code, busy.Body.String())
	}
	if _, err := s.applyTaskControl(task, "resume"); err == nil || !strings.Contains(err.Error(), "active Hermes worker command") {
		t.Fatalf("resume was not blocked during runner command: %v", err)
	}
	if _, err := s.admitTask(task, "resume"); err == nil || !strings.Contains(err.Error(), "active Hermes worker command") {
		t.Fatalf("admission was not blocked during runner command: %v", err)
	}

	list := hermesWorkerRequest(handler, http.MethodGet, "/internal/hermes/tasks", "127.0.0.1:2224", s.HermesWorkerToken(), nil)
	var listed struct {
		Tasks []hermesWorkerTask `json:"tasks"`
	}
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &listed) != nil || len(listed.Tasks) != 1 || !listed.Tasks[0].Busy {
		t.Fatalf("busy task was not reported: status=%d body=%s tasks=%+v", list.Code, list.Body.String(), listed.Tasks)
	}

	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Hermes handler did not return after runner completed")
	}
	if response.Code != http.StatusOK {
		t.Fatalf("runner response status=%d body=%s", response.Code, response.Body.String())
	}
	var result hermesWorkerExecResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.TaskID != task.ID || result.ExitCode != 0 || result.Stdout != "done" || result.DurationMS != 17 {
		t.Fatalf("unexpected execution response: %+v", result)
	}
	if s.engine.inflightCount(task.ID) != 0 || !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatalf("runner return lifted pause or leaked inflight operation: inflight=%d enginePaused=%v task=%+v", s.engine.inflightCount(task.ID), s.engine.IsPaused(task.ID), task.lifecycleSnapshot())
	}

	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatalf("resume remained blocked after runner returned: %v", err)
	}
	s.concMu.Lock()
	_, stillEligible := s.hermesOperatorPaused[task.ID]
	_, stillBusy := s.hermesExecTasks[task.ID]
	s.concMu.Unlock()
	if stillEligible || stillBusy {
		t.Fatalf("Hermes task state not released after resume: eligible=%v busy=%v", stillEligible, stillBusy)
	}
}

func TestHermesWorkerExecCancelsWhenServerShutsDown(t *testing.T) {
	m, _, task := newSandboxPauseTestTask(t)
	runner := &stubSandboxClient{}
	s := hermesWorkerTestServer(m, runner)
	serverCtx, cancelServer := context.WithCancel(context.Background())
	s.ctx = serverCtx
	t.Cleanup(func() {
		cancelServer()
		s.engine.StopTask(task.ID)
	})
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	runner.execFn = func(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		close(entered)
		<-ctx.Done()
		return sandbox.ExecResponse{}, ctx.Err()
	}
	handler := s.handlerFor(newAPIMux())
	body, _ := json.Marshal(hermesWorkerExecRequest{Command: "sleep 30", TimeoutMS: 30_000})
	request := httptest.NewRequest(http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", bytes.NewReader(body))
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Authorization", "Bearer "+s.HermesWorkerToken())
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(response, request)
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Hermes handler did not reach runner")
	}
	cancelServer()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("server shutdown did not cancel the runner command")
	}
	if response.Code != http.StatusServiceUnavailable || s.engine.inflightCount(task.ID) != 0 || !task.lifecycleSnapshot().Paused {
		t.Fatalf("shutdown did not fail closed and drain operation: status=%d inflight=%d state=%+v body=%s", response.Code, s.engine.inflightCount(task.ID), task.lifecycleSnapshot(), response.Body.String())
	}
}

func TestHermesWorkerRejectsCallerSuppliedScopeAndRunnerFailure(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	runner := &stubSandboxClient{execErr: sandbox.ErrRunnerUnavailable}
	s = hermesWorkerTestServer(m, runner)
	t.Cleanup(func() { s.engine.StopTask(task.ID) })
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	handler := s.handlerFor(newAPIMux())

	badScope := []byte(`{"command":"true","timeout_ms":1000,"scope_domains":["attacker.test"]}`)
	w := hermesWorkerRequest(handler, http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", "127.0.0.1:1234", s.HermesWorkerToken(), badScope)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("caller-supplied scope status=%d, want 400: %s", w.Code, w.Body.String())
	}
	if len(runner.execs) != 0 {
		t.Fatalf("runner called before request validation: %+v", runner.execs)
	}

	body, _ := json.Marshal(hermesWorkerExecRequest{Command: "true", TimeoutMS: 1000})
	w = hermesWorkerRequest(handler, http.MethodPost, "/internal/hermes/tasks/"+task.ID+"/exec", "127.0.0.1:1234", s.HermesWorkerToken(), body)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "no local fallback") {
		t.Fatalf("runner failure did not fail closed: status=%d body=%s", w.Code, w.Body.String())
	}
	if len(runner.execs) != 1 || !task.lifecycleSnapshot().Paused || !s.engine.IsPaused(task.ID) {
		t.Fatalf("runner failure bypassed runner or lifted task pause: calls=%d state=%+v", len(runner.execs), task.lifecycleSnapshot())
	}
}

func TestRemoteAddrIsLoopbackUsesSocketPeerOnly(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{addr: "127.0.0.1:8787", want: true},
		{addr: "[::1]:8787", want: true},
		{addr: "192.0.2.10:8787", want: false},
		{addr: "localhost:8787", want: false},
		{addr: "", want: false},
	} {
		if got := remoteAddrIsLoopback(tc.addr); got != tc.want {
			t.Errorf("remoteAddrIsLoopback(%q)=%v, want %v", tc.addr, got, tc.want)
		}
	}
}
