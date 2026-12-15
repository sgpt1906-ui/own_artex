package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const (
	hermesWorkerMaxBody    = 20 << 10
	hermesWorkerMaxCommand = 16 << 10
	hermesWorkerMaxTimeout = 300_000
	hermesWorkerMaxList    = 200
)

type hermesWorkerTask struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"`
	Paused bool   `json:"paused"`
	Busy   bool   `json:"busy"`
}

type hermesWorkerExecRequest struct {
	Command   string `json:"command"`
	TimeoutMS int    `json:"timeout_ms"`
}

type hermesWorkerExecResponse struct {
	TaskID     string `json:"task_id"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

// WithHermesEnabled exposes the narrow loopback-only runner adapter used by the
// Hermes MCP stdio server. The gateway itself never receives ARTEX_RUNNER_TOKEN.
// The random capability is passed only to the adapter child by the process
// supervisor; it is not persisted or logged.
func WithHermesEnabled(enabled bool) Option {
	token := ""
	if enabled {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			panic("server: cannot create Hermes worker capability: " + err.Error())
		}
		token = base64.RawURLEncoding.EncodeToString(raw)
	}
	return func(s *Server) {
		s.hermesEnabled = enabled
		s.hermesWorkerToken = token
	}
}

// HermesWorkerToken returns the process-local capability for configuring the
// stdio adapter child. Callers must never log, persist, or expose this value to
// the gateway's other subprocesses.
func (s *Server) HermesWorkerToken() string {
	if s == nil || !s.hermesEnabled {
		return ""
	}
	return s.hermesWorkerToken
}

// markHermesOperatorPausedLocked is called only while concMu is held. A pause
// restored from disk or caused by safety cleanup is not sufficient authorization
// for a Hermes command; an operator must pause the task during this process.
func (s *Server) markHermesOperatorPausedLocked(taskID string, eligible bool) {
	if s.hermesOperatorPaused == nil {
		s.hermesOperatorPaused = make(map[string]struct{})
	}
	if eligible {
		s.hermesOperatorPaused[taskID] = struct{}{}
	} else {
		delete(s.hermesOperatorPaused, taskID)
	}
}

func (s *Server) hermesWorkerAuthorized(r *http.Request) bool {
	if s.hermesWorkerToken == "" {
		return false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return false
	}
	provided := strings.TrimPrefix(values[0], "Bearer ")
	if provided == "" || strings.ContainsAny(provided, " \t\r\n") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.hermesWorkerToken)) == 1
}

func (s *Server) hermesWorkerLocalOnly(w http.ResponseWriter, r *http.Request) bool {
	if !s.hermesEnabled {
		http.NotFound(w, r)
		return false
	}
	if !remoteAddrIsLoopback(r.RemoteAddr) {
		writeErr(w, http.StatusForbidden, "loopback only")
		return false
	}
	if !s.hermesWorkerAuthorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		writeErr(w, http.StatusServiceUnavailable, "ARTEX runner is not configured")
		return false
	}
	return true
}

func remoteAddrIsLoopback(raw string) bool {
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = strings.Trim(raw, "[]")
	}
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// GET /internal/hermes/tasks returns only tasks explicitly paused by an
// operator since this server process started. Restored, queued, and safety-paused
// tasks are deliberately ineligible.
func (s *Server) hermesWorkerTasks(w http.ResponseWriter, r *http.Request) {
	if !s.hermesWorkerLocalOnly(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.m == nil || s.engine == nil {
		writeErr(w, http.StatusServiceUnavailable, "ARTEX task manager is unavailable")
		return
	}

	tasks := s.m.List()
	s.concMu.Lock()
	busyTasks := make(map[string]struct{}, len(s.hermesExecTasks))
	for id := range s.hermesExecTasks {
		busyTasks[id] = struct{}{}
	}
	operatorPaused := make(map[string]struct{}, len(s.hermesOperatorPaused))
	for id := range s.hermesOperatorPaused {
		operatorPaused[id] = struct{}{}
	}
	s.concMu.Unlock()

	out := make([]hermesWorkerTask, 0)
	for _, task := range tasks {
		if task == nil {
			continue
		}
		state := task.lifecycleSnapshot()
		if _, eligible := operatorPaused[task.ID]; !eligible || !state.Paused || !s.engine.IsPaused(task.ID) || state.Queued || state.CompletedAt != 0 || isTerminalStatus(state.Status) {
			continue
		}
		_, busy := busyTasks[task.ID]
		out = append(out, hermesWorkerTask{
			ID:     task.ID,
			Name:   state.Name,
			Status: s.resolvedTaskStatus(task),
			Paused: true,
			Busy:   busy,
		})
		if len(out) == hermesWorkerMaxList {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": out})
}

// POST /internal/hermes/tasks/{id}/exec sends a command to the existing
// ARTEX runner. The task's approved egress scope and deny rules are read from
// PostgreSQL; neither is supplied by Hermes. A per-task admission barrier keeps
// ARTEX from resuming that task while the external worker command is in flight.
func (s *Server) hermesWorkerExec(w http.ResponseWriter, r *http.Request) {
	if !s.hermesWorkerLocalOnly(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 || strconv.FormatInt(tid, 10) != id {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	if s.m == nil || s.engine == nil {
		writeErr(w, http.StatusServiceUnavailable, "ARTEX task manager is unavailable")
		return
	}
	var req hermesWorkerExecRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, hermesWorkerMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid command request")
		return
	}
	if len(req.Command) == 0 || len(req.Command) > hermesWorkerMaxCommand || strings.IndexByte(req.Command, 0) >= 0 {
		writeErr(w, http.StatusBadRequest, "command must be 1..16384 bytes and contain no NUL")
		return
	}
	if req.TimeoutMS == 0 {
		req.TimeoutMS = 60_000
	}
	if req.TimeoutMS < 1_000 || req.TimeoutMS > hermesWorkerMaxTimeout {
		writeErr(w, http.StatusBadRequest, "timeout_ms must be between 1000 and 300000")
		return
	}

	task, ok := s.m.Task(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if err := s.reserveHermesWorkerTask(task, id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	defer s.releaseHermesWorkerTask(id)

	info, err := taskSandboxRunInfoChecked(s.m.PG(), s.m.dir, id)
	if err != nil {
		log.Printf("[hermes-worker] task %s scope lookup failed; refusing execution", id)
		writeErr(w, http.StatusServiceUnavailable, "task scope is unavailable; refusing worker execution")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutMS+15_000)*time.Millisecond)
	stopServerCancel := func() bool { return false }
	if s.ctx != nil {
		stopServerCancel = context.AfterFunc(s.ctx, cancel)
	}
	defer func() {
		stopServerCancel()
		cancel()
	}()
	res, err := s.sandboxClient.Exec(ctx, id, sandbox.ExecRequest{
		Argv:         []string{"bash", "-lc", req.Command},
		Workdir:      "/workspace",
		TimeoutMS:    req.TimeoutMS,
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
		DenyRules:    info.DenyRules,
	})
	if err != nil {
		log.Printf("[hermes-worker] task %s runner execution failed; no local fallback is available", id)
		writeErr(w, http.StatusServiceUnavailable, "ARTEX runner execution failed; no local fallback is available")
		return
	}
	log.Printf("[hermes-worker] task %s command finished: exit=%d timed_out=%v duration_ms=%d", id, res.ExitCode, res.TimedOut, res.DurationMS)
	writeJSON(w, http.StatusOK, hermesWorkerExecResponse{
		TaskID:     id,
		ExitCode:   res.ExitCode,
		Stdout:     res.Stdout,
		Stderr:     res.Stderr,
		Truncated:  res.Truncated,
		TimedOut:   res.TimedOut,
		DurationMS: res.DurationMS,
	})
}

func (s *Server) reserveHermesWorkerTask(task *Task, id string) error {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	current, exists := s.m.Task(id)
	if !exists || current != task || s.engine.IsDeleting(id) {
		return errHermesWorkerTaskUnavailable
	}
	if !s.engine.beginTaskOperation(id) {
		return errHermesWorkerTaskUnavailable
	}
	state := task.lifecycleSnapshot()
	_, operatorPaused := s.hermesOperatorPaused[id]
	if !operatorPaused || !state.Paused || !s.engine.IsPaused(id) || state.Queued || state.CompletedAt != 0 || isTerminalStatus(state.Status) || task.localPauseIncomplete {
		s.engine.decInflight(id)
		return errHermesWorkerTaskNotPaused
	}
	if _, busy := s.hermesExecTasks[id]; busy {
		s.engine.decInflight(id)
		return errHermesWorkerTaskBusy
	}
	if s.hermesExecTasks == nil {
		s.hermesExecTasks = make(map[string]struct{})
	}
	s.hermesExecTasks[id] = struct{}{}
	return nil
}

func (s *Server) releaseHermesWorkerTask(id string) {
	// Drop the inflight reference before taking concMu: task deletion may already
	// have installed its barrier and be waiting for this reference to drain.
	s.engine.decInflight(id)
	s.concMu.Lock()
	delete(s.hermesExecTasks, id)
	s.concMu.Unlock()
}

func (s *Server) clearHermesTaskState(id string) {
	s.concMu.Lock()
	delete(s.hermesExecTasks, id)
	delete(s.hermesOperatorPaused, id)
	s.concMu.Unlock()
}

var (
	errHermesWorkerTaskUnavailable = errors.New("task is being deleted or unavailable")
	errHermesWorkerTaskNotPaused   = errors.New("task must be explicitly paused by an operator in this server process and not queued or finished")
	errHermesWorkerTaskBusy        = errors.New("another Hermes worker command is already running for this task")
)

func registerHermesWorkerRoutes(root *http.ServeMux, s *Server) {
	root.HandleFunc("GET /internal/hermes/tasks", s.hermesWorkerTasks)
	root.HandleFunc("POST /internal/hermes/tasks/{id}/exec", s.hermesWorkerExec)
}
