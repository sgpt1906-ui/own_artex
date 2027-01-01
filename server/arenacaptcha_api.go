package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// Arena captcha surface (Function → Browser in the web UI): when an
// Arena web chat parked on a Security Verification check inside a
// bridge tab, the operator solves it HERE, in the tab itself, through
// ARTEX. The bridge keeps the request parked (ARENA_CAPTCHA_WAIT) and
// serves the tab screenshot + trusted clicks:
//
//	GET  /api/arena-captcha/state         slots of bridges 1..3 parked on a captcha
//	GET  /api/arena-captcha/screenshot.jpg?bridge=N&slot=K   live tab JPEG
//	POST /api/arena-captcha/click         {bridge, slot, x, y} trusted CDP click
//
// These proxy to the bridge(s) (arena-bridge[-2|-3]:8799), authenticating
// with the gateway key of a matching LLM profile (or ARENA_BRIDGE_N_KEY).

func (s *Server) registerArenaCaptchaRoutes(mux *apiMux) {
	s.handle(mux, "GET /api/arena-captcha/state", perm.Authenticated, s.arenaCaptchaState)
	s.handle(mux, "GET /api/arena-captcha/screenshot.jpg", perm.Authenticated, s.arenaCaptchaScreenshot)
	s.handle(mux, "GET /api/arena-captcha/live.mjpg", perm.Authenticated, s.arenaCaptchaLive)
	s.handle(mux, "POST /api/arena-captcha/click", perm.Authenticated, s.arenaCaptchaClick)
	s.handle(mux, "POST /api/arena-captcha/type", perm.Authenticated, s.arenaCaptchaType)
}

func arenaBridgeIndex(r *http.Request) int {
	n := 1
	if v := strings.TrimSpace(r.URL.Query().Get("bridge")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			n = parsed
		}
	}
	return n
}

func arenaBridgeBase(n int) string {
	if v := strings.TrimSpace(os.Getenv("ARENA_BRIDGE_" + strconv.Itoa(n) + "_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	switch n {
	case 2:
		return "http://arena-bridge-2:8799"
	case 3:
		return "http://arena-bridge-3:8799"
	default:
		return "http://arena-bridge:8799"
	}
}

// arenaBridgeKey resolves the gateway key for a bridge: env override
// first, then the api_key of a pool profile pointing at that bridge.
func (s *Server) arenaBridgeKey(n int, base string) string {
	if v := strings.TrimSpace(os.Getenv("ARENA_BRIDGE_" + strconv.Itoa(n) + "_KEY")); v != "" {
		return v
	}
	if s.m == nil || s.m.pg == nil {
		return ""
	}
	host := base
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		host = u.Host
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		return ""
	}
	for _, p := range profs {
		if p != nil && p.APIKey != "" && strings.Contains(p.BaseURL, host) {
			return p.APIKey
		}
	}
	return ""
}

func (s *Server) arenaBridgeCall(r *http.Request, n int, method, path string, body []byte, timeout time.Duration) (int, []byte, error) {
	base := arenaBridgeBase(n)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key := s.arenaBridgeKey(n, base); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, data, err
}

func (s *Server) arenaCaptchaState(w http.ResponseWriter, r *http.Request) {
	n := arenaBridgeIndex(r)
	if n < 1 || n > 3 {
		writeErr(w, 400, "bridge must be 1, 2 or 3")
		return
	}
	status, data, err := s.arenaBridgeCall(r, n, http.MethodGet, "/captcha/state", nil, 20*time.Second)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	if status != http.StatusOK {
		writeErr(w, 502, "arena bridge captcha/state status "+strconv.Itoa(status)+": "+string(data))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) arenaCaptchaScreenshot(w http.ResponseWriter, r *http.Request) {
	n := arenaBridgeIndex(r)
	if n < 1 || n > 3 {
		writeErr(w, 400, "bridge must be 1, 2 or 3")
		return
	}
	slot := 0
	if v := strings.TrimSpace(r.URL.Query().Get("slot")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			slot = parsed
		}
	}
	path := "/captcha/screenshot.jpg?slot=" + strconv.Itoa(slot)
	status, data, err := s.arenaBridgeCall(r, n, http.MethodGet, path, nil, 30*time.Second)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	if status != http.StatusOK {
		writeErr(w, 502, "arena bridge screenshot status "+strconv.Itoa(status)+": "+string(data))
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// arenaCaptchaLive streams one bridge tab as MJPEG (multipart JPEG
// frames) for the panel's live view. Long-lived: frames are copied
// through (flushed per chunk) until the client disconnects or the
// bridge ends the stream — deliberately no request deadline.
func (s *Server) arenaCaptchaLive(w http.ResponseWriter, r *http.Request) {
	n := arenaBridgeIndex(r)
	if n < 1 || n > 3 {
		writeErr(w, 400, "bridge must be 1, 2 or 3")
		return
	}
	slot := 0
	if v := strings.TrimSpace(r.URL.Query().Get("slot")); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil {
			slot = parsed
		}
	}
	base := arenaBridgeBase(n)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/captcha/live.mjpg?slot="+strconv.Itoa(slot), nil)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	if key := s.arenaBridgeKey(n, base); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		writeErr(w, 502, "arena bridge live status "+strconv.Itoa(resp.StatusCode)+": "+string(data))
		return
	}
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		nr, er := resp.Body.Read(buf)
		if nr > 0 {
			if _, ew := w.Write(buf[:nr]); ew != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if er != nil {
			return
		}
	}
}

func (s *Server) arenaCaptchaType(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bridge int    `json:"bridge"`
		Slot   int    `json:"slot"`
		Text   string `json:"text"`
		Enter  bool   `json:"enter"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 20000)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	n := req.Bridge
	if n == 0 {
		n = 1
	}
	if n < 1 || n > 3 {
		writeErr(w, 400, "bridge must be 1, 2 or 3")
		return
	}
	if len(req.Text) > 4000 {
		writeErr(w, 400, "text too long (max 4000 chars)")
		return
	}
	payload, err := json.Marshal(map[string]any{"slot": req.Slot, "text": req.Text, "enter": req.Enter})
	if err != nil {
		writeErr(w, 400, "invalid type payload")
		return
	}
	status, data, err := s.arenaBridgeCall(r, n, http.MethodPost, "/captcha/type", payload, 20*time.Second)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	if status != http.StatusOK {
		writeErr(w, 502, "arena bridge captcha/type status "+strconv.Itoa(status)+": "+string(data))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) arenaCaptchaClick(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bridge int     `json:"bridge"`
		Slot   int     `json:"slot"`
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	n := req.Bridge
	if n == 0 {
		n = 1
	}
	if n < 1 || n > 3 {
		writeErr(w, 400, "bridge must be 1, 2 or 3")
		return
	}
	payload, err := json.Marshal(map[string]any{"slot": req.Slot, "x": req.X, "y": req.Y})
	if err != nil {
		writeErr(w, 400, "invalid click coordinates")
		return
	}
	status, data, err := s.arenaBridgeCall(r, n, http.MethodPost, "/captcha/click", payload, 20*time.Second)
	if err != nil {
		writeErr(w, 502, "arena bridge unreachable: "+err.Error())
		return
	}
	if status != http.StatusOK {
		writeErr(w, 502, "arena bridge captcha/click status "+strconv.Itoa(status)+": "+string(data))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
