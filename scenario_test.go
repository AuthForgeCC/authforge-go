package authforge

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// The cross-SDK session scenarios (session_scenario_vectors.json, shared by
// every AuthForge SDK), run against a fake server on a real 127.0.0.1
// socket, implementing the file's conventions.

type scenarioFile struct {
	SigningSeed string `json:"signingSeed"`
	PublicKey   string `json:"publicKey"`
	KeyID       string `json:"keyId"`
	App         struct {
		AppID      string `json:"appId"`
		AppSecret  string `json:"appSecret"`
		LicenseKey string `json:"licenseKey"`
	} `json:"app"`
	ClockStart struct {
		Wall      float64 `json:"wall"`
		Monotonic float64 `json:"monotonic"`
	} `json:"clockStart"`
	Scenarios []scenarioCase `json:"scenarios"`
}

type scenarioCase struct {
	Name   string `json:"name"`
	Config struct {
		OnlineHeartbeat   bool    `json:"onlineHeartbeat"`
		HeartbeatInterval float64 `json:"heartbeatInterval"`
		AutoRenew         bool    `json:"autoRenew"`
		// WithoutAppSecret: the client is created with no app secret.
		WithoutAppSecret bool `json:"withoutAppSecret"`
	} `json:"config"`
	Steps []scenarioStep `json:"steps"`
}

type scenarioStep struct {
	Name    string `json:"name"`
	Advance struct {
		Wall      float64 `json:"wall"`
		Monotonic float64 `json:"monotonic"`
		Server    float64 `json:"server"`
	} `json:"advance"`
	Action    string             `json:"action"`
	Responses []scenarioResponse `json:"responses"`
	Expect    struct {
		Login    json.RawMessage `json:"login"`
		Requests []struct {
			Path   string                 `json:"path"`
			Fields map[string]interface{} `json:"fields"`
			Absent []string               `json:"absent"`
		} `json:"requests"`
		Authenticated    *bool           `json:"authenticated"`
		AppVariables     json.RawMessage `json:"appVariables"`
		LicenseVariables json.RawMessage `json:"licenseVariables"`
		// UpdatesUntil is empty when the step does not check it, and the
		// JSON text null when the client must report no update window.
		UpdatesUntil json.RawMessage `json:"updatesUntil"`
		Failures     *[]string       `json:"failures"`
	} `json:"expect"`
}

type scenarioResponse struct {
	Kind             string                 `json:"kind"`
	LifetimeSeconds  float64                `json:"lifetimeSeconds"`
	Status           int                    `json:"status"`
	Error            string                 `json:"error"`
	UpdatesUntil     string                 `json:"updatesUntil"`
	AppVariables     map[string]interface{} `json:"appVariables"`
	LicenseVariables map[string]interface{} `json:"licenseVariables"`
}

type scenarioRequest struct {
	path string
	// body is the request's JSON object. A key sent with a null or empty
	// value is still a key of it, which is what "absent" is checked against.
	body map[string]interface{}
	// token is the sessionToken of the last success response sent before
	// this request arrived.
	token string
}

// scenarioServer serves POST /auth/validate, /auth/heartbeat and /auth/renew
// over plain TCP, one request per connection (Connection: close), answering
// each with the next response of the current step.
type scenarioServer struct {
	listener net.Listener
	file     *scenarioFile
	key      ed25519.PrivateKey

	mu        sync.Mutex
	clock     float64
	responses []scenarioResponse
	requests  []scenarioRequest
	problems  []string
	successes int
	lastToken string
}

func newScenarioServer(t *testing.T, file *scenarioFile) *scenarioServer {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(file.SigningSeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("bad signing seed: %v", err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	if got := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)); got != file.PublicKey {
		t.Fatalf("the signing seed does not match publicKey (%s)", got)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &scenarioServer{listener: listener, file: file, key: key, clock: file.ClockStart.Wall}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	return s
}

func (s *scenarioServer) url() string {
	return "http://" + s.listener.Addr().String()
}

func (s *scenarioServer) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	request, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	raw, err := io.ReadAll(request.Body)
	if err != nil {
		return
	}
	var body map[string]interface{}
	_ = json.Unmarshal(raw, &body)

	s.mu.Lock()
	s.requests = append(s.requests, scenarioRequest{path: request.URL.Path, body: body, token: s.lastToken})
	switch request.URL.Path {
	case "/auth/validate", "/auth/heartbeat", "/auth/renew":
	default:
		s.problems = append(s.problems, "request to an unknown path "+request.URL.Path)
	}
	if len(s.responses) == 0 {
		s.problems = append(s.problems, "unexpected request to "+request.URL.Path)
		s.mu.Unlock()
		writeScenarioAnswer(conn, 500, map[string]interface{}{"status": "failed", "error": "system_error"})
		return
	}
	response := s.responses[0]
	s.responses = s.responses[1:]
	var answer map[string]interface{}
	if response.Kind == "success" {
		answer = s.successLocked(response, body)
	}
	s.mu.Unlock()

	switch response.Kind {
	case "drop":
		// The whole request was read; close without answering.
	case "error":
		writeScenarioAnswer(conn, response.Status, map[string]interface{}{"status": "failed", "error": response.Error})
	case "success":
		writeScenarioAnswer(conn, 200, answer)
	default:
		s.mu.Lock()
		s.problems = append(s.problems, "unknown response kind "+response.Kind)
		s.mu.Unlock()
	}
}

func (s *scenarioServer) successLocked(response scenarioResponse, body map[string]interface{}) map[string]interface{} {
	s.successes++
	issued := int64(s.clock)
	expiresIn := issued + int64(response.LifetimeSeconds)
	hwid := body["hwid"]
	token, _ := json.Marshal(map[string]interface{}{
		"appId":      s.file.App.AppID,
		"licenseKey": s.file.App.LicenseKey,
		"hwid":       hwid,
		"exp":        expiresIn,
		"n":          s.successes,
	})
	sessionToken := base64.RawURLEncoding.EncodeToString(token) + ".scenario"
	s.lastToken = sessionToken
	payload := map[string]interface{}{
		"sessionToken":     sessionToken,
		"timestamp":        scenarioISO(issued),
		"expiresIn":        expiresIn,
		"sessionExpiresAt": scenarioISO(expiresIn),
		"nonce":            body["nonce"],
		"requestId":        fmt.Sprintf("scenario-request-%d", s.successes),
		"hwid":             hwid,
		"licenseKey":       s.file.App.LicenseKey,
		"licenseExpiresAt": nil,
		"maxHwidSlots":     1,
		"hwidCount":        1,
	}
	if response.UpdatesUntil != "" {
		payload["updatesUntil"] = response.UpdatesUntil
	}
	if response.AppVariables != nil {
		payload["appVariables"] = response.AppVariables
	}
	if response.LicenseVariables != nil {
		payload["licenseVariables"] = response.LicenseVariables
	}
	encoded, _ := json.Marshal(payload)
	payloadB64 := base64.StdEncoding.EncodeToString(encoded)
	return map[string]interface{}{
		"status":    "success",
		"payload":   payloadB64,
		"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(s.key, []byte(payloadB64))),
		"keyId":     s.file.KeyID,
	}
}

func scenarioISO(seconds int64) string {
	return time.Unix(seconds, 0).UTC().Format("2006-01-02T15:04:05.000Z")
}

func writeScenarioAnswer(conn net.Conn, status int, body map[string]interface{}) {
	encoded, _ := json.Marshal(body)
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status, http.StatusText(status), len(encoded))
	_, _ = conn.Write(encoded)
}

// beginStep advances the server clock and loads the step's responses; it
// returns how many requests the scenario has seen so far.
func (s *scenarioServer) beginStep(advance float64, responses []scenarioResponse) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clock += advance
	s.responses = append([]scenarioResponse(nil), responses...)
	s.problems = nil
	return len(s.requests)
}

func (s *scenarioServer) endStep(from int) ([]scenarioRequest, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	problems := append([]string(nil), s.problems...)
	if len(s.responses) > 0 {
		problems = append(problems, fmt.Sprintf("%d response(s) left over", len(s.responses)))
	}
	return append([]scenarioRequest(nil), s.requests[from:]...), problems
}

func TestSessionScenarios(t *testing.T) {
	raw, err := os.ReadFile("session_scenario_vectors.json")
	if err != nil {
		t.Fatalf("read scenarios: %v", err)
	}
	var file scenarioFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse scenarios: %v", err)
	}
	if len(file.Scenarios) == 0 {
		t.Fatal("no scenarios")
	}
	hasUpdateWindow := false
	for _, sc := range file.Scenarios {
		sc := sc
		hasUpdateWindow = hasUpdateWindow || sc.Name == "update_window"
		t.Run(sc.Name, func(t *testing.T) { runScenario(t, &file, sc) })
	}
	if !hasUpdateWindow {
		t.Fatal("the update_window scenario is missing")
	}
}

func runScenario(t *testing.T, file *scenarioFile, sc scenarioCase) {
	server := newScenarioServer(t, file)

	var mu sync.Mutex
	var failures []string
	appSecret := file.App.AppSecret
	if sc.Config.WithoutAppSecret {
		appSecret = ""
	}
	client, err := New(Config{
		AppID:             file.App.AppID,
		AppSecret:         appSecret,
		PublicKey:         file.PublicKey,
		APIBaseURL:        server.url(),
		HeartbeatInterval: time.Duration(sc.Config.HeartbeatInterval * float64(time.Second)),
		OnlineHeartbeat:   sc.Config.OnlineHeartbeat,
		DisableAutoRenew:  !sc.Config.AutoRenew,
		OnHeartbeatFailure: func(failure *Error) {
			mu.Lock()
			defer mu.Unlock()
			failures = append(failures, failure.Code)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client.noBackgroundLoop = true
	client.sleep = func(time.Duration) {}
	clocks := installClocks(client, file.ClockStart.Wall)
	clocks.mu.Lock()
	clocks.mono = file.ClockStart.Monotonic
	clocks.mu.Unlock()
	t.Cleanup(client.Logout)

	seenNonces := map[string]bool{}
	firstHWID := ""
	windowChecks := 0
	for index, step := range sc.Steps {
		where := fmt.Sprintf("step %d (%s)", index+1, step.Name)
		clocks.advanceWall(step.Advance.Wall)
		clocks.advanceMono(step.Advance.Monotonic)
		from := server.beginStep(step.Advance.Server, step.Responses)
		mu.Lock()
		failuresFrom := len(failures)
		mu.Unlock()

		var loginErr error
		switch step.Action {
		case "login":
			_, loginErr = client.Login(file.App.LicenseKey)
		case "tick":
			client.mu.Lock()
			ctx := client.heartbeatCtx
			client.mu.Unlock()
			if ctx == nil {
				ctx = context.Background()
			}
			client.heartbeatTick(ctx, client.onlineHeartbeat)
		case "none":
		default:
			t.Fatalf("%s: unknown action %q", where, step.Action)
		}

		requests, problems := server.endStep(from)
		if len(problems) > 0 {
			t.Fatalf("%s: server: %s", where, strings.Join(problems, "; "))
		}
		if len(requests) != len(step.Expect.Requests) {
			t.Fatalf("%s: %d requests, want %d (%v)", where, len(requests), len(step.Expect.Requests), scenarioPaths(requests))
		}
		for i, want := range step.Expect.Requests {
			got := requests[i]
			if firstHWID == "" {
				firstHWID, _ = got.body["hwid"].(string)
			}
			if got.path != want.Path {
				t.Fatalf("%s: request %d to %s, want %s", where, i+1, got.path, want.Path)
			}
			for key, expected := range want.Fields {
				value, present := got.body[key]
				if !present {
					t.Fatalf("%s: request %d (%s) lacks %q", where, i+1, got.path, key)
				}
				ok := true
				switch expected {
				case "$appId":
					ok = value == file.App.AppID
				case "$appSecret":
					ok = value == file.App.AppSecret
				case "$licenseKey":
					ok = value == file.App.LicenseKey
				case "$hwid":
					ok = value == firstHWID && firstHWID != ""
				case "$token":
					ok = value == got.token && got.token != ""
				case "$nonce":
					nonce, isString := value.(string)
					ok = isString && len(nonce) >= 8 && len(nonce) <= 128 && !seenNonces[nonce]
				default:
					ok = reflect.DeepEqual(value, expected)
				}
				if !ok {
					t.Fatalf("%s: request %d (%s) %s = %#v, want %v", where, i+1, got.path, key, value, expected)
				}
			}
			for _, key := range want.Absent {
				if scenarioBodyHasKey(got.body, key) {
					t.Fatalf("%s: request %d (%s) must not carry %q", where, i+1, got.path, key)
				}
			}
			if nonce, isString := got.body["nonce"].(string); isString {
				seenNonces[nonce] = true
			}
		}

		if len(step.Expect.Login) > 0 {
			var succeeded bool
			var refused struct {
				Error   string `json:"error"`
				Message string `json:"message"`
			}
			if json.Unmarshal(step.Expect.Login, &succeeded) == nil {
				if succeeded != (loginErr == nil) {
					t.Fatalf("%s: login error = %v, want success %v", where, loginErr, succeeded)
				}
			} else if err := json.Unmarshal(step.Expect.Login, &refused); err != nil {
				t.Fatalf("%s: bad login expectation %s", where, step.Expect.Login)
			} else if loginErr == nil || ErrorCode(loginErr) != refused.Error {
				t.Fatalf("%s: login error = %v (code %q), want %s", where, loginErr, ErrorCode(loginErr), refused.Error)
			} else if refused.Message != "" && !strings.Contains(loginErr.Error(), refused.Message) {
				t.Fatalf("%s: login error text = %q, want it to contain %q", where, loginErr.Error(), refused.Message)
			}
		}
		if want := step.Expect.Authenticated; want != nil && client.IsAuthenticated() != *want {
			t.Fatalf("%s: IsAuthenticated() = %v, want %v", where, !*want, *want)
		}
		checkScenarioVariables(t, where, "app variables", step.Expect.AppVariables, client.AppVariables())
		checkScenarioVariables(t, where, "license variables", step.Expect.LicenseVariables, client.LicenseVariables())
		if len(step.Expect.UpdatesUntil) > 0 {
			var expected *string
			if err := json.Unmarshal(step.Expect.UpdatesUntil, &expected); err != nil {
				t.Fatalf("%s: bad updatesUntil expectation %s", where, step.Expect.UpdatesUntil)
			}
			want := ""
			if expected != nil {
				want = *expected
			}
			if got := client.UpdatesUntil(); got != want {
				t.Fatalf("%s: UpdatesUntil() = %q, want %q", where, got, want)
			}
			inData, _ := client.SessionData()["updatesUntil"].(string)
			if inData != want {
				t.Fatalf("%s: session data updatesUntil = %q, want %q", where, inData, want)
			}
			windowChecks++
		}
		if want := step.Expect.Failures; want != nil {
			mu.Lock()
			got := append([]string{}, failures[failuresFrom:]...)
			mu.Unlock()
			if !reflect.DeepEqual(got, append([]string{}, (*want)...)) {
				t.Fatalf("%s: failures = %v, want %v", where, got, *want)
			}
		}
	}
	// The update-window scenario checks the window on each of its steps.
	if sc.Name == "update_window" && windowChecks != len(sc.Steps) {
		t.Fatalf("update_window checked the window on %d of %d steps", windowChecks, len(sc.Steps))
	}
}

func checkScenarioVariables(t *testing.T, where, what string, expected json.RawMessage, got map[string]interface{}) {
	t.Helper()
	if len(expected) == 0 {
		return
	}
	var want map[string]interface{}
	if err := json.Unmarshal(expected, &want); err != nil {
		t.Fatalf("%s: bad %s expectation %s", where, what, expected)
	}
	if len(want) == 0 && len(got) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: %s = %v, want %v", where, what, got, want)
	}
}

// scenarioBodyHasKey reports whether a request's JSON object has key at all,
// whatever its value: "absent" forbids the key, not just a value.
func scenarioBodyHasKey(body map[string]interface{}, key string) bool {
	_, present := body[key]
	return present
}

// The harness itself: "absent" must fail for a key sent empty or null, and
// the new scenario must be in the file with the conventions it relies on.
func TestScenarioHarnessConventions(t *testing.T) {
	for _, raw := range []string{`{"appSecret":""}`, `{"appSecret":null}`, `{"appSecret":"s"}`} {
		var body map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatal(err)
		}
		if !scenarioBodyHasKey(body, "appSecret") {
			t.Fatalf("%s carries appSecret; the absent check must see it", raw)
		}
	}
	var without map[string]interface{}
	if err := json.Unmarshal([]byte(`{"appId":"a"}`), &without); err != nil {
		t.Fatal(err)
	}
	if scenarioBodyHasKey(without, "appSecret") {
		t.Fatal("a body without the key must pass the absent check")
	}

	raw, err := os.ReadFile("session_scenario_vectors.json")
	if err != nil {
		t.Fatalf("read scenarios: %v", err)
	}
	var file scenarioFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse scenarios: %v", err)
	}
	var found *scenarioCase
	for i := range file.Scenarios {
		if file.Scenarios[i].Name == "no_app_secret" {
			found = &file.Scenarios[i]
		} else if file.Scenarios[i].Config.WithoutAppSecret {
			t.Fatalf("scenario %s is not expected to run without the app secret", file.Scenarios[i].Name)
		}
	}
	if found == nil || !found.Config.WithoutAppSecret {
		t.Fatal("the no_app_secret scenario, with config.withoutAppSecret, should be in the file")
	}
	absentChecks, messageChecks := 0, 0
	for _, step := range found.Steps {
		for _, request := range step.Expect.Requests {
			for _, key := range request.Absent {
				if key == "appSecret" {
					absentChecks++
				}
			}
		}
		var refused struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(step.Expect.Login, &refused) == nil && refused.Message != "" {
			messageChecks++
			if refused.Message != appSecretRequiredMessage {
				t.Fatalf("the scenario's message %q is not the SDK's %q", refused.Message, appSecretRequiredMessage)
			}
		}
	}
	if absentChecks == 0 || messageChecks == 0 {
		t.Fatalf("no_app_secret has %d absent checks for appSecret and %d message checks, want some of each", absentChecks, messageChecks)
	}
}

func scenarioPaths(requests []scenarioRequest) []string {
	paths := make([]string, 0, len(requests))
	for _, request := range requests {
		paths = append(paths, request.path)
	}
	return paths
}
