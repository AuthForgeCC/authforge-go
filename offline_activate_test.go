package authforge

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type selfServeVectorFile struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Config  struct {
		AppID      string `json:"appId"`
		AppSecret  string `json:"appSecret"`
		PublicKey  string `json:"publicKey"`
		LicenseKey string `json:"licenseKey"`
		HWID       string `json:"hwid"`
	} `json:"config"`
	Request struct {
		Method     string   `json:"method"`
		Path       string   `json:"path"`
		BodyFields []string `json:"bodyFields"`
	} `json:"request"`
	Cases []selfServeVectorCase `json:"cases"`
}

type selfServeVectorCase struct {
	Name     string `json:"name"`
	Response struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	} `json:"response"`
	Expect struct {
		Outcome          string                 `json:"outcome"`
		WritesFile       bool                   `json:"writesFile"`
		FileWritten      string                 `json:"fileWritten"`
		Replay           bool                   `json:"replay"`
		SessionKind      string                 `json:"sessionKind"`
		LicenseVariables map[string]interface{} `json:"licenseVariables"`
		AppVariables     map[string]interface{} `json:"appVariables"`
		ErrorCode        string                 `json:"errorCode"`
		Fatal            *bool                  `json:"fatal"`
		Detail           string                 `json:"detail"`
	} `json:"expect"`
}

func loadSelfServeVectors(t *testing.T) selfServeVectorFile {
	t.Helper()
	raw, err := os.ReadFile("self_serve_activation_vectors.json")
	if err != nil {
		t.Fatalf("read self-serve activation vectors: %v", err)
	}
	var vectors selfServeVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse self-serve activation vectors: %v", err)
	}
	if vectors.Format != "authforge-self-serve-activation" || vectors.Version != 1 || len(vectors.Cases) == 0 {
		t.Fatalf("unexpected vector file: format=%q version=%d cases=%d", vectors.Format, vectors.Version, len(vectors.Cases))
	}
	return vectors
}

func selfServeCase(t *testing.T, vectors selfServeVectorFile, name string) selfServeVectorCase {
	t.Helper()
	for _, c := range vectors.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("self-serve vector case %q not found", name)
	return selfServeVectorCase{}
}

type recordedRequest struct {
	method string
	path   string
	body   map[string]interface{}
}

// activationServer answers every request with the case's canned response and
// records what the SDK sent.
type activationServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
}

func newActivationServer(t *testing.T, status int, body []byte) *activationServer {
	t.Helper()
	s := &activationServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]interface{}
		_ = json.Unmarshal(raw, &parsed)
		s.mu.Lock()
		s.requests = append(s.requests, recordedRequest{method: r.Method, path: r.URL.Path, body: parsed})
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *activationServer) recorded() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.requests...)
}

func newSelfServeClient(t *testing.T, vectors selfServeVectorFile, baseURL string, mutate func(*Config)) (*Client, *[]string) {
	t.Helper()
	var failures []string
	cfg := Config{
		AppID:        vectors.Config.AppID,
		AppSecret:    vectors.Config.AppSecret,
		PublicKey:    vectors.Config.PublicKey,
		HWIDOverride: vectors.Config.HWID,
		APIBaseURL:   baseURL,
		OnFailure:    func(msg string) { failures = append(failures, msg) },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	// Keep rate_limited / network retries instant.
	client.sleep = func(time.Duration) {}
	return client, &failures
}

func assertActivationRequest(t *testing.T, vectors selfServeVectorFile, client *Client, req recordedRequest) {
	t.Helper()
	if req.method != vectors.Request.Method || req.path != vectors.Request.Path {
		t.Fatalf("request = %s %s, want %s %s", req.method, req.path, vectors.Request.Method, vectors.Request.Path)
	}
	gotFields := make([]string, 0, len(req.body))
	for k := range req.body {
		gotFields = append(gotFields, k)
	}
	wantFields := append([]string(nil), vectors.Request.BodyFields...)
	sort.Strings(gotFields)
	sort.Strings(wantFields)
	if !reflect.DeepEqual(gotFields, wantFields) {
		t.Fatalf("body fields = %v, want exactly %v", gotFields, wantFields)
	}
	if req.body["appId"] != vectors.Config.AppID ||
		req.body["appSecret"] != vectors.Config.AppSecret ||
		req.body["licenseKey"] != vectors.Config.LicenseKey {
		t.Fatalf("unexpected credentials in body: %v", req.body)
	}
	if req.body["hwid"] != vectors.Config.HWID || req.body["hwid"] != client.HWID() {
		t.Fatalf("hwid = %v, want %q (the HWID Login sends)", req.body["hwid"], vectors.Config.HWID)
	}
	if nonce, _ := req.body["nonce"].(string); nonce == "" {
		t.Fatalf("missing nonce: %v", req.body)
	}
}

func TestActivateOfflineVectors(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	for _, vc := range vectors.Cases {
		vc := vc
		t.Run(vc.Name, func(t *testing.T) {
			srv := newActivationServer(t, vc.Response.Status, vc.Response.Body)
			client, failures := newSelfServeClient(t, vectors, srv.URL, nil)
			dir := t.TempDir()
			// A nested path also covers parent directory creation.
			path := filepath.Join(dir, "nested", "dir", "license.authforge")

			result, err := client.activateOffline(vectors.Config.LicenseKey, path)

			requests := srv.recorded()
			if len(requests) == 0 {
				t.Fatal("no request was sent")
			}
			for _, req := range requests {
				assertActivationRequest(t, vectors, client, req)
			}
			if len(*failures) != 0 {
				t.Fatalf("ActivateOffline must not call OnFailure: %v", *failures)
			}

			switch vc.Expect.Outcome {
			case "activated":
				if err != nil {
					t.Fatalf("ActivateOffline: %v", err)
				}
				if len(requests) != 1 {
					t.Fatalf("expected one request, got %d", len(requests))
				}
				if result.replay != vc.Expect.Replay {
					t.Fatalf("replay = %v, want %v", result.replay, vc.Expect.Replay)
				}
				if !vc.Expect.WritesFile {
					t.Fatal("vector says activated without writing; unsupported")
				}
				written, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatalf("read written file: %v", readErr)
				}
				if string(written) != vc.Expect.FileWritten {
					t.Fatalf("written file differs from fileWritten\n got %q\nwant %q", written, vc.Expect.FileWritten)
				}
				entries, _ := os.ReadDir(filepath.Dir(path))
				if len(entries) != 1 {
					t.Fatalf("temp file left behind: %v", entries)
				}
				if !client.IsAuthenticated() || client.GetSessionKind().String() != vc.Expect.SessionKind {
					t.Fatalf("session kind = %v, want %s", client.GetSessionKind(), vc.Expect.SessionKind)
				}
				if !reflect.DeepEqual(client.LicenseVariables(), vc.Expect.LicenseVariables) {
					t.Fatalf("license variables = %v, want %v", client.LicenseVariables(), vc.Expect.LicenseVariables)
				}
				if !reflect.DeepEqual(client.AppVariables(), vc.Expect.AppVariables) {
					t.Fatalf("app variables = %v, want %v", client.AppVariables(), vc.Expect.AppVariables)
				}
				offline := client.OfflineLicense()
				if offline == nil || offline.JTI != result.jti || offline.LicenseKey != vectors.Config.LicenseKey {
					t.Fatalf("OfflineLicense() = %+v, want jti %q", offline, result.jti)
				}
				client.mu.Lock()
				heartbeatRunning := client.heartbeatCancel != nil
				token := client.sessionToken
				client.mu.Unlock()
				if heartbeatRunning || token != "" {
					t.Fatalf("offline activation must not start a heartbeat or hold a token (heartbeat=%v token=%q)", heartbeatRunning, token)
				}

				// The written file is what the documented app pattern loads next launch.
				fresh, _ := newSelfServeClient(t, vectors, "http://127.0.0.1:9", nil)
				if _, err := fresh.LoginFromFile(path); err != nil {
					t.Fatalf("LoginFromFile on the activated file: %v", err)
				}

			case "error":
				if err == nil {
					t.Fatal("expected an error")
				}
				if result != nil {
					t.Fatalf("unexpected result on error: %+v", result)
				}
				var afErr *Error
				if !errors.As(err, &afErr) {
					t.Fatalf("error is not *Error: %T %v", err, err)
				}
				if afErr.Code != vc.Expect.ErrorCode || ErrorCode(err) != vc.Expect.ErrorCode {
					t.Fatalf("code = %q, want %q (err=%v)", afErr.Code, vc.Expect.ErrorCode, err)
				}
				if vc.Expect.Fatal == nil {
					t.Fatal("vector error case without fatal")
				}
				if afErr.IsFatal() != *vc.Expect.Fatal || IsTransient(err) == *vc.Expect.Fatal {
					t.Fatalf("fatal = %v, want %v", afErr.IsFatal(), *vc.Expect.Fatal)
				}
				if vc.Expect.Detail != "" {
					if !strings.Contains(err.Error(), vc.Expect.Detail) {
						t.Fatalf("message %q does not carry detail %q", err.Error(), vc.Expect.Detail)
					}
					if OfflineErrorCode(err) != vc.Expect.Detail {
						t.Fatalf("OfflineErrorCode = %q, want %q", OfflineErrorCode(err), vc.Expect.Detail)
					}
					if !errors.Is(err, ErrOfflineFileRejected) {
						t.Fatal("expected errors.Is(err, ErrOfflineFileRejected)")
					}
				}
				if vc.Expect.WritesFile {
					t.Fatal("vector says error but writes file; unsupported")
				}
				if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
					t.Fatalf("path must not exist after an error (stat err=%v)", statErr)
				}
				if leftovers := listTree(t, dir); len(leftovers) != 0 {
					t.Fatalf("files left behind after an error: %v", leftovers)
				}
				if client.IsAuthenticated() || client.GetSessionKind() != SessionKindNone || client.OfflineLicense() != nil {
					t.Fatal("client must stay unauthenticated after an error")
				}
				if vc.Expect.ErrorCode == "rate_limited" {
					// Same policy as Login: 3 attempts, a fresh nonce each time.
					if len(requests) != 3 {
						t.Fatalf("rate_limited attempts = %d, want 3", len(requests))
					}
					if requests[0].body["nonce"] == requests[1].body["nonce"] {
						t.Fatal("rate_limited retry must use a fresh nonce")
					}
				} else if len(requests) != 1 {
					t.Fatalf("expected one request, got %d", len(requests))
				}

			default:
				t.Fatalf("unknown outcome %q", vc.Expect.Outcome)
			}
		})
	}
}

func listTree(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	return files
}

func TestActivateOfflineErrorLeavesExistingFileUntouched(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	for _, name := range []string{"reject_tampered_file", "reject_other_hwid", "reject_missing_file", "error_offline_activation_limit_reached"} {
		name := name
		t.Run(name, func(t *testing.T) {
			vc := selfServeCase(t, vectors, name)
			srv := newActivationServer(t, vc.Response.Status, vc.Response.Body)
			client, _ := newSelfServeClient(t, vectors, srv.URL, nil)

			dir := t.TempDir()
			path := filepath.Join(dir, "license.authforge")
			const existing = "previous file contents\n"
			if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Stat(path)

			if err := client.ActivateOffline(vectors.Config.LicenseKey, path); ErrorCode(err) != vc.Expect.ErrorCode {
				t.Fatalf("err = %v, want code %q", err, vc.Expect.ErrorCode)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != existing {
				t.Fatalf("existing file changed: %q (err=%v)", got, err)
			}
			after, _ := os.Stat(path)
			if !after.ModTime().Equal(before.ModTime()) {
				t.Fatal("existing file was rewritten")
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Fatalf("temp file left behind: %v", entries)
			}
		})
	}
}

func TestActivateOfflineReplacesExistingFileOnSuccess(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	vc := selfServeCase(t, vectors, "activated_new_machine")
	srv := newActivationServer(t, vc.Response.Status, vc.Response.Body)
	client, _ := newSelfServeClient(t, vectors, srv.URL, nil)

	path := filepath.Join(t.TempDir(), "license.authforge")
	if err := os.WriteFile(path, []byte("stale file from old hardware\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.ActivateOffline(vectors.Config.LicenseKey, path); err != nil {
		t.Fatalf("ActivateOffline: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != vc.Expect.FileWritten {
		t.Fatalf("file not replaced: %q", got)
	}
}

func TestActivateOfflineWithoutPathAuthenticatesOnly(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	vc := selfServeCase(t, vectors, "activated_new_machine")
	srv := newActivationServer(t, vc.Response.Status, vc.Response.Body)
	client, _ := newSelfServeClient(t, vectors, srv.URL, nil)

	if err := client.ActivateOffline(vectors.Config.LicenseKey, ""); err != nil {
		t.Fatalf("ActivateOffline: %v", err)
	}
	if client.GetSessionKind() != SessionKindOffline || client.LicenseVariables()["tier"] != "lifetime" {
		t.Fatalf("expected an offline session, got %v", client.GetSessionKind())
	}
}

// A client without an app secret is not refused locally any more: the
// activation request is sent, without an appSecret field, and an app that
// requires its secret answers app_secret_required. The license key is still
// checked before any request.
func TestActivateOfflineWithoutAppSecretSendsRequest(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	srv := newActivationServer(t, 401, []byte(`{"status":"failed","error":"app_secret_required"}`))
	client, failures := newSelfServeClient(t, vectors, srv.URL, func(c *Config) { c.AppSecret = "" })

	path := filepath.Join(t.TempDir(), "license.authforge")
	if err := client.ActivateOffline("  ", path); err == nil {
		t.Fatal("expected license key required error")
	}
	if n := len(srv.recorded()); n != 0 {
		t.Fatalf("empty license key must fail before any request, saw %d", n)
	}

	err := client.ActivateOffline(vectors.Config.LicenseKey, path)
	if !errors.Is(err, ErrAppSecretRequired) || ErrorCode(err) != "app_secret_required" || IsTransient(err) {
		t.Fatalf("err = %v (code %q), want a definitive app_secret_required", err, ErrorCode(err))
	}
	if !strings.Contains(err.Error(), appSecretRequiredMessage) {
		t.Fatalf("message %q should say what to change", err.Error())
	}
	requests := srv.recorded()
	if len(requests) != 1 {
		t.Fatalf("a missing app secret is not refused locally and app_secret_required is not retried; saw %d requests", len(requests))
	}
	gotFields := make([]string, 0, len(requests[0].body))
	for k := range requests[0].body {
		gotFields = append(gotFields, k)
	}
	sort.Strings(gotFields)
	if want := []string{"appId", "hwid", "hwidSource", "licenseKey", "nonce"}; !reflect.DeepEqual(gotFields, want) {
		t.Fatalf("body fields = %v, want exactly %v (no appSecret)", gotFields, want)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatal("nothing may be written when the activation is refused")
	}
	if client.IsAuthenticated() {
		t.Fatal("must not authenticate")
	}
	if len(*failures) != 0 {
		t.Fatalf("ActivateOffline must not call OnFailure: %v", *failures)
	}
}

// The activation HWID must be the exact HWID Login sends, including when it
// is derived from the machine rather than overridden.
func TestActivateOfflineSendsSameHWIDAsLogin(t *testing.T) {
	vectors := loadSelfServeVectors(t)
	srv := newActivationServer(t, 403, []byte(`{"status":"failed","error":"offline_activation_disabled"}`))
	client, _ := newSelfServeClient(t, vectors, srv.URL, func(c *Config) { c.HWIDOverride = "" })

	if err := client.ActivateOffline(vectors.Config.LicenseKey, ""); !errors.Is(err, ErrOfflineActivationDisabled) {
		t.Fatalf("err = %v, want ErrOfflineActivationDisabled", err)
	}
	if _, err := client.Login(vectors.Config.LicenseKey); err == nil {
		t.Fatal("expected Login to fail against the canned response")
	}
	requests := srv.recorded()
	if len(requests) != 2 || requests[0].path != "/auth/offline/activate" || requests[1].path != "/auth/validate" {
		t.Fatalf("unexpected requests: %+v", requests)
	}
	activateHWID, _ := requests[0].body["hwid"].(string)
	loginHWID, _ := requests[1].body["hwid"].(string)
	if activateHWID == "" || activateHWID != loginHWID || activateHWID != client.HWID() {
		t.Fatalf("activate hwid %q != login hwid %q", activateHWID, loginHWID)
	}
}

func TestActivateOfflineSentinels(t *testing.T) {
	cases := map[string]error{
		"offline_activation_disabled":           ErrOfflineActivationDisabled,
		"offline_activation_requires_perpetual": ErrOfflineActivationRequiresPerpetual,
		"offline_activation_requires_seats":     ErrOfflineActivationRequiresSeats,
		"offline_activation_limit_reached":      ErrOfflineActivationLimitReached,
		"offline_file_rejected":                 ErrOfflineFileRejected,
	}
	for code, sentinel := range cases {
		err := mapServerError(code)
		if !errors.Is(err, sentinel) || ErrorCode(err) != code || IsTransient(err) {
			t.Errorf("%s: errors.Is=%v code=%q transient=%v", code, errors.Is(err, sentinel), ErrorCode(err), IsTransient(err))
		}
	}
}
