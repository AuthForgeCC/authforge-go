package authforge

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type vectorCase struct {
	ID           string `json:"id"`
	Payload      string `json:"payload"`
	Signature    string `json:"signature"`
	ShouldVerify bool   `json:"shouldVerify"`
}

type vectorFile struct {
	Algorithm string       `json:"algorithm"`
	PublicKey string       `json:"publicKey"`
	Cases     []vectorCase `json:"cases"`
}

func decodeBase64PublicKey(publicKey string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(publicKey)
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("test_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors vectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return vectors
}

func TestEd25519Vectors(t *testing.T) {
	vectors := loadVectors(t)
	publicKey, err := decodeBase64PublicKey(vectors.PublicKey)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	for _, testCase := range vectors.Cases {
		valid := verifySignature(testCase.Payload, testCase.Signature, [][]byte{publicKey})
		if valid != testCase.ShouldVerify {
			t.Fatalf("vector %s validity mismatch: got %v want %v", testCase.ID, valid, testCase.ShouldVerify)
		}
	}
}

// During a server-side rotation a client may be configured with the
// previous and the current public key. Verification has to walk every
// entry instead of bailing on the first miss.
func TestEd25519MultiKeyAcceptsAny(t *testing.T) {
	vectors := loadVectors(t)
	realKey, err := decodeBase64PublicKey(vectors.PublicKey)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	decoy := make([]byte, 32)
	for _, c := range vectors.Cases {
		if !c.ShouldVerify {
			continue
		}
		if !verifySignature(c.Payload, c.Signature, [][]byte{decoy, realKey}) {
			t.Fatalf("multi-key verify rejected vector %s", c.ID)
		}
	}
}

func TestConfigAcceptsCommaSeparatedPublicKey(t *testing.T) {
	vectors := loadVectors(t)
	const decoy = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	client, err := New(Config{
		AppID:     "app",
		AppSecret: "secret",
		PublicKey: decoy + "," + vectors.PublicKey,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(client.publicKeys) != 2 {
		t.Fatalf("expected 2 trusted keys, got %d", len(client.publicKeys))
	}
}

func TestConfigPublicKeysFieldRotationSet(t *testing.T) {
	vectors := loadVectors(t)
	const decoy = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	client, err := New(Config{
		AppID:      "app",
		AppSecret:  "secret",
		PublicKeys: []string{decoy, vectors.PublicKey},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(client.publicKeys) != 2 {
		t.Fatalf("expected 2 trusted keys, got %d", len(client.publicKeys))
	}
}

func TestConfigRequiresPublicKey(t *testing.T) {
	_, err := New(Config{
		AppID:     "app-1",
		AppSecret: "secret-1",
	})
	if err == nil {
		t.Fatal("expected missing public key validation error")
	}
}

// A client without an app secret is not refused locally any more: Login
// sends the request, without an appSecret field, and the server's answer is
// the result.
func TestNewAllowsEmptyAppSecret(t *testing.T) {
	vectors := loadVectors(t)
	var bodies []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"status":"failed","error":"app_secret_required"}`))
	}))
	t.Cleanup(srv.Close)

	client, err := New(Config{
		AppID:      "app",
		PublicKey:  vectors.PublicKey,
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("empty app secret should be allowed: %v", err)
	}
	_, err = client.Login("XXXX-XXXX-XXXX-XXXX")
	if len(bodies) != 1 {
		t.Fatalf("Login without an app secret should send one request, sent %d", len(bodies))
	}
	if _, has := bodies[0]["appSecret"]; has {
		t.Fatalf("the request must not carry appSecret: %v", bodies[0])
	}
	if bodies[0]["appId"] != "app" || bodies[0]["licenseKey"] != "XXXX-XXXX-XXXX-XXXX" {
		t.Fatalf("unexpected request: %v", bodies[0])
	}
	if ErrorCode(err) != "app_secret_required" {
		t.Fatalf("err = %v (code %q), want the server's app_secret_required", err, ErrorCode(err))
	}
	if strings.Contains(err.Error(), "app secret is required for online APIs") {
		t.Fatalf("the local refusal is gone, got %v", err)
	}
}

// The default policy is the grace period: an empty HeartbeatMode is valid
// and online check-ins stay disabled.
func TestNewDefaultsToGracePeriod(t *testing.T) {
	vectors := loadVectors(t)
	client, err := New(Config{
		AppID:     "app",
		AppSecret: "secret",
		PublicKey: vectors.PublicKey,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.onlineHeartbeat {
		t.Fatal("online check-ins should be disabled by default")
	}
}

// The deprecated HeartbeatMode "server" must keep mapping to online check-ins.
func TestDeprecatedServerModeEnablesOnlineHeartbeat(t *testing.T) {
	vectors := loadVectors(t)
	client, err := New(Config{
		AppID:         "app",
		AppSecret:     "secret",
		PublicKey:     vectors.PublicKey,
		HeartbeatMode: "server",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !client.onlineHeartbeat {
		t.Fatal("HeartbeatMode \"server\" should enable online check-ins")
	}
}

// The deprecated HeartbeatMode "local" must keep mapping to the default
// grace period behavior.
func TestDeprecatedLocalModeStaysGracePeriod(t *testing.T) {
	vectors := loadVectors(t)
	client, err := New(Config{
		AppID:         "app",
		AppSecret:     "secret",
		PublicKey:     vectors.PublicKey,
		HeartbeatMode: "local",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.onlineHeartbeat {
		t.Fatal("HeartbeatMode \"local\" should keep online check-ins disabled")
	}
}

func TestOnlineHeartbeatFieldEnablesOnlineCheckIns(t *testing.T) {
	vectors := loadVectors(t)
	client, err := New(Config{
		AppID:           "app",
		AppSecret:       "secret",
		PublicKey:       vectors.PublicKey,
		OnlineHeartbeat: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !client.onlineHeartbeat {
		t.Fatal("OnlineHeartbeat: true should enable online check-ins")
	}
}

func TestInvalidHeartbeatModeStillErrors(t *testing.T) {
	vectors := loadVectors(t)
	_, err := New(Config{
		AppID:         "app",
		AppSecret:     "secret",
		PublicKey:     vectors.PublicKey,
		HeartbeatMode: "offline",
	})
	if err == nil {
		t.Fatal("expected invalid heartbeat mode error")
	}
	if !strings.Contains(err.Error(), "heartbeat mode must be") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestValidateLicenseSuccessDoesNotStartHeartbeat(t *testing.T) {
	pinNonce(t, "nonce-validate-001")
	vectors := loadVectors(t)
	var successCase vectorCase
	for _, c := range vectors.Cases {
		if c.ID == "validate_success" {
			successCase = c
			break
		}
	}
	if successCase.ID == "" {
		t.Fatal("missing validate_success vector")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/auth/validate") {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "ok",
			"payload":   successCase.Payload,
			"signature": successCase.Signature,
			"keyId":     "signing-key-1",
		})
	}))
	t.Cleanup(srv.Close)

	client, err := New(Config{
		AppID:      "app",
		AppSecret:  "secret",
		PublicKey:  vectors.PublicKey,
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := client.ValidateLicense("license-key")
	if err != nil {
		t.Fatal(err)
	}
	if res.SessionToken != "session.validate.token" {
		t.Fatalf("token %q", res.SessionToken)
	}
	client.mu.Lock()
	cancel := client.heartbeatCancel
	auth := client.authenticated
	client.mu.Unlock()
	if cancel != nil {
		t.Fatal("heartbeat should not start for ValidateLicense")
	}
	if auth {
		t.Fatal("ValidateLicense should not persist session")
	}
}

func TestValidateLicenseInvalidKeyNoHeartbeat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "invalid_key",
			"error":  "invalid_key",
		})
	}))
	t.Cleanup(srv.Close)

	client, err := New(Config{
		AppID:      "app",
		AppSecret:  "secret",
		PublicKey:  "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=",
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.ValidateLicense("bad")
	if err == nil {
		t.Fatal("expected error")
	}
	client.mu.Lock()
	cancel := client.heartbeatCancel
	client.mu.Unlock()
	if cancel != nil {
		t.Fatal("heartbeat should not start")
	}
}
