package authforge

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// An offline session reports the file's update window, also one that has
// ended; a file without one, or with a value that is not a string, reports
// none.
func TestOfflineSessionReportsTheFilesUpdateWindow(t *testing.T) {
	vectors := loadOfflineVectors(t)
	for _, name := range []string{
		"good_updates_until",
		"good_updates_until_ended",
		"good_updates_until_not_a_string",
		"good_bound",
	} {
		c := offlineCase(t, vectors, name)
		t.Run(name, func(t *testing.T) {
			want := c.wantUpdatesUntil(t)
			client, failures := newOfflineTestClient(t, c, nil)
			// The vector's clock, so the test does not stop working when
			// the file expires.
			installClocks(client, unixSeconds(parseVectorTime(t, c.Now)))
			if got := client.UpdatesUntil(); got != "" {
				t.Fatalf("UpdatesUntil() before login = %q", got)
			}

			verified, err := client.VerifyLicenseFile(c.File)
			if err != nil {
				t.Fatalf("VerifyLicenseFile: %v", err)
			}
			if verified.UpdatesUntil != want {
				t.Fatalf("verified UpdatesUntil = %q, want %q", verified.UpdatesUntil, want)
			}
			// Verifying a file starts no session.
			if got := client.UpdatesUntil(); got != "" {
				t.Fatalf("UpdatesUntil() after verifying only = %q", got)
			}

			lic, err := client.LoginFromFile(c.File)
			if err != nil {
				t.Fatalf("LoginFromFile: %v", err)
			}
			if len(*failures) != 0 {
				t.Fatalf("unexpected failures: %v", *failures)
			}
			if !client.IsAuthenticated() {
				t.Fatal("expected authenticated")
			}
			if lic.UpdatesUntil != want || client.UpdatesUntil() != want || client.GetUpdatesUntil() != want {
				t.Fatalf("UpdatesUntil = %q (result) / %q (client), want %q", lic.UpdatesUntil, client.UpdatesUntil(), want)
			}
			offline := client.OfflineLicense()
			if offline == nil || offline.UpdatesUntil != want {
				t.Fatalf("OfflineLicense().UpdatesUntil = %+v, want %q", offline, want)
			}

			client.Logout()
			if got := client.UpdatesUntil(); got != "" {
				t.Fatalf("UpdatesUntil() after logout = %q", got)
			}
		})
	}
}

// ValidateLicense and Login report updatesUntil when the signed payload has
// one, and only then. Nothing is refused or ended because of the date.
func TestValidateLicenseAndLoginReportUpdatesUntilOnlyWhenSigned(t *testing.T) {
	var mu sync.Mutex
	validateExtra := map[string]interface{}{}
	setValidate := func(extra map[string]interface{}) {
		mu.Lock()
		defer mu.Unlock()
		validateExtra = extra
	}
	srv := newFakeAuthServer(t, func(payload map[string]interface{}) {
		mu.Lock()
		defer mu.Unlock()
		for key, value := range validateExtra {
			payload[key] = value
		}
	})
	var failures []*Error
	client := newFakeServerClient(t, srv, func(cfg *Config) {
		cfg.OnlineHeartbeat = true
		cfg.OnHeartbeatFailure = func(err *Error) { failures = append(failures, err) }
	})

	// No window on the license: the field is empty and left out of the JSON form.
	plain, err := client.ValidateLicense("license-key")
	if err != nil {
		t.Fatalf("ValidateLicense: %v", err)
	}
	if plain.UpdatesUntil != "" {
		t.Fatalf("UpdatesUntil without a window = %q", plain.UpdatesUntil)
	}
	if encoded, _ := json.Marshal(plain); strings.Contains(string(encoded), "updatesUntil") {
		t.Fatalf("a result without a window must not carry updatesUntil: %s", encoded)
	}

	setValidate(map[string]interface{}{"updatesUntil": "2027-03-01T00:00:00.000Z"})
	withWindow, err := client.ValidateLicense("license-key")
	if err != nil {
		t.Fatalf("ValidateLicense with a window: %v", err)
	}
	if withWindow.UpdatesUntil != "2027-03-01T00:00:00.000Z" {
		t.Fatalf("UpdatesUntil = %q", withWindow.UpdatesUntil)
	}
	// ValidateLicense starts no session, so the client itself reports nothing.
	if got := client.UpdatesUntil(); got != "" {
		t.Fatalf("UpdatesUntil() after ValidateLicense = %q", got)
	}

	// A window that ended long ago: the license validates and logs in as any other.
	const ended = "2020-01-01T00:00:00.000Z"
	setValidate(map[string]interface{}{"updatesUntil": ended})
	endedResult, err := client.ValidateLicense("license-key")
	if err != nil || endedResult.UpdatesUntil != ended {
		t.Fatalf("ValidateLicense with an ended window = %+v, %v", endedResult, err)
	}
	login, err := client.Login("license-key")
	if err != nil {
		t.Fatalf("Login with an ended window: %v", err)
	}
	if !client.IsAuthenticated() {
		t.Fatal("an ended update window must not end the session")
	}
	if login.UpdatesUntil != ended || client.UpdatesUntil() != ended {
		t.Fatalf("UpdatesUntil = %q (result) / %q (client), want %q", login.UpdatesUntil, client.UpdatesUntil(), ended)
	}

	// A check-in is the latest signed payload: its date replaces the login's.
	const renewed = "2028-03-01T00:00:00.000Z"
	srv.setCheckInExtra(map[string]interface{}{"updatesUntil": renewed})
	if !client.heartbeatTick(backgroundContext(t, client), true) {
		t.Fatalf("check-in failed: %v", failures)
	}
	if got := client.UpdatesUntil(); got != renewed {
		t.Fatalf("UpdatesUntil() after a check-in = %q, want %q", got, renewed)
	}
	if got := client.SessionData()["updatesUntil"]; got != renewed {
		t.Fatalf("session data updatesUntil = %v, want %q", got, renewed)
	}
	srv.setCheckInExtra(nil)
	if !client.heartbeatTick(backgroundContext(t, client), true) {
		t.Fatalf("check-in failed: %v", failures)
	}
	if got := client.UpdatesUntil(); got != "" {
		t.Fatalf("UpdatesUntil() after a check-in without one = %q", got)
	}
	if !client.IsAuthenticated() {
		t.Fatal("session should survive a check-in without a window")
	}
	// The variables are untouched by any of this.
	if !reflect.DeepEqual(client.AppVariables(), fakeAppVariables) || !reflect.DeepEqual(client.LicenseVariables(), fakeLicenseVariables) {
		t.Fatalf("variables = %v / %v", client.AppVariables(), client.LicenseVariables())
	}

	// Anything but a non-empty string is no window.
	for _, bad := range []interface{}{"", nil, 1803340800, map[string]interface{}{"date": "2027-03-01"}, true} {
		setValidate(map[string]interface{}{"updatesUntil": bad})
		result, err := client.ValidateLicense("license-key")
		if err != nil {
			t.Fatalf("ValidateLicense with updatesUntil %#v: %v", bad, err)
		}
		if result.UpdatesUntil != "" {
			t.Fatalf("updatesUntil %#v reported as %q", bad, result.UpdatesUntil)
		}
	}
	if len(failures) != 0 {
		t.Fatalf("unexpected background failures: %v", failures)
	}

	client.Logout()
	if got := client.UpdatesUntil(); got != "" {
		t.Fatalf("UpdatesUntil() after logout = %q", got)
	}
}
