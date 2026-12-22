package authforge

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The messages of the app's owner and the minimum version: Config.OnMessage,
// Config.MessageStatePath and the getters.

type messageVectorFile struct {
	PublicKey string
	ServerNow string
	Cases     []struct {
		ID           string
		Surface      string
		Response     map[string]interface{}
		File         string
		ShouldVerify bool
		ClientNow    string
		Expect       struct {
			AppMessages      []map[string]interface{}
			CurrentIDs       []string `json:"currentIds"`
			MinAppVersion    *string
			LatestAppVersion *string
		}
	}
	Versions struct {
		Valid               []string
		Invalid             []string
		Compare             [][]interface{}
		UpdateRequiredAtMin [][]interface{} `json:"updateRequiredAtMin_2_1_0"`
	}
}

func loadMessageVectors(t *testing.T) messageVectorFile {
	t.Helper()
	raw, err := os.ReadFile("app_messages_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors messageVectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// asSent is what AppMessages returns, in the shape of the shared vectors.
func asSent(messages []AppMessage) []map[string]interface{} {
	sent := []map[string]interface{}{}
	for _, m := range messages {
		fields := map[string]interface{}{"id": m.ID, "title": m.Title, "body": m.Body, "severity": m.Severity}
		if m.Link != "" {
			fields["link"] = m.Link
		}
		if m.ShowOnce {
			fields["showOnce"] = true
		}
		if m.EndsAt != "" {
			fields["endsAt"] = m.EndsAt
		}
		sent = append(sent, fields)
	}
	return sent
}

func messageIDs(messages []AppMessage) string {
	ids := []string{}
	for _, m := range messages {
		ids = append(ids, m.ID)
	}
	return strings.Join(ids, " ")
}

func newMessageVectorClient(t *testing.T, vectors messageVectorFile, received *[]string, appVersion string) (*Client, *fakeClocks) {
	t.Helper()
	client, err := New(Config{
		AppID:        "test-app",
		PublicKey:    vectors.PublicKey,
		HWIDOverride: "testhwid",
		APIBaseURL:   "http://127.0.0.1:9",
		AppVersion:   appVersion,
		OnMessage:    func(m AppMessage) { *received = append(*received, m.ID) },

		DisableMessageState: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client, installClocks(client, unixSeconds(parseVectorTime(t, vectors.ServerNow)))
}

// applyVector takes a recorded answer to a request with the vectors' nonce,
// as Login and a check-in do with a fresh one.
func applyVector(client *Client, response map[string]interface{}, kind responseKind) error {
	client.mu.Lock()
	generation := client.sessionGeneration
	client.mu.Unlock()
	_, err := client.applySignedResponse(
		response, "0123456789abcdeffedcba9876543210", "TEST-KEY0-0000-0001", true, kind, generation)
	if err == nil {
		client.deliverMessages(false)
	}
	return err
}

func TestAppMessageVectors(t *testing.T) {
	vectors := loadMessageVectors(t)
	if len(vectors.Cases) != 10 {
		t.Fatalf("%d cases, want 10", len(vectors.Cases))
	}
	for _, c := range vectors.Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			var received []string
			client, clocks := newMessageVectorClient(t, vectors, &received, "")
			var err error
			switch c.Surface {
			case "offline-file":
				_, err = client.LoginFromFile(c.File)
			case "check-in":
				if err := applyVector(client, vectors.Cases[0].Response, responseValidate); err != nil {
					t.Fatal(err)
				}
				if len(client.AppMessages()) != 2 {
					t.Fatal("expected two messages after the login")
				}
				err = applyVector(client, c.Response, responseCheckIn)
			default:
				err = applyVector(client, c.Response, responseValidate)
			}
			if (err == nil) != c.ShouldVerify {
				t.Fatalf("error = %v, shouldVerify = %v", err, c.ShouldVerify)
			}
			if !c.ShouldVerify {
				if len(client.AppMessages()) != 0 || len(received) != 0 || client.MinAppVersion() != "" {
					t.Fatal("an answer that does not verify reports nothing")
				}
				return
			}
			delivered := c.Expect.AppMessages
			if c.Surface == "check-in" {
				delivered = vectors.Cases[0].Expect.AppMessages
			}
			expectVectorIDs(t, received, delivered)
			if c.ClientNow != "" {
				clocks.setWall(unixSeconds(parseVectorTime(t, c.ClientNow)))
			}
			want := []map[string]interface{}{}
			for _, m := range c.Expect.AppMessages {
				if c.Expect.CurrentIDs == nil || containsString(c.Expect.CurrentIDs, m["id"].(string)) {
					want = append(want, m)
				}
			}
			if got := asSent(client.GetAppMessages()); !reflect.DeepEqual(got, want) {
				t.Fatalf("messages = %v, want %v", got, want)
			}
			text := func(value *string) string {
				if value == nil {
					return ""
				}
				return *value
			}
			if got, want := client.GetMinAppVersion(), text(c.Expect.MinAppVersion); got != want {
				t.Fatalf("minimum version = %q, want %q", got, want)
			}
			if got, want := client.GetLatestAppVersion(), text(c.Expect.LatestAppVersion); got != want {
				t.Fatalf("latest version = %q, want %q", got, want)
			}
		})
	}
}

func TestAppMessageVectorsVersions(t *testing.T) {
	vectors := loadMessageVectors(t)
	numbers := func(version string) [4]int64 {
		parsed, ok := versionNumbers(version)
		if !ok {
			t.Fatalf("%q should be a version", version)
		}
		return parsed
	}
	for _, version := range vectors.Versions.Valid {
		numbers(version)
	}
	for _, version := range append(vectors.Versions.Invalid, "2.4\n") {
		if _, ok := versionNumbers(version); ok {
			t.Fatalf("%q should not be a version", version)
		}
	}
	for _, row := range vectors.Versions.Compare {
		if got := compareVersionNumbers(numbers(row[0].(string)), numbers(row[1].(string))); float64(got) != row[2] {
			t.Fatalf("%v: got %d", row, got)
		}
	}
	// The case's latest version is 2.4.0; nil is unknown.
	newer := []interface{}{true, true, true, false, true, false, nil, nil}
	for i, row := range vectors.Versions.UpdateRequiredAtMin {
		var received []string
		client, _ := newMessageVectorClient(t, vectors, &received, " "+row[0].(string)+" ")
		if _, known := client.UpdateRequired(); known {
			t.Fatal("nothing is known without a session")
		}
		if _, known := client.UpdateAvailable(); known {
			t.Fatal("nothing is known without a session")
		}
		if err := applyVector(client, vectors.Cases[0].Response, responseValidate); err != nil {
			t.Fatal(err)
		}
		required, known := client.UpdateRequired()
		if want, wantKnown := row[1].(bool); required != want || known != wantKnown {
			t.Fatalf("UpdateRequired for %v = %v, %v", row, required, known)
		}
		available, known := client.UpdateAvailable()
		if want, wantKnown := newer[i].(bool); available != want || known != wantKnown {
			t.Fatalf("UpdateAvailable for %v = %v, %v", row, available, known)
		}
		// Only reported: the session goes on.
		if !client.IsAuthenticated() {
			t.Fatal("the session should go on")
		}
	}
}

var (
	onceMessage = map[string]interface{}{"id": "msg_1", "title": "Once", "body": "b", "severity": "warning", "showOnce": true}
	eachMessage = map[string]interface{}{"id": "msg_2", "title": "Each start", "body": "", "severity": "info"}
)

// messageApp is an app whose server signs fields into every answer. start
// makes a client as a start of the app does.
type messageApp struct {
	srv       *renewServer
	statePath string
	// defaultState leaves the choice of the state file to the SDK.
	defaultState bool
	fields       map[string]interface{}
	received     []string
}

func newMessageApp(t *testing.T) *messageApp {
	return &messageApp{srv: newRenewServer(t), fields: map[string]interface{}{}}
}

func (a *messageApp) send(messages ...interface{}) {
	a.fields = map[string]interface{}{}
	if len(messages) > 0 {
		a.fields["appMessages"] = messages
	}
}

// answer queues one signed answer that carries the current fields.
func (a *messageApp) answer(path string) {
	fields := a.fields
	a.srv.queue(path, renewReply{edit: func(payload map[string]interface{}) {
		for field, value := range fields {
			payload[field] = value
		}
	}})
}

func (a *messageApp) start(t *testing.T, onMessage func(AppMessage)) *renewHarness {
	return newRenewHarness(t, a.srv, func(cfg *Config) {
		cfg.OnlineHeartbeat = true
		cfg.OnMessage = onMessage
		cfg.MessageStatePath = a.statePath
		cfg.DisableMessageState = a.statePath == "" && !a.defaultState
	})
}

func (a *messageApp) login(t *testing.T) *renewHarness {
	t.Helper()
	h := a.start(t, func(m AppMessage) { a.received = append(a.received, m.ID) })
	a.answer("/auth/validate")
	h.login(t)
	return h
}

func (a *messageApp) checkIn(t *testing.T, h *renewHarness) {
	t.Helper()
	a.answer("/auth/heartbeat")
	if !h.tick() {
		t.Fatal("the check-in should succeed")
	}
	h.expectReported(t)
}

func (a *messageApp) expectReceived(t *testing.T, want string) {
	t.Helper()
	if got := strings.Join(a.received, " "); got != want {
		t.Fatalf("received %q, want %q", got, want)
	}
}

func expectFile(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s = %q (%v), want %q", path, got, err, want)
	}
}

func TestShowOnceMessageIsDeliveredOnceAcrossRestarts(t *testing.T) {
	app := newMessageApp(t)
	app.statePath = filepath.Join(t.TempDir(), "new folder", "messages.json")
	app.send(onceMessage, eachMessage)
	for i := 0; i < 3; i++ {
		h := app.login(t)
		app.checkIn(t, h)
		app.checkIn(t, h)
		// The getter lists what is current, delivered or not.
		if got := messageIDs(h.client.AppMessages()); got != "msg_1 msg_2" {
			t.Fatalf("current messages = %q", got)
		}
	}
	app.expectReceived(t, "msg_1 msg_2 msg_2 msg_2")
	expectFile(t, app.statePath, `{"shownMessages":["msg_1"]}`+"\n")
	entries, err := os.ReadDir(filepath.Dir(app.statePath))
	if err != nil || len(entries) != 1 {
		t.Fatalf("files = %v (%v), want one", entries, err)
	}
}

func expectVectorIDs(t *testing.T, received []string, want []map[string]interface{}) {
	t.Helper()
	ids := []string{}
	for _, m := range want {
		ids = append(ids, m["id"].(string))
	}
	if strings.Join(received, " ") != strings.Join(ids, " ") {
		t.Fatalf("received %v, want %v", received, ids)
	}
}

func TestMessagesOfAnActivatedFileAreDelivered(t *testing.T) {
	vectors := loadMessageVectors(t)
	for _, c := range vectors.Cases {
		if c.Surface != "offline-file" {
			continue
		}
		body, err := json.Marshal(map[string]string{"status": "success", "file": c.File})
		if err != nil {
			t.Fatal(err)
		}
		srv := newRenewServer(t)
		srv.queue(offlineActivatePath, renewReply{status: 201, body: string(body)})
		var received []string
		client, _ := newMessageVectorClient(t, vectors, &received, "")
		client.apiBaseURL = srv.URL
		if err := client.ActivateOffline("TEST-KEY0-0000-0001", ""); err != nil {
			t.Fatal(err)
		}
		expectVectorIDs(t, received, c.Expect.AppMessages)
	}
}

func TestMessageStateFileAnotherCopyIsWritingIsTriedAgain(t *testing.T) {
	inUse := errors.New("in use")
	for _, c := range []struct {
		err    error
		errors int
		warned bool
		tries  int
	}{
		{inUse, 4, false, 5},
		{inUse, 9, false, 5},
		{inUse, 9, true, 1},
		{errNotMessageState, 9, false, 1},
	} {
		client := &Client{messageStateWarned: c.warned}
		tries := 0
		err := client.tryMessageState(func() error {
			tries++
			if tries <= c.errors {
				return c.err
			}
			return nil
		})
		if tries != c.tries || (err == nil) != (c.errors < c.tries) {
			t.Fatalf("%+v: %d tries, error %v", c, tries, err)
		}
	}
}

// A callback of the background goroutine that logs out and in again is still
// running while the new session's goroutine calls one too. Its next Logout
// must not wait for itself.
func TestOnMessageMayLogInAgainAndLogOut(t *testing.T) {
	app := newMessageApp(t)
	app.send(onceMessage)
	app.answer("/auth/heartbeat")
	app.send()
	app.answer("/auth/validate")
	app.answer("/auth/validate")
	app.send(eachMessage)
	app.answer("/auth/heartbeat")
	second := make(chan struct{})
	done := make(chan struct{})
	var h *renewHarness
	h = app.start(t, func(m AppMessage) {
		if m.ID != "msg_1" {
			close(second)
			return
		}
		h.client.Logout()
		if _, err := h.client.Login("license-key"); err != nil {
			t.Errorf("login in the callback: %v", err)
		}
		<-second
		// The other goroutine is past its callback once its next check runs.
		time.Sleep(100 * time.Millisecond)
		h.client.Logout()
		close(done)
	})
	h.client.noBackgroundLoop = false
	h.client.heartbeatInterval = 20 * time.Millisecond
	h.login(t)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Logout waited for its own goroutine")
	}
}

func TestDefaultMessageStateFile(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	name := filepath.Join("messages", "b58b0cb4ecdea3c65311b4ca8833fe47.json")
	for _, c := range []struct {
		goos string
		env  map[string]string
		want string
	}{
		{"windows", map[string]string{"LOCALAPPDATA": home, "HOME": state}, filepath.Join(home, "AuthForge", name)},
		{"darwin", map[string]string{"HOME": home}, filepath.Join(home, "Library", "Application Support", "AuthForge", name)},
		{"linux", map[string]string{"HOME": home}, filepath.Join(home, ".local", "state", "authforge", name)},
		{"linux", map[string]string{"HOME": home, "XDG_STATE_HOME": state}, filepath.Join(state, "authforge", name)},
		{"windows", nil, ""},
		{"darwin", nil, ""},
		{"linux", nil, ""},
		{"linux", map[string]string{"HOME": "relative"}, ""},
	} {
		if got := defaultMessageStatePath("test-app", c.goos, func(key string) string { return c.env[key] }); got != c.want {
			t.Fatalf("%s %v: %q, want %q", c.goos, c.env, got, c.want)
		}
	}

	for _, key := range []string{"LOCALAPPDATA", "HOME", "XDG_STATE_HOME"} {
		t.Setenv(key, home)
	}
	app := newMessageApp(t)
	app.defaultState = true
	app.send(onceMessage)
	path := app.login(t).client.messageStatePath
	app.login(t)
	app.expectReceived(t, "msg_1")
	if !strings.HasPrefix(path, home) {
		t.Fatalf("the state file is %q", path)
	}
	expectFile(t, path, "{\"shownMessages\":[\"msg_1\"]}\n")
}

func TestNoMessageStateFileWhenTurnedOffOrWithoutACallback(t *testing.T) {
	app := newMessageApp(t)
	app.send(onceMessage)
	for i := 0; i < 2; i++ {
		app.checkIn(t, app.login(t))
	}
	app.expectReceived(t, "msg_1 msg_1")

	dir := t.TempDir()
	app.statePath = filepath.Join(dir, "messages.json")
	app.answer("/auth/validate")
	app.start(t, nil).login(t)
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("files = %v (%v), want none", entries, err)
	}
}

func TestCheckInsAndRenewalDeliverNewMessagesAndDropRemovedOnes(t *testing.T) {
	app := newMessageApp(t)
	h := app.login(t)
	if len(h.client.AppMessages()) != 0 {
		t.Fatal("expected no messages")
	}
	app.send(eachMessage)
	app.fields["minAppVersion"] = "2.0"
	app.fields["latestAppVersion"] = "3"
	app.checkIn(t, h)
	if h.client.MinAppVersion() != "2.0" || h.client.LatestAppVersion() != "3" {
		t.Fatalf("versions = %q, %q", h.client.MinAppVersion(), h.client.LatestAppVersion())
	}
	// Edited: the getter has the new text, and it is not delivered again.
	app.send(map[string]interface{}{"id": "msg_2", "title": "Edited", "body": "", "severity": "info"})
	app.checkIn(t, h)
	if got := h.client.AppMessages(); len(got) != 1 || got[0].Title != "Edited" {
		t.Fatalf("messages = %v", got)
	}
	app.send()
	app.checkIn(t, h)
	if len(h.client.AppMessages()) != 0 || h.client.MinAppVersion() != "" {
		t.Fatal("removed messages and versions should be gone")
	}
	app.expectReceived(t, "msg_2")

	app.send(onceMessage)
	app.srv.queue("/auth/heartbeat", renewReply{status: 401, body: `{"status":"failed","error":"session_expired"}`})
	app.answer("/auth/renew")
	if !h.tick() {
		t.Fatal("the renewal should succeed")
	}
	h.expectLive(t, "token.renew")
	app.expectReceived(t, "msg_2 msg_1")
}

// With the real background goroutine: Logout must not wait for it from a
// callback that runs on it.
func TestOnMessageMayLogOut(t *testing.T) {
	for _, path := range []string{"/auth/validate", "/auth/heartbeat"} {
		t.Run(path, func(t *testing.T) {
			app := newMessageApp(t)
			app.send(onceMessage, eachMessage)
			app.answer(path)
			var seen []string
			done := make(chan struct{})
			var h *renewHarness
			h = app.start(t, func(m AppMessage) {
				seen = append(seen, fmt.Sprintf("%s %v %d", m.ID, h.client.IsAuthenticated(), len(h.client.AppMessages())))
				h.client.Logout()
				if len(seen) == 2 {
					close(done)
				}
			})
			h.client.noBackgroundLoop = false
			h.client.heartbeatInterval = 20 * time.Millisecond
			h.login(t)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("no message, or Logout waited for its own goroutine")
			}
			if want := []string{"msg_1 true 2", "msg_2 false 0"}; !reflect.DeepEqual(seen, want) {
				t.Fatalf("seen = %v, want %v", seen, want)
			}
			if _, known := h.client.UpdateRequired(); known {
				t.Fatal("nothing is known after a logout")
			}
		})
	}
}

func TestMessageStateFileThatIsNotTheSDKsIsNeverOverwritten(t *testing.T) {
	app := newMessageApp(t)
	app.statePath = filepath.Join(t.TempDir(), "messages.json")
	app.send(onceMessage, map[string]interface{}{"id": "msg_3", "title": "t", "body": "", "severity": "info", "showOnce": true})
	for _, content := range []string{`{"theme":"dark"}`, "[1]", "null", "not json", `{"shownMessages":"msg_1"}`} {
		if err := os.WriteFile(app.statePath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		app.received = nil
		h := app.login(t)
		app.expectReceived(t, "msg_1 msg_3")
		expectFile(t, app.statePath, content)
		warnings := h.stderr.String()
		if strings.Count(warnings, "\n") != 1 || !strings.Contains(warnings, "cannot use the message state file") {
			t.Fatalf("stderr = %q", warnings)
		}
	}

	// What others wrote is kept, up to the limit.
	old := make([]string, messageStateLimit)
	for i := range old {
		old[i] = fmt.Sprintf("old_%d", i)
	}
	encode := func(ids []string) string {
		encoded, err := json.Marshal(messageState{ShownMessages: ids})
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded) + "\n"
	}
	for content, want := range map[string]string{
		encode(old): encode(append(append([]string{}, old[2:]...), "msg_1", "msg_3")),
		"":          encode([]string{"msg_1", "msg_3"}),
	} {
		if err := os.WriteFile(app.statePath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if h := app.login(t); h.stderr.Len() != 0 {
			t.Fatalf("stderr = %q", h.stderr.String())
		}
		expectFile(t, app.statePath, want)
	}
}

func TestMessageEndIsJudgedByTheServersTime(t *testing.T) {
	app := newMessageApp(t)
	message := map[string]interface{}{"id": "msg_2", "title": "t", "body": "", "severity": "info"}
	app.srv.queue("/auth/validate", renewReply{edit: func(payload map[string]interface{}) {
		issued, _ := time.Parse(time.RFC3339Nano, payload["timestamp"].(string))
		message["endsAt"] = isoSeconds(issued.Unix() + 600)
		payload["appMessages"] = []interface{}{message}
	}})
	h := app.start(t, func(m AppMessage) { app.received = append(app.received, m.ID) })
	// A local clock three years ahead does not hide the message.
	h.clocks.advanceWall(3 * 365 * 86400)
	h.login(t)
	app.expectReceived(t, "msg_2")
	h.clocks.advanceMono(599)
	if len(h.client.AppMessages()) != 1 {
		t.Fatal("the message should be current until its end")
	}
	h.clocks.advanceMono(1)
	if len(h.client.AppMessages()) != 0 {
		t.Fatal("the message should not be current at its end")
	}
}

func TestOddMessageEntriesAreLeftOutAndValidateLicenseDeliversNothing(t *testing.T) {
	app := newMessageApp(t)
	app.send(
		"text", nil,
		map[string]interface{}{"id": "msg_x"},
		map[string]interface{}{"id": "", "title": "t"},
		map[string]interface{}{"title": "t"},
		map[string]interface{}{"id": 5, "title": "t"},
		map[string]interface{}{"id": "msg_a", "title": "t", "link": "javascript:alert(1)", "showOnce": "yes", "endsAt": "soon", "body": 7},
	)
	app.fields["minAppVersion"] = "2.x"
	app.fields["latestAppVersion"] = 3
	h := app.start(t, func(m AppMessage) { app.received = append(app.received, m.ID) })
	app.answer("/auth/validate")
	if _, err := h.client.ValidateLicense("LICENSE-KEY"); err != nil {
		t.Fatal(err)
	}
	app.expectReceived(t, "")
	app.answer("/auth/validate")
	h.login(t)
	want := []AppMessage{{ID: "msg_a", Title: "t", Severity: "info", EndsAt: "soon"}}
	if got := h.client.AppMessages(); !reflect.DeepEqual(got, want) {
		t.Fatalf("messages = %+v, want %+v", got, want)
	}
	if h.client.MinAppVersion() != "" || h.client.LatestAppVersion() != "" {
		t.Fatal("a version that is not one should not be reported")
	}
	if required, known := h.client.UpdateRequired(); required || !known {
		t.Fatalf("UpdateRequired = %v, %v without a minimum", required, known)
	}
}
