package authforge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AppMessage is a message the app's owner wrote in the AuthForge dashboard,
// as the server signed it. Title and Body are plain text, whatever they look
// like: show them as text and never render them as HTML or Markdown.
type AppMessage struct {
	ID    string
	Title string
	// Body may be empty, and may contain line breaks ("\n").
	Body string
	// Severity is "info", "warning" or "critical".
	Severity string
	// Link is an https:// address, or empty.
	Link string
	// ShowOnce means that the owner wants it shown once on each machine; see
	// Config.MessageStatePath.
	ShowOnce bool
	// EndsAt is when it stops being current (ISO 8601), or empty.
	EndsAt string
}

// AppMessages returns the current messages of the app's owner, in the
// dashboard's order; none when there are none or the client holds no session.
// They come from the latest signed payload: a login, a renewal, a check-in,
// or the offline file, which holds the ones that were current when it was
// made. A message is left out once its EndsAt has passed. All current ones
// are listed, also those Config.OnMessage has already received.
func (c *Client) AppMessages() []AppMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentMessagesLocked()
}

func (c *Client) GetAppMessages() []AppMessage {
	return c.AppMessages()
}

// MinAppVersion returns the oldest version of the app its owner still
// supports, for example "2.1.0", or "" when none is set or the client holds
// no session.
func (c *Client) MinAppVersion() string {
	return c.signedAppVersion("minAppVersion")
}

func (c *Client) GetMinAppVersion() string {
	return c.MinAppVersion()
}

// LatestAppVersion returns the newest version of the app, as its owner set
// it, or "".
func (c *Client) LatestAppVersion() string {
	return c.signedAppVersion("latestAppVersion")
}

func (c *Client) GetLatestAppVersion() string {
	return c.LatestAppVersion()
}

// UpdateRequired reports whether this copy of the app (Config.AppVersion) is
// older than MinAppVersion. Required is false also when no minimum is set.
// Known is false when the SDK cannot tell: the client holds no session, or
// there is a minimum but AppVersion is empty or is not one to four whole
// numbers joined by dots ("2.4.1" can be compared, "2.4.1-beta" cannot). The
// SDK only reports it: the session goes on, and what to show or block is up
// to the app.
func (c *Client) UpdateRequired() (required bool, known bool) {
	return c.isOlderThan("minAppVersion")
}

// UpdateAvailable reports whether this copy of the app is older than
// LatestAppVersion. Available is false also when no latest version is set, and
// known is false as for UpdateRequired.
func (c *Client) UpdateAvailable() (available bool, known bool) {
	return c.isOlderThan("latestAppVersion")
}

func (c *Client) isOlderThan(field string) (older bool, known bool) {
	c.mu.Lock()
	session := c.sessionKind != SessionKindNone
	c.mu.Unlock()
	if !session {
		return false, false
	}
	signed, ok := versionNumbers(c.signedAppVersion(field))
	if !ok {
		return false, true
	}
	own, ok := versionNumbers(c.appVersion)
	if !ok {
		return false, false
	}
	return compareVersionNumbers(own, signed) < 0, true
}

// signedAppVersion returns a version field of the latest signed payload, or
// "" when it is absent or not a version.
func (c *Client) signedAppVersion(field string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	version, _ := c.sessionData[field].(string)
	if _, ok := versionNumbers(version); !ok {
		return ""
	}
	return version
}

var appVersionPattern = regexp.MustCompile(`\A[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}\z`)

// versionNumbers reads an app version: one to four whole numbers of at most
// nine digits joined by dots. A missing part counts as 0, so "2.4" equals
// "2.4.0".
func versionNumbers(version string) (numbers [4]int64, ok bool) {
	if !appVersionPattern.MatchString(version) {
		return numbers, false
	}
	for i, part := range strings.Split(version, ".") {
		numbers[i], _ = strconv.ParseInt(part, 10, 64)
	}
	return numbers, true
}

// compareVersionNumbers is -1 when left is older than right, 0 when they are
// equal and 1 otherwise.
func compareVersionNumbers(left, right [4]int64) int {
	for i := range left {
		if left[i] < right[i] {
			return -1
		}
		if left[i] > right[i] {
			return 1
		}
	}
	return 0
}

// currentMessagesLocked returns the messages of the latest signed payload
// that have not ended. An entry without an id or a title is left out, and so
// is a link that is not https://. Callers hold c.mu.
func (c *Client) currentMessagesLocked() []AppMessage {
	entries, _ := c.sessionData["appMessages"].([]interface{})
	if len(entries) == 0 {
		return nil
	}
	now := c.serverNowLocked()
	var current []AppMessage
	for _, item := range entries {
		entry, _ := item.(map[string]interface{})
		text := func(field string) string {
			value, _ := entry[field].(string)
			return value
		}
		message := AppMessage{
			ID:       text("id"),
			Title:    text("title"),
			Body:     text("body"),
			Severity: text("severity"),
			Link:     text("link"),
			EndsAt:   text("endsAt"),
		}
		message.ShowOnce, _ = entry["showOnce"].(bool)
		if message.ID == "" || message.Title == "" {
			continue
		}
		if ends, ok := parseISOSeconds(message.EndsAt); ok && now >= ends {
			continue
		}
		if message.Severity == "" {
			message.Severity = "info"
		}
		if !strings.HasPrefix(message.Link, "https://") {
			message.Link = ""
		}
		current = append(current, message)
	}
	return current
}

// serverNowLocked is the time to judge a message's end by, in Unix seconds.
// For an online session it is the signed time of the latest answer plus the
// time since it arrived, so a local clock that is wrong does not matter. An
// offline file has only the local clock, as its own expiry has. Callers hold
// c.mu.
func (c *Client) serverNowLocked() float64 {
	if c.sessionKind == SessionKindOnline {
		if issued, ok := timestampSeconds(c.sessionData["timestamp"]); ok {
			return issued + c.sessionLifetime - c.sessionLeftLocked()
		}
	}
	return c.wallClock()
}

// deliverMessages hands each message this client has not delivered yet to
// Config.OnMessage. It runs after a login, a renewal, a check-in or an
// offline file was accepted, with c.mu released. A message is delivered once
// per client, by its id, so an edited one is not delivered again. A show-once
// message is also skipped when the state file has its id, and its id is
// written there once the callback has returned.
//
// fromCheck is true on the background goroutine, where the callback may call
// Logout, which must not wait for that goroutine.
func (c *Client) deliverMessages(fromCheck bool) {
	if c.onMessage == nil {
		return
	}
	var pending []AppMessage
	c.mu.Lock()
	for _, message := range c.currentMessagesLocked() {
		if !c.deliveredMessages[message.ID] {
			c.deliveredMessages[message.ID] = true
			pending = append(pending, message)
		}
	}
	c.mu.Unlock()
	if len(pending) == 0 {
		return
	}

	if fromCheck {
		c.backgroundCallbacks.Add(1)
		defer c.backgroundCallbacks.Add(-1)
	}
	for _, message := range pending {
		remember := message.ShowOnce && c.messageStatePath != ""
		if remember {
			var shown []string
			err := c.tryMessageState(func() (err error) {
				shown, err = readMessageState(c.messageStatePath)
				return err
			})
			if err != nil {
				c.warnMessageState(err)
				remember = false
			} else if containsString(shown, message.ID) {
				continue
			}
		}
		c.onMessage(message)
		if remember {
			err := c.tryMessageState(func() error { return recordShownMessage(c.messageStatePath, message.ID) })
			if err != nil {
				c.warnMessageState(err)
			}
		}
	}
}

// tryMessageState reads or writes the state file. Windows refuses access to a
// file that another copy of the app is replacing, so a failure is tried again
// for a tenth of a second; no longer once the file was reported unusable.
func (c *Client) tryMessageState(action func() error) error {
	c.mu.Lock()
	warned := c.messageStateWarned
	c.mu.Unlock()
	err := action()
	for try := 0; try < 4 && err != nil && !warned && !errors.Is(err, errNotMessageState); try++ {
		time.Sleep(25 * time.Millisecond)
		err = action()
	}
	return err
}

// warnMessageState says once that show-once messages cannot be remembered.
func (c *Client) warnMessageState(err error) {
	c.mu.Lock()
	warned := c.messageStateWarned
	c.messageStateWarned = true
	c.mu.Unlock()
	if !warned {
		fmt.Fprintf(c.stderr,
			"AuthForge: cannot use the message state file %s (%v); show-once messages are shown again at the next start\n",
			c.messageStatePath, err)
	}
}

// defaultMessageStatePath returns the message state file of an app that names
// none: one per app in the user's own data folder, the same for every
// AuthForge SDK. It is "" when there is no such folder (a service without
// HOME).
func defaultMessageStatePath(appID, goos string, getenv func(string) string) string {
	home := getenv("HOME")
	folder := "AuthForge"
	var base string
	switch goos {
	case "windows":
		base = getenv("LOCALAPPDATA")
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support")
	default:
		folder = "authforge"
		base = getenv("XDG_STATE_HOME")
		if base == "" {
			base = filepath.Join(home, ".local", "state")
		}
	}
	if !filepath.IsAbs(base) {
		return ""
	}
	sum := sha256.Sum256([]byte(appID))
	return filepath.Join(base, folder, "messages", hex.EncodeToString(sum[:16])+".json")
}

// messageStateLimit is how many delivered show-once messages the state file
// remembers.
const messageStateLimit = 500

var errNotMessageState = errors.New("not an AuthForge message state file")

// messageStateMu lets one client of this process write a state file at a time.
var messageStateMu sync.Mutex

type messageState struct {
	ShownMessages []string `json:"shownMessages"`
}

// readMessageState returns the ids in the message state file; none when there
// is no file yet. It fails when the file cannot be read or is not one the SDK
// wrote, so that another file is never overwritten.
func readMessageState(path string) ([]string, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(content)) == "" {
		return nil, nil
	}
	var state struct {
		ShownMessages []interface{} `json:"shownMessages"`
	}
	if err := json.Unmarshal(content, &state); err != nil || state.ShownMessages == nil {
		return nil, errNotMessageState
	}
	var shown []string
	for _, entry := range state.ShownMessages {
		if id, ok := entry.(string); ok {
			shown = append(shown, id)
		}
	}
	return shown, nil
}

// recordShownMessage adds an id to the message state file. The file is read
// again before and after, because another client or another copy of the app
// may be writing to it too.
func recordShownMessage(path, id string) error {
	messageStateMu.Lock()
	defer messageStateMu.Unlock()
	for i := 0; i < 3; i++ {
		shown, err := readMessageState(path)
		if err != nil || containsString(shown, id) {
			return err
		}
		shown = append(shown, id)
		if len(shown) > messageStateLimit {
			shown = shown[len(shown)-messageStateLimit:]
		}
		encoded, err := json.Marshal(messageState{ShownMessages: shown})
		if err != nil {
			return err
		}
		if err := writeFileAtomic(path, append(encoded, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func containsString(values []string, value string) bool {
	for _, entry := range values {
		if entry == value {
			return true
		}
	}
	return false
}
