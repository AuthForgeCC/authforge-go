package authforge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testMachineID   = "0123456789abcdef0123456789abcdef"
	fallbackWarning = "AuthForge: could not read the OS machine id (%REASON%); using the legacy fingerprint as the HWID\n"
)

func fallbackWarningFor(reason string) string {
	return strings.Replace(fallbackWarning, "%REASON%", reason, 1)
}

// lockedBuffer is a stderr that several goroutines may write to.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// newClientForHWID builds a client whose HWID warnings go to the returned
// buffer, also the one written at the first use of the HWID.
func newClientForHWID(t *testing.T, override string) (*Client, *lockedBuffer) {
	t.Helper()
	stderr := &lockedBuffer{}
	previous := defaultStderr
	defaultStderr = stderr
	defer func() { defaultStderr = previous }()
	client, err := New(Config{AppID: "hwid-app", AppSecret: "secret", PublicKey: loadVectors(t).PublicKey, HWIDOverride: override})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client, stderr
}

// machineIDReads is a pretend machine: what the read of the machine id in
// New gives and what the late read gives, with a record of every read.
type machineIDReads struct {
	mu           sync.Mutex
	construction machineIDRead
	late         machineIDRead
	calls        []bool // the late flag of each read, in order
}

func (m *machineIDReads) read(late bool) machineIDRead {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, late)
	if late {
		return m.late
	}
	return m.construction
}

func (m *machineIDReads) seen() []bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]bool(nil), m.calls...)
}

func stubMachineIDReads(t *testing.T, construction, late machineIDRead) *machineIDReads {
	t.Helper()
	reads := &machineIDReads{construction: construction, late: late}
	previous := machineIDReader
	machineIDReader = reads.read
	t.Cleanup(func() { machineIDReader = previous })
	return reads
}

func readOK(attempt int) machineIDRead { return machineIDRead{id: testMachineID, attempt: attempt} }

func readFailed(reason, code string) machineIDRead {
	return machineIDRead{reason: reason, code: code, attempt: 1}
}

// stubInterfaces replaces the network interfaces of the legacy fingerprint.
func stubInterfaces(t *testing.T, interfaces []net.Interface, err error) {
	t.Helper()
	previous := legacyInterfaces
	legacyInterfaces = func() ([]net.Interface, error) { return interfaces, err }
	t.Cleanup(func() { legacyInterfaces = previous })
}

var testInterface = net.Interface{Name: "eth0", HardwareAddr: net.HardwareAddr{0x02, 0x42, 0xac, 0x11, 0x00, 0x02}}

func TestHwidSource(t *testing.T) {
	machineHWID := hwidFromMachineID("hwid-app", testMachineID)

	t.Run("override_reads_nothing", func(t *testing.T) {
		reads := stubMachineIDReads(t, readFailed("should not be read", hwidReasonError), readFailed("should not be read", hwidReasonError))
		client, stderr := newClientForHWID(t, "  tg:123456 ")
		if client.HwidSource() != HwidSourceOverride || client.HWID() != "tg:123456" || stderr.String() != "" {
			t.Fatalf("source %q, HWID %q, stderr %q", client.HwidSource(), client.HWID(), stderr.String())
		}
		if want := map[string]string{"hwidSource": "override"}; !reflect.DeepEqual(client.hwidState.reportFields(), want) {
			t.Fatalf("report = %v, want %v", client.hwidState.reportFields(), want)
		}
		if len(reads.seen()) != 0 {
			t.Fatalf("an override read the machine id: %v", reads.seen())
		}
	})

	for _, tc := range []struct {
		name    string
		attempt int
		read    string
	}{{"machine_id_first_read", 1, "first"}, {"machine_id_retry_in_New", 2, "retry"}} {
		t.Run(tc.name, func(t *testing.T) {
			reads := stubMachineIDReads(t, readOK(tc.attempt), readFailed("the late read must not happen", hwidReasonError))
			client, stderr := newClientForHWID(t, "")
			if client.HwidSource() != HwidSourceMachineID || client.HWID() != machineHWID || stderr.String() != "" {
				t.Fatalf("source %q, HWID %q, stderr %q", client.HwidSource(), client.HWID(), stderr.String())
			}
			if want := map[string]string{"hwidSource": "machine-id", "hwidRead": tc.read}; !reflect.DeepEqual(client.hwidState.reportFields(), want) {
				t.Fatalf("report = %v, want %v", client.hwidState.reportFields(), want)
			}
			if !reflect.DeepEqual(reads.seen(), []bool{false}) {
				t.Fatalf("reads = %v, want the one in New", reads.seen())
			}
		})
	}

	// Every call that returns, embeds, compares or sends the HWID settles it.
	uses := map[string]func(c *Client){
		"HWID":                    func(c *Client) { c.HWID() },
		"HwidSource":              func(c *Client) { c.HwidSource() },
		"CreateActivationRequest": func(c *Client) { c.CreateActivationRequest(ActivationRequestOptions{}) },
		"VerifyLicenseFile":       func(c *Client) { _, _ = c.VerifyLicenseFile("-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n") },
		"reportFields":            func(c *Client) { c.hwidState.reportFields() },
	}
	for name, use := range uses {
		t.Run("late_read_at_first_use/"+name, func(t *testing.T) {
			reads := stubMachineIDReads(t, readFailed("ioreg: no answer within 5s", hwidReasonTimeout), readOK(1))
			stubInterfaces(t, nil, errors.New("the fallback fingerprint must not be taken"))
			client, stderr := newClientForHWID(t, "")
			if !reflect.DeepEqual(reads.seen(), []bool{false}) || stderr.String() != "" {
				t.Fatalf("after New: reads %v, stderr %q; want one read and no warning", reads.seen(), stderr.String())
			}
			use(client)
			if !reflect.DeepEqual(reads.seen(), []bool{false, true}) {
				t.Fatalf("reads = %v, want the one in New and one late read", reads.seen())
			}
			if client.HwidSource() != HwidSourceMachineID || client.HWID() != machineHWID {
				t.Fatalf("source %q, HWID %q", client.HwidSource(), client.HWID())
			}
			if want := map[string]string{"hwidSource": "machine-id", "hwidRead": "late"}; !reflect.DeepEqual(client.hwidState.reportFields(), want) {
				t.Fatalf("report = %v, want %v", client.hwidState.reportFields(), want)
			}
			if len(reads.seen()) != 2 || stderr.String() != "" {
				t.Fatalf("a settled HWID was read again or warned: reads %v, stderr %q", reads.seen(), stderr.String())
			}
		})
	}

	t.Run("legacy_fallback_warns_once_at_first_use", func(t *testing.T) {
		reads := stubMachineIDReads(t, readFailed("ioreg: no answer within 5s", hwidReasonTimeout), readFailed("ioreg: exit status 1", hwidReasonFailed))
		stubInterfaces(t, []net.Interface{testInterface}, nil)
		client, stderr := newClientForHWID(t, "")
		if stderr.String() != "" {
			t.Fatalf("New wrote %q; the warning belongs to the first use", stderr.String())
		}
		if client.HwidSource() != HwidSourceLegacy {
			t.Fatalf("source = %q, want legacy", client.HwidSource())
		}
		// The reason of the late read, not of the one in New.
		if want := fallbackWarningFor("ioreg: exit status 1"); stderr.String() != want {
			t.Fatalf("stderr = %q, want %q", stderr.String(), want)
		}
		if legacy := hwidFromMachineID("hwid-app", legacyMachineIDPrefix+legacyFingerprint()); client.HWID() != legacy {
			t.Fatalf("HWID = %s, want the legacy one %s", client.HWID(), legacy)
		}
		want := map[string]string{"hwidSource": "legacy", "hwidFallbackReason": "failed", "hwidFallbackAddress": "found"}
		if !reflect.DeepEqual(client.hwidState.reportFields(), want) {
			t.Fatalf("report = %v, want %v", client.hwidState.reportFields(), want)
		}
		client.HWID()
		client.HwidSource()
		if !reflect.DeepEqual(reads.seen(), []bool{false, true}) || strings.Count(stderr.String(), "\n") != 1 {
			t.Fatalf("reads %v, stderr %q; want two reads and one warning", reads.seen(), stderr.String())
		}
	})

	if HwidSourceMachineID != "machine-id" || HwidSourceLegacy != "legacy" || HwidSourceOverride != "override" {
		t.Fatal("the HWID source strings are shared by every SDK and must not change")
	}
}

// Many goroutines using a pending HWID at once: one late read, one warning,
// one HWID.
func TestHwidSettlesOnceUnderConcurrentFirstUse(t *testing.T) {
	for _, late := range []machineIDRead{readOK(1), readFailed("/etc/machine-id: missing", hwidReasonNoFile)} {
		reads := stubMachineIDReads(t, readFailed("/etc/machine-id: missing", hwidReasonNoFile), late)
		stubInterfaces(t, []net.Interface{testInterface}, nil)
		client, stderr := newClientForHWID(t, "")

		const workers = 32
		values := make([]string, workers)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				switch i % 4 {
				case 0:
					values[i] = client.HWID()
				case 1:
					values[i] = client.HwidSource() + "|" + client.HWID()
				case 2:
					client.CreateActivationRequest(ActivationRequestOptions{})
					values[i] = client.HWID()
				default:
					values[i] = client.hwidState.reportFields()["hwidSource"] + "|" + client.HWID()
				}
			}(i)
		}
		close(start)
		wg.Wait()

		hwid := client.HWID()
		for i, value := range values {
			if !strings.HasSuffix(value, hwid) {
				t.Fatalf("worker %d saw %q, the client's HWID is %q", i, value, hwid)
			}
		}
		if !reflect.DeepEqual(reads.seen(), []bool{false, true}) {
			t.Fatalf("reads = %v, want the one in New and exactly one late read", reads.seen())
		}
		wantWarnings := 0
		if late.id == "" {
			wantWarnings = 1
		}
		if got := strings.Count(stderr.String(), "\n"); got != wantWarnings {
			t.Fatalf("%d warning lines, want %d: %q", got, wantWarnings, stderr.String())
		}
	}
}

// The fallback is the fingerprint 3.2.0 computed: the same inputs, in the
// same order, hashed the same way.
func TestLegacyFingerprintIsUnchanged(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "hostname-unavailable"
	}
	hash := func(mac string) string {
		sum := sha256.Sum256([]byte(hostname + "|" + runtime.GOOS + "|" + runtime.GOARCH + "|" + mac))
		return hex.EncodeToString(sum[:])
	}
	loopback := net.Interface{Name: "lo"}
	zeros := net.Interface{Name: "dummy0", HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 0}}
	for _, tc := range []struct {
		name       string
		interfaces []net.Interface
		err        error
		mac        string
		address    string
	}{
		{"first_interface_with_an_address", []net.Interface{loopback, testInterface, zeros}, nil, "02:42:ac:11:00:02", "found"},
		{"no_interface", nil, nil, "mac-unavailable", "none"},
		{"only_loopback", []net.Interface{loopback}, nil, "mac-unavailable", "none"},
		{"interfaces_unreadable", nil, errors.New("no netlink"), "mac-unavailable", "none"},
		// An address of zeros stays in the fingerprint as it always was, and
		// is reported as no address.
		{"address_of_zeros", []net.Interface{zeros, testInterface}, nil, "00:00:00:00:00:00", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubInterfaces(t, tc.interfaces, tc.err)
			fingerprint, address := legacyFingerprintWithAddress()
			if fingerprint != hash(tc.mac) || address != tc.address {
				t.Fatalf("got (%s, %s), want (%s, %s)", fingerprint, address, hash(tc.mac), tc.address)
			}
			if legacyFingerprint() != fingerprint {
				t.Fatal("legacyFingerprint differs from legacyFingerprintWithAddress")
			}

			stubMachineIDReads(t, readFailed("no machine id source on plan9", hwidReasonNoSource), readFailed("no machine id source on plan9", hwidReasonNoSource))
			client, _ := newClientForHWID(t, "")
			if want := hwidFromMachineID("hwid-app", "legacy:"+hash(tc.mac)); client.HWID() != want {
				t.Fatalf("HWID = %s, want %s", client.HWID(), want)
			}
			want := map[string]string{"hwidSource": "legacy", "hwidFallbackReason": "no-source", "hwidFallbackAddress": tc.address}
			if !reflect.DeepEqual(client.hwidState.reportFields(), want) {
				t.Fatalf("report = %v, want %v", client.hwidState.reportFields(), want)
			}
		})
	}
}

// The words of the report and what each state sends, as hwid_vectors.json
// pins them for every SDK.
func TestHwidReportVectors(t *testing.T) {
	data, err := os.ReadFile("hwid_vectors.json")
	if err != nil {
		t.Fatalf("read hwid_vectors.json: %v", err)
	}
	type vectorRead struct {
		Result  string `json:"result"`
		Attempt int    `json:"attempt"`
	}
	var file struct {
		Report struct {
			Fields            []string `json:"fields"`
			Paths             []string `json:"paths"`
			Sources           []string `json:"sources"`
			Reads             []string `json:"reads"`
			FallbackReasons   []string `json:"fallbackReasons"`
			FallbackAddresses []string `json:"fallbackAddresses"`
			Cases             []struct {
				Name         string      `json:"name"`
				Override     bool        `json:"override"`
				Construction *vectorRead `json:"construction"`
				Late         *vectorRead `json:"late"`
				Address      string      `json:"address"`
				Expect       struct {
					Source   string `json:"source"`
					Read     string `json:"read"`
					Reason   string `json:"reason"`
					Address  string `json:"address"`
					Warnings int    `json:"warnings"`
				} `json:"expect"`
				Fields map[string]string `json:"fields"`
			} `json:"cases"`
		} `json:"report"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("parse hwid_vectors.json: %v", err)
	}
	report := file.Report
	for _, list := range []struct {
		name      string
		got, want []string
	}{
		{"sources", hwidReportSources, report.Sources},
		{"reads", hwidReportReads, report.Reads},
		{"fallbackReasons", hwidReportReasons, report.FallbackReasons},
		{"fallbackAddresses", hwidReportAddresses, report.FallbackAddresses},
		{"fields", []string{"hwidSource", "hwidRead", "hwidFallbackReason", "hwidFallbackAddress"}, report.Fields},
		{"paths", []string{"/auth/validate", renewPath, offlineActivatePath}, report.Paths},
	} {
		if len(list.want) == 0 || !reflect.DeepEqual(list.got, list.want) {
			t.Fatalf("%s: the SDK has %v, the vectors %v", list.name, list.got, list.want)
		}
	}
	if len(report.Cases) == 0 {
		t.Fatal("no report cases")
	}

	vectorReadOf := func(name string, read *vectorRead) machineIDRead {
		if read == nil {
			return readFailed(name+": this read must not happen", "must-not-happen")
		}
		if read.Result == "id" {
			return readOK(read.Attempt)
		}
		return readFailed("vector reason "+read.Result, read.Result)
	}
	reasonsSeen := map[string]bool{}
	for _, c := range report.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if got := hwidReportFields(c.Expect.Source, c.Expect.Read, c.Expect.Reason, c.Expect.Address); !reflect.DeepEqual(got, c.Fields) {
				t.Fatalf("hwidReportFields = %v, want %v", got, c.Fields)
			}

			// The same case through a client, from New to the first use.
			reads := stubMachineIDReads(t, vectorReadOf(c.Name, c.Construction), vectorReadOf(c.Name, c.Late))
			if c.Address == "none" {
				stubInterfaces(t, nil, nil)
			} else {
				stubInterfaces(t, []net.Interface{testInterface}, nil)
			}
			override := ""
			if c.Override {
				override = "seat-7"
			}
			client, stderr := newClientForHWID(t, override)
			if stderr.String() != "" {
				t.Fatalf("New wrote %q", stderr.String())
			}
			if got := client.hwidState.reportFields(); !reflect.DeepEqual(got, c.Fields) {
				t.Fatalf("the client reports %v, want %v", got, c.Fields)
			}
			if client.HwidSource() != c.Expect.Source {
				t.Fatalf("source = %q, want %q", client.HwidSource(), c.Expect.Source)
			}
			wantReads := []bool{}
			if c.Construction != nil {
				wantReads = append(wantReads, false)
			}
			if c.Late != nil {
				wantReads = append(wantReads, true)
			}
			if got := reads.seen(); len(got) != len(wantReads) || (len(got) > 0 && !reflect.DeepEqual(got, wantReads)) {
				t.Fatalf("reads = %v, want %v", got, wantReads)
			}
			if got := strings.Count(stderr.String(), "\n"); got != c.Expect.Warnings {
				t.Fatalf("%d warning lines, want %d: %q", got, c.Expect.Warnings, stderr.String())
			}
			if c.Expect.Warnings == 1 && stderr.String() != fallbackWarningFor("vector reason "+c.Late.Result) {
				t.Fatalf("warning = %q", stderr.String())
			}
			if c.Expect.Reason != "" {
				reasonsSeen[c.Expect.Reason] = true
			}
		})
	}
	for _, reason := range report.FallbackReasons {
		if !reasonsSeen[reason] {
			t.Errorf("no case falls back with the reason %q", reason)
		}
	}
}

// A value outside the fixed lists is never a field: nothing is sent.
func TestHwidReportFieldsRefuseOtherWords(t *testing.T) {
	for _, tc := range [][4]string{
		{"guess", "", "", ""},
		{"", "", "", ""},
		{"machine-id", "second", "", ""},
		{"machine-id", "", "", ""},
		{"legacy", "", `C:\Users\name`, "found"},
		{"legacy", "", "timeout", "aa:bb:cc:dd:ee:ff"},
		{"legacy", "", "", "found"},
	} {
		if got := hwidReportFields(tc[0], tc[1], tc[2], tc[3]); got != nil {
			t.Errorf("hwidReportFields(%q) = %v, want nothing", tc, got)
		}
	}

	// A reader that names a reason outside the list is reported as "error".
	stubMachineIDReads(t, readFailed("x", "timeout"), readFailed("free text /home/name", "free text /home/name"))
	stubInterfaces(t, []net.Interface{testInterface}, nil)
	client, _ := newClientForHWID(t, "")
	want := map[string]string{"hwidSource": "legacy", "hwidFallbackReason": "error", "hwidFallbackAddress": "found"}
	if got := client.hwidState.reportFields(); !reflect.DeepEqual(got, want) {
		t.Fatalf("report = %v, want %v", got, want)
	}
}

// stubMachineIDCommand replaces the ioreg run with scripted answers and
// records the deadline of each run.
func stubMachineIDCommand(t *testing.T, answers []error, output string) *[]time.Duration {
	t.Helper()
	var timeouts []time.Duration
	previous := machineIDCommand
	machineIDCommand = func(timeout time.Duration, name string, args ...string) (string, error) {
		if name != macOSIoregPath || !reflect.DeepEqual(args, []string{"-rd1", "-c", "IOPlatformExpertDevice"}) {
			t.Fatalf("ran %s %v", name, args)
		}
		if len(timeouts) >= len(answers) {
			t.Fatalf("an unexpected run of ioreg (run %d)", len(timeouts)+1)
		}
		err := answers[len(timeouts)]
		timeouts = append(timeouts, timeout)
		if err != nil {
			return "", err
		}
		return output, nil
	}
	t.Cleanup(func() { machineIDCommand = previous })
	return &timeouts
}

const ioregOutput = `+-o J314sAP  <class IOPlatformExpertDevice>
    "IOPlatformUUID" = "ABCDEF01-2345-6789-ABCD-EF0123456789"
`

// macOS: in New ioreg is asked once more, waiting up to 5s, before giving
// up. The late read is one run with 5s.
func TestIoregIsRetriedOnceWithLongerDeadline(t *testing.T) {
	const id = "abcdef01-2345-6789-abcd-ef0123456789"
	timedOut := func(d time.Duration) error { return &machineIDCommandTimeoutError{timeout: d} }
	exited := &exec.ExitError{}
	notStarted := &exec.Error{Name: macOSIoregPath, Err: fs.ErrNotExist}
	cases := []struct {
		name       string
		late       bool
		answers    []error
		output     string
		want       machineIDRead
		wantWaited []time.Duration
	}{
		{"first_try", false, []error{nil}, ioregOutput, machineIDRead{id: id, attempt: 1}, []time.Duration{2 * time.Second}},
		{"second_try", false, []error{timedOut(2 * time.Second), nil}, ioregOutput, machineIDRead{id: id, attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"second_try_after_an_error_exit", false, []error{exited, nil}, ioregOutput, machineIDRead{id: id, attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"both_time_out", false, []error{timedOut(2 * time.Second), timedOut(5 * time.Second)}, ioregOutput,
			machineIDRead{reason: "ioreg: no answer within 5s", code: "timeout", attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"cannot_start", false, []error{notStarted, notStarted}, ioregOutput,
			machineIDRead{reason: "ioreg: " + notStarted.Error(), code: "not-started", attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"exits_with_an_error", false, []error{exited, exited}, ioregOutput,
			machineIDRead{reason: "ioreg: " + exited.Error(), code: "failed", attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"prints_no_uuid", false, []error{nil, nil}, "+-o Root\n",
			machineIDRead{reason: "ioreg printed no IOPlatformUUID", code: "no-id", attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"prints_a_uuid_of_zeros", false, []error{nil, nil}, `"IOPlatformUUID" = "00000000-0000-0000-0000-000000000000"`,
			machineIDRead{reason: "IOPlatformUUID is not a valid machine id", code: "no-id", attempt: 2}, []time.Duration{2 * time.Second, 5 * time.Second}},
		{"late_read_is_one_run_with_5s", true, []error{nil}, ioregOutput, machineIDRead{id: id, attempt: 1}, []time.Duration{5 * time.Second}},
		{"late_read_is_not_run_again", true, []error{timedOut(5 * time.Second)}, ioregOutput,
			machineIDRead{reason: "ioreg: no answer within 5s", code: "timeout", attempt: 1}, []time.Duration{5 * time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			timeouts := stubMachineIDCommand(t, tc.answers, tc.output)
			if got := readOSMachineIDFor("darwin", tc.late); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(*timeouts, tc.wantWaited) {
				t.Fatalf("ioreg deadlines = %v, want %v", *timeouts, tc.wantWaited)
			}
		})
	}
}

// Linux reads its two files once per read, in New and again late, and says
// whether no file could be read or one was read and held no id.
func TestLinuxMachineIDFilesAndReasons(t *testing.T) {
	missing := func(path string) error { return &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist} }
	for _, tc := range []struct {
		name      string
		files     map[string]string
		want      machineIDRead
		wantPaths []string
	}{
		{"etc", map[string]string{linuxMachineIDPath: testMachineID + "\n"}, machineIDRead{id: testMachineID, attempt: 1}, []string{linuxMachineIDPath}},
		{"dbus", map[string]string{linuxDbusMachineIDPath: strings.ToUpper(testMachineID) + "\n"}, machineIDRead{id: testMachineID, attempt: 1}, []string{linuxMachineIDPath, linuxDbusMachineIDPath}},
		{"neither", nil,
			machineIDRead{reason: missing(linuxMachineIDPath).Error() + "; " + missing(linuxDbusMachineIDPath).Error(), code: "no-file", attempt: 1},
			[]string{linuxMachineIDPath, linuxDbusMachineIDPath}},
		{"empty_file", map[string]string{linuxMachineIDPath: "\n"},
			machineIDRead{reason: linuxMachineIDPath + " is not a valid machine id; " + missing(linuxDbusMachineIDPath).Error(), code: "bad-file", attempt: 1},
			[]string{linuxMachineIDPath, linuxDbusMachineIDPath}},
		{"uninitialized", map[string]string{linuxMachineIDPath: "uninitialized\n", linuxDbusMachineIDPath: "0000\n"},
			machineIDRead{reason: linuxMachineIDPath + " is not a valid machine id; " + linuxDbusMachineIDPath + " is not a valid machine id", code: "bad-file", attempt: 1},
			[]string{linuxMachineIDPath, linuxDbusMachineIDPath}},
	} {
		for _, late := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				var paths []string
				previous := machineIDFile
				machineIDFile = func(path string) ([]byte, error) {
					paths = append(paths, path)
					if text, ok := tc.files[path]; ok {
						return []byte(text), nil
					}
					return nil, missing(path)
				}
				defer func() { machineIDFile = previous }()
				if got := readOSMachineIDFor("linux", late); got != tc.want {
					t.Fatalf("late %v: got %+v, want %+v", late, got, tc.want)
				}
				if !reflect.DeepEqual(paths, tc.wantPaths) {
					t.Fatalf("late %v: read %v, want %v", late, paths, tc.wantPaths)
				}
			})
		}
	}
}

// Windows reads the registry value once per read; an unknown OS has no
// source; a panic while reading is a failed read, never a crash.
func TestWindowsAndOtherMachineIDReasons(t *testing.T) {
	stubGUID := func(t *testing.T, value string, err error) *int {
		calls := 0
		previous := windowsMachineGUID
		windowsMachineGUID = func() (string, error) {
			calls++
			return value, err
		}
		t.Cleanup(func() { windowsMachineGUID = previous })
		return &calls
	}
	for _, late := range []bool{false, true} {
		t.Run("registry_value", func(t *testing.T) {
			calls := stubGUID(t, "6F2C3C4E-9A7B-4B1E-8F7E-2D3C4B5A6F70", nil)
			want := machineIDRead{id: "6f2c3c4e-9a7b-4b1e-8f7e-2d3c4b5a6f70", attempt: 1}
			if got := readOSMachineIDFor("windows", late); got != want || *calls != 1 {
				t.Fatalf("late %v: got %+v after %d reads, want %+v after 1", late, got, *calls, want)
			}
		})
		t.Run("registry_error", func(t *testing.T) {
			calls := stubGUID(t, "", errors.New("Access is denied."))
			want := machineIDRead{reason: "MachineGuid: Access is denied.", code: "registry", attempt: 1}
			if got := readOSMachineIDFor("windows", late); got != want || *calls != 1 {
				t.Fatalf("late %v: got %+v after %d reads, want %+v after 1", late, got, *calls, want)
			}
		})
		t.Run("registry_value_is_no_id", func(t *testing.T) {
			stubGUID(t, "00000000-0000-0000-0000-000000000000", nil)
			want := machineIDRead{reason: "MachineGuid is not a valid machine id", code: "no-id", attempt: 1}
			if got := readOSMachineIDFor("windows", late); got != want {
				t.Fatalf("late %v: got %+v, want %+v", late, got, want)
			}
		})
		t.Run("no_source", func(t *testing.T) {
			want := machineIDRead{reason: "no machine id source on plan9", code: "no-source", attempt: 1}
			if got := readOSMachineIDFor("plan9", late); got != want {
				t.Fatalf("late %v: got %+v, want %+v", late, got, want)
			}
		})
		t.Run("panic", func(t *testing.T) {
			previous := windowsMachineGUID
			windowsMachineGUID = func() (string, error) { panic("boom") }
			defer func() { windowsMachineGUID = previous }()
			want := machineIDRead{reason: "panic: boom", code: "error", attempt: 1}
			if got := readOSMachineIDFor("windows", late); got != want {
				t.Fatalf("late %v: got %+v, want %+v", late, got, want)
			}
		})
	}
}

// A real command that cannot start, exits with an error or does not answer
// gets the right reason word.
func TestMachineIDCommandFailureCodes(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skipf("no path to the test binary: %v", err)
	}
	if _, err := runMachineIDCommand(5*time.Second, self+".does-not-exist"); machineIDCommandFailureCode(err) != "not-started" {
		t.Fatalf("a missing program: %v is %q, want not-started", err, machineIDCommandFailureCode(err))
	}
	// The test binary with a flag it does not know exits with status 2.
	if _, err := runMachineIDCommand(30*time.Second, self, "-authforge-no-such-flag"); machineIDCommandFailureCode(err) != "failed" {
		t.Fatalf("an error exit: %v is %q, want failed", err, machineIDCommandFailureCode(err))
	}
	// The test binary asked to sleep, with a deadline it cannot meet.
	t.Setenv("AUTHFORGE_TEST_SLEEP", "1")
	if _, err := runMachineIDCommand(200*time.Millisecond, self, "-test.run=^TestHelperSleep$"); machineIDCommandFailureCode(err) != "timeout" {
		t.Fatalf("no answer in time: %v is %q, want timeout", err, machineIDCommandFailureCode(err))
	}
}

// Not a test: the child process of TestMachineIDCommandFailureCodes.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("AUTHFORGE_TEST_SLEEP") != "1" {
		t.Skip("helper for TestMachineIDCommandFailureCodes")
	}
	time.Sleep(30 * time.Second)
}

// On Windows the registry API must read the same MachineGuid reg.exe shows.
func TestWindowsMachineGUIDMatchesRegExe(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	read := readOSMachineID(false)
	if read.id == "" {
		t.Fatalf("no machine id: %s", read.reason)
	}
	if late := readOSMachineID(true); late != read {
		t.Fatalf("the late read gave %+v, the first %+v", late, read)
	}
	regExe := os.Getenv("SystemRoot") + `\System32\reg.exe`
	output, err := exec.Command(regExe, "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid", "/reg:64").Output()
	if err != nil {
		t.Skipf("reg.exe unavailable: %v", err)
	}
	raw, ok := parseRegQueryMachineGUID(string(output))
	if !ok {
		t.Fatalf("MachineGuid not in reg.exe output %q", output)
	}
	if want, _ := normalizeMachineID(raw); read.id != want {
		t.Fatalf("registry API read %q, reg.exe shows %q", read.id, want)
	}
}

func TestLinuxMachineIDIsRead(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	data, err := os.ReadFile(linuxMachineIDPath)
	if err != nil {
		t.Skipf("no %s here: %v", linuxMachineIDPath, err)
	}
	want, ok := normalizeMachineID(string(data))
	if !ok {
		t.Skipf("%s is not a valid machine id here", linuxMachineIDPath)
	}
	for _, late := range []bool{false, true} {
		if read := readOSMachineID(late); read.id != want {
			t.Fatalf("late %v: read %+v, want %q", late, read, want)
		}
	}
}

// What this machine gives, for the container runs: a fresh client's HWID
// source and the report it would send. Shown with -v.
func TestHwidOnThisMachine(t *testing.T) {
	client, stderr := newClientForHWID(t, "")
	afterNew := stderr.String()
	fields, _ := json.Marshal(client.hwidState.reportFields())
	t.Logf("source=%s report=%s warningInNew=%q warningAtFirstUse=%q", client.HwidSource(), fields, afterNew, stderr.String())
	if afterNew != "" {
		t.Fatalf("New wrote %q", afterNew)
	}
	second, _ := newClientForHWID(t, "")
	if second.HWID() != client.HWID() || second.HwidSource() != client.HwidSource() {
		t.Fatalf("two clients in one process differ: %s (%s) vs %s (%s)", client.HWID(), client.HwidSource(), second.HWID(), second.HwidSource())
	}
	switch client.HwidSource() {
	case HwidSourceMachineID:
		if stderr.String() != "" {
			t.Fatalf("a machine id with a warning: %q", stderr.String())
		}
	case HwidSourceLegacy:
		if strings.Count(stderr.String(), "\n") != 1 || !strings.HasPrefix(stderr.String(), "AuthForge: could not read the OS machine id (") {
			t.Fatalf("the fallback warning: %q", stderr.String())
		}
	default:
		t.Fatalf("source %q", client.HwidSource())
	}
}

// stubHostname replaces the host name of the legacy fingerprint.
func stubHostname(t *testing.T, name string, err error) {
	t.Helper()
	previous := legacyHostname
	legacyHostname = func() (string, error) { return name, err }
	t.Cleanup(func() { legacyHostname = previous })
}

// How the inputs of the legacy fingerprint are read, as 3.2.0 read them:
// the host name exactly as the OS gives it, the address of the first
// interface that has one (whatever its state and its flags) in Go's text
// form, the fixed words when a read fails, and the material
// host|os|arch|mac. A change to any of these gives every machine on the
// fallback another HWID.
func TestLegacyFingerprintInputsAreReadAsIn320(t *testing.T) {
	osWord, ok := map[string]string{"windows": "windows", "linux": "linux", "darwin": "darwin"}[runtime.GOOS]
	if !ok {
		t.Skipf("no pinned word for GOOS %q", runtime.GOOS)
	}
	archWord, ok := map[string]string{"amd64": "amd64", "arm64": "arm64", "386": "386"}[runtime.GOARCH]
	if !ok {
		t.Skipf("no pinned word for GOARCH %q", runtime.GOARCH)
	}
	loopback := net.Interface{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	// Not up, and listed before the interface that is: it is still the one taken.
	down := net.Interface{Index: 2, Name: "wlan0", HardwareAddr: net.HardwareAddr{0xAA, 0xBB, 0xCC, 0x0D, 0x0E, 0x0F}}
	up := net.Interface{Index: 3, Name: "eth0", Flags: net.FlagUp | net.FlagBroadcast | net.FlagRunning, HardwareAddr: net.HardwareAddr{0x02, 0x42, 0xAC, 0x11, 0x00, 0x02}}
	loopbackWithAddress := net.Interface{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback, HardwareAddr: net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01}}
	eui64 := net.Interface{Index: 4, Name: "ib0", Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x02, 0x00, 0x5E, 0x10, 0x00, 0x00, 0x00, 0x01}}
	zeros := net.Interface{Index: 5, Name: "dummy0", Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 0}}

	for _, tc := range []struct {
		name          string
		hostname      string
		hostnameErr   error
		interfaces    []net.Interface
		interfacesErr error
		host          string // the host part of the material
		mac           string // the mac part of the material
		address       string
	}{
		{"host_name_as_the_OS_gives_it", "Build-Host.Example", nil, []net.Interface{up}, nil, "Build-Host.Example", "02:42:ac:11:00:02", "found"},
		{"host_name_is_not_trimmed_or_folded", " DESKTOP-ÄB1 ", nil, []net.Interface{up}, nil, " DESKTOP-ÄB1 ", "02:42:ac:11:00:02", "found"},
		{"host_name_unreadable", "ignored", errors.New("no host name"), []net.Interface{up}, nil, "hostname-unavailable", "02:42:ac:11:00:02", "found"},
		{"host_name_empty", "", nil, []net.Interface{up}, nil, "hostname-unavailable", "02:42:ac:11:00:02", "found"},
		{"first_interface_with_an_address_in_the_listed_order", "h", nil, []net.Interface{loopback, down, up}, nil, "h", "aa:bb:cc:0d:0e:0f", "found"},
		{"listed_order_not_index_or_name", "h", nil, []net.Interface{up, down}, nil, "h", "02:42:ac:11:00:02", "found"},
		{"a_loopback_that_has_an_address_is_taken", "h", nil, []net.Interface{loopbackWithAddress, up}, nil, "h", "00:00:5e:00:53:01", "found"},
		{"an_address_of_eight_octets", "h", nil, []net.Interface{eui64, up}, nil, "h", "02:00:5e:10:00:00:00:01", "found"},
		{"an_address_of_zeros_is_taken_as_it_is", "h", nil, []net.Interface{loopback, zeros, up}, nil, "h", "00:00:00:00:00:00", "none"},
		{"no_interface_has_an_address", "h", nil, []net.Interface{loopback}, nil, "h", "mac-unavailable", "none"},
		{"interfaces_unreadable", "h", nil, []net.Interface{up}, errors.New("no netlink"), "h", "mac-unavailable", "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubHostname(t, tc.hostname, tc.hostnameErr)
			stubInterfaces(t, tc.interfaces, tc.interfacesErr)
			material := tc.host + "|" + osWord + "|" + archWord + "|" + tc.mac
			sum := sha256.Sum256([]byte(material))
			want := hex.EncodeToString(sum[:])
			fingerprint, address := legacyFingerprintWithAddress()
			if fingerprint != want || address != tc.address {
				t.Fatalf("got (%s, %s), want (%s, %s) for the material %q", fingerprint, address, want, tc.address, material)
			}

			// And through a client: the HWID is the hash of "legacy:" and
			// that fingerprint, with the app id, as hwid_vectors.json pins it.
			stubMachineIDReads(t, readFailed("no machine id source on plan9", hwidReasonNoSource), readFailed("no machine id source on plan9", hwidReasonNoSource))
			client, _ := newClientForHWID(t, "")
			if got := client.HWID(); got != hwidFromMachineID("hwid-app", "legacy:"+want) {
				t.Fatalf("HWID = %s, want the one of the material %q", got, material)
			}
		})
	}
}

// Known answers, computed outside this package (sha256 of the material, as
// lower-case hex), so that the hash and its text form are pinned too.
func TestLegacyFingerprintKnownAnswer(t *testing.T) {
	want, ok := map[string]string{
		// pinned-host|linux|amd64|02:42:ac:11:00:02
		"linux/amd64": "8e7a26f4d51192345860e7f473c29e27a731f40e78977a74856c32b6b3e52368",
		// pinned-host|windows|amd64|02:42:ac:11:00:02
		"windows/amd64": "2b361eae0dbd788e120abbc0fc57b39f3eeb58c51950af4da9e3383ef558e2b6",
		// pinned-host|darwin|arm64|02:42:ac:11:00:02
		"darwin/arm64": "a7fee185e4aadfc51ba0d6bfccc0afb703e6bcb4ecf07c08119a9b361d096f6a",
	}[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		t.Skipf("no known answer for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	stubHostname(t, "pinned-host", nil)
	stubInterfaces(t, []net.Interface{testInterface}, nil)
	if got := legacyFingerprint(); got != want {
		t.Fatalf("legacyFingerprint = %s, want %s", got, want)
	}
}

// hwidAskingWriter is a stderr whose owner adds the device ID to each line:
// every write asks the client for its HWID and its source.
type hwidAskingWriter struct {
	mu     sync.Mutex
	client *Client
	lines  []string
	seen   []string
}

func (w *hwidAskingWriter) Write(p []byte) (int, error) {
	seen := w.client.HwidSource() + "|" + w.client.HWID()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, string(p))
	w.seen = append(w.seen, seen)
	return len(p), nil
}

// The fallback warning is written after the HWID is settled, never while it
// is being settled: a writer that asks the client for its HWID gets the
// settled value. Written inside the settling, this test hangs on the once
// and fails by its deadline.
func TestFallbackWarningIsWrittenAfterTheHwidIsSettled(t *testing.T) {
	stubMachineIDReads(t, readFailed("ioreg: no answer within 5s", hwidReasonTimeout), readFailed("ioreg: no answer within 5s", hwidReasonTimeout))
	stubInterfaces(t, []net.Interface{testInterface}, nil)
	writer := &hwidAskingWriter{}
	previous := defaultStderr
	defaultStderr = writer
	client, err := New(Config{AppID: "hwid-app", AppSecret: "secret", PublicKey: loadVectors(t).PublicKey})
	defaultStderr = previous
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	writer.client = client

	for _, use := range []func() string{
		client.HWID,
		client.HwidSource,
		func() string { return client.CreateActivationRequest(ActivationRequestOptions{}) },
	} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			use()
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("a call that needs the HWID did not return: the warning is written while the HWID is being settled")
		}
	}

	legacy := hwidFromMachineID("hwid-app", legacyMachineIDPrefix+legacyFingerprint())
	writer.mu.Lock()
	defer writer.mu.Unlock()
	if len(writer.lines) != 1 || writer.lines[0] != fallbackWarningFor("ioreg: no answer within 5s") {
		t.Fatalf("stderr received %q, want the one warning", writer.lines)
	}
	if want := "legacy|" + legacy; writer.seen[0] != want {
		t.Fatalf("the writer saw %q, want the settled %q", writer.seen[0], want)
	}
}

// A Client that New did not build has no HWID and no source, as in 3.2.0;
// asking for them must not panic.
func TestZeroValueClientHasNoHWID(t *testing.T) {
	var zero Client
	if got := zero.HWID(); got != "" {
		t.Fatalf("HWID of a zero-value Client = %q, want \"\"", got)
	}
	if got := zero.HwidSource(); got != "" {
		t.Fatalf("HwidSource of a zero-value Client = %q, want \"\"", got)
	}
	pointer := &Client{}
	if pointer.HWID() != "" || pointer.HwidSource() != "" {
		t.Fatalf("a &Client{} has HWID %q and source %q", pointer.HWID(), pointer.HwidSource())
	}
	if fields := pointer.hwidState.reportFields(); fields != nil {
		t.Fatalf("a zero-value Client reports %v", fields)
	}
}

// With nothing replaced: the fingerprint is built from this machine's own
// host name (os.Hostname) and interfaces (net.Interfaces).
func TestLegacyFingerprintReadsThisMachine(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "hostname-unavailable"
	}
	mac := "mac-unavailable"
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			if len(iface.HardwareAddr) > 0 {
				mac = iface.HardwareAddr.String()
				break
			}
		}
	}
	sum := sha256.Sum256([]byte(hostname + "|" + runtime.GOOS + "|" + runtime.GOARCH + "|" + mac))
	if got, want := legacyFingerprint(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("legacyFingerprint = %s, want %s (host name %q, address %q)", got, want, hostname, mac)
	}
}
