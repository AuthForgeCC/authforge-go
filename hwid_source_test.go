package authforge

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func newClientForHWID(t *testing.T, override string) (*Client, string) {
	t.Helper()
	var stderr bytes.Buffer
	previous := defaultStderr
	defaultStderr = &stderr
	defer func() { defaultStderr = previous }()
	client, err := New(Config{AppID: "hwid-app", AppSecret: "secret", PublicKey: loadVectors(t).PublicKey, HWIDOverride: override})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return client, stderr.String()
}

func stubMachineID(t *testing.T, id, reason string) {
	t.Helper()
	previous := machineIDReader
	machineIDReader = func() (string, string) { return id, reason }
	t.Cleanup(func() { machineIDReader = previous })
}

func TestHwidSource(t *testing.T) {
	t.Run("override", func(t *testing.T) {
		stubMachineID(t, "", "should not be read")
		client, stderr := newClientForHWID(t, "  tg:123456 ")
		if client.HwidSource() != HwidSourceOverride || client.HWID() != "tg:123456" || stderr != "" {
			t.Fatalf("source %q, HWID %q, stderr %q", client.HwidSource(), client.HWID(), stderr)
		}
	})

	t.Run("machine_id", func(t *testing.T) {
		stubMachineID(t, "0123456789abcdef0123456789abcdef", "")
		client, stderr := newClientForHWID(t, "")
		if client.HwidSource() != HwidSourceMachineID || stderr != "" {
			t.Fatalf("source %q, stderr %q", client.HwidSource(), stderr)
		}
		if want := hwidFromMachineID("hwid-app", "0123456789abcdef0123456789abcdef"); client.HWID() != want {
			t.Fatalf("HWID = %s, want %s", client.HWID(), want)
		}
	})

	t.Run("legacy_fallback_warns_once", func(t *testing.T) {
		stubMachineID(t, "", "ioreg: no answer within 5s")
		client, stderr := newClientForHWID(t, "")
		if client.HwidSource() != HwidSourceLegacy {
			t.Fatalf("source = %q, want legacy", client.HwidSource())
		}
		want := "AuthForge: could not read the OS machine id (ioreg: no answer within 5s); using the legacy fingerprint as the HWID\n"
		if stderr != want {
			t.Fatalf("stderr = %q, want %q", stderr, want)
		}
		if legacy := hwidFromMachineID("hwid-app", legacyMachineIDPrefix+legacyFingerprint()); client.HWID() != legacy {
			t.Fatalf("HWID = %s, want the legacy one %s", client.HWID(), legacy)
		}
	})

	if HwidSourceMachineID != "machine-id" || HwidSourceLegacy != "legacy" || HwidSourceOverride != "override" {
		t.Fatal("the HWID source strings are shared by every SDK and must not change")
	}
}

// macOS asks ioreg once more, waiting up to 5s, before giving up.
func TestIoregIsRetriedOnceWithLongerDeadline(t *testing.T) {
	const output = `+-o J314sAP  <class IOPlatformExpertDevice>
    "IOPlatformUUID" = "ABCDEF01-2345-6789-ABCD-EF0123456789"
`
	cases := []struct {
		name       string
		answers    []error
		wantID     string
		wantReason string
	}{
		{"first_try", []error{nil}, "abcdef01-2345-6789-abcd-ef0123456789", ""},
		{"second_try", []error{errors.New("no answer within 2s"), nil}, "abcdef01-2345-6789-abcd-ef0123456789", ""},
		{"both_fail", []error{errors.New("no answer within 2s"), errors.New("no answer within 5s")}, "", "ioreg: no answer within 5s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var timeouts []time.Duration
			previous := machineIDCommand
			machineIDCommand = func(timeout time.Duration, name string, args ...string) (string, error) {
				if name != macOSIoregPath || !reflect.DeepEqual(args, []string{"-rd1", "-c", "IOPlatformExpertDevice"}) {
					t.Fatalf("ran %s %v", name, args)
				}
				err := tc.answers[len(timeouts)]
				timeouts = append(timeouts, timeout)
				if err != nil {
					return "", err
				}
				return output, nil
			}
			defer func() { machineIDCommand = previous }()

			id, reason := readOSMachineIDFor("darwin")
			if id != tc.wantID || reason != tc.wantReason {
				t.Fatalf("got (%q, %q), want (%q, %q)", id, reason, tc.wantID, tc.wantReason)
			}
			want := []time.Duration{2 * time.Second, 5 * time.Second}[:len(tc.answers)]
			if !reflect.DeepEqual(timeouts, want) {
				t.Fatalf("ioreg deadlines = %v, want %v", timeouts, want)
			}
		})
	}
}

// On Windows the registry API must read the same MachineGuid reg.exe shows.
func TestWindowsMachineGUIDMatchesRegExe(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	id, reason := readOSMachineID()
	if id == "" {
		t.Fatalf("no machine id: %s", reason)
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
	if want, _ := normalizeMachineID(raw); id != want {
		t.Fatalf("registry API read %q, reg.exe shows %q", id, want)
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
	if id, reason := readOSMachineID(); id != want {
		t.Fatalf("read (%q, %q), want %q", id, reason, want)
	}
}
