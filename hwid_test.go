package authforge

import (
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"testing"
)

type hwidVectorFile struct {
	Version int    `json:"version"`
	Prefix  string `json:"prefix"`
	HWID    []struct {
		Name      string `json:"name"`
		AppID     string `json:"appId"`
		MachineID string `json:"machineId"`
		HWID      string `json:"hwid"`
	} `json:"hwid"`
	Normalize []hwidParserVector `json:"normalize"`
	Ioreg     []hwidParserVector `json:"ioreg"`
	RegQuery  []hwidParserVector `json:"regQuery"`
}

type hwidParserVector struct {
	Name   string  `json:"name"`
	Input  string  `json:"-"`
	Expect *string `json:"expect"`
}

func (v *hwidParserVector) UnmarshalJSON(data []byte) error {
	var raw struct {
		Name   string  `json:"name"`
		Raw    string  `json:"raw"`
		Output string  `json:"output"`
		Expect *string `json:"expect"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	v.Name, v.Expect = raw.Name, raw.Expect
	v.Input = raw.Raw + raw.Output
	return nil
}

func loadHWIDVectors(t *testing.T) hwidVectorFile {
	t.Helper()
	data, err := os.ReadFile("hwid_vectors.json")
	if err != nil {
		t.Fatalf("read hwid_vectors.json: %v", err)
	}
	var vectors hwidVectorFile
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parse hwid_vectors.json: %v", err)
	}
	if vectors.Version != 3 || vectors.Prefix != hwidV2Prefix {
		t.Fatalf("unexpected vectors header: version=%d prefix=%q", vectors.Version, vectors.Prefix)
	}
	if len(vectors.HWID) == 0 || len(vectors.Normalize) == 0 || len(vectors.Ioreg) == 0 || len(vectors.RegQuery) == 0 {
		t.Fatal("hwid_vectors.json has an empty vector array")
	}
	return vectors
}

func checkParserVectors(t *testing.T, cases []hwidParserVector, fn func(string) (string, bool)) {
	t.Helper()
	for _, c := range cases {
		got, ok := fn(c.Input)
		if c.Expect == nil {
			if ok {
				t.Errorf("%s: got %q, want no match", c.Name, got)
			}
			continue
		}
		if !ok || got != *c.Expect {
			t.Errorf("%s: got (%q, %v), want %q", c.Name, got, ok, *c.Expect)
		}
	}
}

func TestHWIDVectors(t *testing.T) {
	vectors := loadHWIDVectors(t)

	t.Run("hwid", func(t *testing.T) {
		for _, c := range vectors.HWID {
			if got := hwidFromMachineID(c.AppID, c.MachineID); got != c.HWID {
				t.Errorf("%s: got %s, want %s", c.Name, got, c.HWID)
			}
		}
	})
	t.Run("normalize", func(t *testing.T) { checkParserVectors(t, vectors.Normalize, normalizeMachineID) })
	t.Run("ioreg", func(t *testing.T) { checkParserVectors(t, vectors.Ioreg, parseIoregPlatformUUID) })
	t.Run("regQuery", func(t *testing.T) { checkParserVectors(t, vectors.RegQuery, parseRegQueryMachineGUID) })
}

// Reinstall safety (P1-23): a reinstalled app constructs a fresh client,
// possibly started from another working directory. It must send the same HWID,
// or the reinstall takes a second seat. No test in this package runs in
// parallel, so changing the working directory for one client is safe.
func TestHWIDReinstallGivesTheSameHWID(t *testing.T) {
	const appID = "reinstall-app"
	newClient := func() *Client {
		client, err := New(Config{AppID: appID, AppSecret: "secret", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return client
	}
	first, second := newClient(), newClient()
	if first.HWID() != second.HWID() || first.HwidSource() != second.HwidSource() {
		t.Fatalf("two fresh clients differ: %s (%s) vs %s (%s)", first.HWID(), first.HwidSource(), second.HWID(), second.HwidSource())
	}

	original, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	elsewhere := t.TempDir()
	if err := os.Chdir(elsewhere); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	defer func() {
		if err := os.Chdir(original); err != nil {
			t.Fatalf("restoring the working directory: %v", err)
		}
	}()
	third := newClient()
	if third.HWID() != first.HWID() || third.HwidSource() != first.HwidSource() {
		t.Fatalf("another working directory changed the HWID: %s (%s) vs %s (%s)", third.HWID(), third.HwidSource(), first.HWID(), first.HwidSource())
	}
}

func TestHWIDLiveMacOS(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("live HWID check only runs on macOS")
	}
	const appID = "live-hwid-app"
	newClient := func() *Client {
		client, err := New(Config{AppID: appID, AppSecret: "secret", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		return client
	}
	first, second := newClient().HWID(), newClient().HWID()
	if first != second {
		t.Fatalf("HWID not stable: %s vs %s", first, second)
	}

	output, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		t.Fatalf("ioreg: %v", err)
	}
	raw, ok := parseIoregPlatformUUID(string(output))
	if !ok {
		t.Fatal("IOPlatformUUID not found in ioreg output")
	}
	machineID, ok := normalizeMachineID(raw)
	if !ok {
		t.Fatalf("IOPlatformUUID %q is not a valid machine id", raw)
	}
	if want := hwidFromMachineID(appID, machineID); first != want {
		t.Fatalf("HWID = %s, want %s", first, want)
	}
}
