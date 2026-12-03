package authforge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Where a client's HWID came from, as Client.HwidSource reports it.
const (
	// HwidSourceMachineID: derived from the OS machine id (HWID v2).
	HwidSourceMachineID = "machine-id"
	// HwidSourceLegacy: no OS machine id was readable, so the HWID is
	// derived from the pre-2.0 fingerprint (hostname, OS, CPU architecture
	// and the first MAC address). New printed a warning saying why.
	HwidSourceLegacy = "legacy"
	// HwidSourceOverride: Config.HWIDOverride.
	HwidSourceOverride = "override"
)

// HWID v2: sha256("authforge-hwid-v2|" + appID + "|" + machineID), where machineID is
// the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
// Every AuthForge SDK derives the same value; conformance is pinned by hwid_vectors.json.
const (
	hwidV2Prefix            = "authforge-hwid-v2|"
	machineIDCommandTimeout = 2 * time.Second
	// A busy Mac can be slow to answer ioreg: the second try waits longer.
	macOSIoregRetryTimeout = 5 * time.Second
	legacyMachineIDPrefix  = "legacy:"
	linuxMachineIDPath     = "/etc/machine-id"
	linuxDbusMachineIDPath = "/var/lib/dbus/machine-id"
	macOSIoregPath         = "/usr/sbin/ioreg"
	// Read from the 64-bit registry view, also by 32-bit builds.
	windowsCryptographyRegKey = `SOFTWARE\Microsoft\Cryptography`
)

var ioregPlatformUUIDPattern = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// machineIDReader reads the OS machine id; only tests replace it.
var machineIDReader = readOSMachineID

// resolveHWID returns the HWID v2 for appID and its source: derived from the
// OS machine id, or from the legacy fingerprint when no valid OS machine id
// can be read, in which case it writes one warning line to stderr naming
// the reason. Never panics.
func resolveHWID(appID string, stderr io.Writer) (hwid string, source string) {
	machineID, reason := machineIDReader()
	if machineID != "" {
		return hwidFromMachineID(appID, machineID), HwidSourceMachineID
	}
	fmt.Fprintf(stderr, "AuthForge: could not read the OS machine id (%s); using the legacy fingerprint as the HWID\n", reason)
	return hwidFromMachineID(appID, legacyMachineIDPrefix+legacyFingerprint()), HwidSourceLegacy
}

// hwidFromMachineID hashes an already-normalized machine id (or a "legacy:" id).
func hwidFromMachineID(appID, machineID string) string {
	sum := sha256.Sum256([]byte(hwidV2Prefix + appID + "|" + machineID))
	return hex.EncodeToString(sum[:])
}

// normalizeMachineID trims ASCII whitespace and lowercases raw; ok is false when
// the result is not a usable machine id.
func normalizeMachineID(raw string) (string, bool) {
	value := strings.ToLower(strings.Trim(raw, " \t\r\n"))
	if len(value) < 8 || len(value) > 128 {
		return "", false
	}
	significant := false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c == '-':
		default:
			return "", false
		}
		if c != '0' && c != '-' {
			significant = true
		}
	}
	if !significant {
		return "", false
	}
	return value, true
}

// parseIoregPlatformUUID extracts IOPlatformUUID from
// `ioreg -rd1 -c IOPlatformExpertDevice` output.
func parseIoregPlatformUUID(output string) (string, bool) {
	match := ioregPlatformUUIDPattern.FindStringSubmatch(output)
	if match == nil {
		return "", false
	}
	return match[1], true
}

// parseRegQueryMachineGUID extracts MachineGuid from
// `reg.exe query ... /v MachineGuid` output. The SDK reads the registry
// directly now; the parser stays pinned by the shared hwid_vectors.json.
func parseRegQueryMachineGUID(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		tokens := strings.FieldsFunc(line, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		if len(tokens) >= 3 && strings.EqualFold(tokens[0], "MachineGuid") && tokens[1] == "REG_SZ" {
			return tokens[2], true
		}
	}
	return "", false
}

// machineIDCommand runs a command that prints the machine id; only tests
// replace it.
var machineIDCommand = runMachineIDCommand

func runMachineIDCommand(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("no answer within %s", timeout)
		}
		return "", err
	}
	return string(output), nil
}

// readOSMachineID returns the normalized OS machine id, or "" and the reason
// none is readable.
func readOSMachineID() (string, string) {
	return readOSMachineIDFor(runtime.GOOS)
}

func readOSMachineIDFor(goos string) (machineID string, reason string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			machineID, reason = "", fmt.Sprintf("panic: %v", recovered)
		}
	}()

	switch goos {
	case "darwin":
		machineID, reason = readIoregPlatformUUID(machineIDCommandTimeout)
		if machineID == "" {
			machineID, reason = readIoregPlatformUUID(macOSIoregRetryTimeout)
		}
		return machineID, reason
	case "linux":
		var problems []string
		for _, path := range []string{linuxMachineIDPath, linuxDbusMachineIDPath} {
			data, err := os.ReadFile(path)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			if id, ok := normalizeMachineID(string(data)); ok {
				return id, ""
			}
			problems = append(problems, path+" is not a valid machine id")
		}
		return "", strings.Join(problems, "; ")
	case "windows":
		raw, err := readWindowsMachineGUID()
		if err != nil {
			return "", "MachineGuid: " + err.Error()
		}
		if id, ok := normalizeMachineID(raw); ok {
			return id, ""
		}
		return "", "MachineGuid is not a valid machine id"
	default:
		return "", "no machine id source on " + goos
	}
}

// readIoregPlatformUUID asks ioreg for IOPlatformUUID, waiting at most timeout.
func readIoregPlatformUUID(timeout time.Duration) (string, string) {
	output, err := machineIDCommand(timeout, macOSIoregPath, "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return "", "ioreg: " + err.Error()
	}
	raw, ok := parseIoregPlatformUUID(output)
	if !ok {
		return "", "ioreg printed no IOPlatformUUID"
	}
	id, ok := normalizeMachineID(raw)
	if !ok {
		return "", "IOPlatformUUID is not a valid machine id"
	}
	return id, ""
}

// legacyFingerprint is the pre-2.0 HWID, kept unchanged only as the fallback when
// no OS machine id is readable.
func legacyFingerprint() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "hostname-unavailable"
	}

	macAddress := "mac-unavailable"
	interfaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range interfaces {
			if len(iface.HardwareAddr) == 0 {
				continue
			}
			macAddress = iface.HardwareAddr.String()
			break
		}
	}

	material := hostname + "|" + runtime.GOOS + "|" + runtime.GOARCH + "|" + macAddress
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}
