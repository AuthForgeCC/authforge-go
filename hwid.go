package authforge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// HWID v2: sha256("authforge-hwid-v2|" + appID + "|" + machineID), where machineID is
// the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
// Every AuthForge SDK derives the same value; conformance is pinned by hwid_vectors.json.
const (
	hwidV2Prefix              = "authforge-hwid-v2|"
	machineIDCommandTimeout   = 2 * time.Second
	legacyMachineIDPrefix     = "legacy:"
	linuxMachineIDPath        = "/etc/machine-id"
	linuxDbusMachineIDPath    = "/var/lib/dbus/machine-id"
	macOSIoregPath            = "/usr/sbin/ioreg"
	windowsCryptographyRegKey = `HKLM\SOFTWARE\Microsoft\Cryptography`
)

var ioregPlatformUUIDPattern = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)

// generateHWID returns the HWID v2 for appID: derived from the OS machine id, or
// from the legacy fingerprint when no valid OS machine id can be read. Never panics.
func generateHWID(appID string) string {
	machineID := readOSMachineID()
	if machineID == "" {
		machineID = legacyMachineIDPrefix + legacyFingerprint()
	}
	return hwidFromMachineID(appID, machineID)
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
// `reg.exe query ... /v MachineGuid` output.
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

func runMachineIDCommand(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), machineIDCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideCommandWindow(cmd)
	output, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(output)
}

// readOSMachineID returns the normalized OS machine id, or "" when none is readable.
func readOSMachineID() (machineID string) {
	defer func() {
		if recover() != nil {
			machineID = ""
		}
	}()

	switch runtime.GOOS {
	case "darwin":
		if raw, ok := parseIoregPlatformUUID(runMachineIDCommand(macOSIoregPath, "-rd1", "-c", "IOPlatformExpertDevice")); ok {
			if id, ok := normalizeMachineID(raw); ok {
				return id
			}
		}
	case "linux":
		for _, path := range []string{linuxMachineIDPath, linuxDbusMachineIDPath} {
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			if id, ok := normalizeMachineID(string(data)); ok {
				return id
			}
		}
	case "windows":
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = `C:\Windows`
		}
		regExe := filepath.Join(systemRoot, "System32", "reg.exe")
		output := runMachineIDCommand(regExe, "query", windowsCryptographyRegKey, "/v", "MachineGuid", "/reg:64")
		if raw, ok := parseRegQueryMachineGUID(output); ok {
			if id, ok := normalizeMachineID(raw); ok {
				return id
			}
		}
	}
	return ""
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
