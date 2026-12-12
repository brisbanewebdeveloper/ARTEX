package ghidra

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

func TestComposeOverlayIsQuarantined(t *testing.T) {
	cmd := exec.Command("docker", "compose", "--env-file", os.DevNull, "--profile", "*", "-f", "../docker-compose.yml",
		"-f", "../docker-compose.ghidra.yml", "config", "--format", "json")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	data, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Services map[string]map[string]any }
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	service := cfg.Services["ghidra"]
	if service["network_mode"] != "none" || service["scale"] != float64(0) ||
		service["read_only"] != true || service["volumes"] != nil || service["ports"] != nil ||
		service["build"] != nil || service["pull_policy"] != "never" {
		t.Fatal("sidecar quarantine changed")
	}
}
