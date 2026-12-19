package ghidra

import (
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestComposeOverlayIsHeldAndDisconnected(t *testing.T) {
	const overlay = "../docker-compose.ghidra.yml"
	raw, err := os.ReadFile(overlay)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		"network_mode: none", "scale: 0", "read_only: true", "cap_drop: [ALL]",
		"no-new-privileges:true", "pids_limit:", "mem_limit:", "cpus:", `user: "10001:10001"`,
	} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("missing %q", needle)
		}
	}
	if strings.Contains(string(raw), "tmpfs:") || strings.Contains(string(raw), "/home") {
		t.Error("the held overlay must not mount scratch storage or mask the image home directory")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI unavailable, only static checks ran")
	}
	dir := t.TempDir()
	cmd := exec.Command("docker", "compose", "--env-file", os.DevNull, "--project-directory", dir,
		"-f", "../docker-compose.yml", "-f", overlay, "config", "--format", "json")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "DOCKER_CONFIG=" + dir,
		"DOCKER_HOST=unix:///nonexistent", "POSTGRES_PASSWORD=fixture"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("render Compose model: %v", err)
	}
	var cfg struct {
		Services map[string]struct {
			Scale       *int            `json:"scale"`
			NetworkMode string          `json:"network_mode"`
			Networks    map[string]any  `json:"networks"`
			Ports       []any           `json:"ports"`
			User        string          `json:"user"`
			ReadOnly    bool            `json:"read_only"`
			CapDrop     []string        `json:"cap_drop"`
			CapAdd      []string        `json:"cap_add"`
			SecurityOpt []string        `json:"security_opt"`
			PidsLimit   int64           `json:"pids_limit"`
			MemLimit    json.RawMessage `json:"mem_limit"`
			CPUs        json.RawMessage `json:"cpus"`
			Tmpfs       []string        `json:"tmpfs"`
			Volumes     []struct {
				Source   string `json:"source"`
				Target   string `json:"target"`
				ReadOnly bool   `json:"read_only"`
			} `json:"volumes"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"artex", "ghidra"} {
		svc, found := cfg.Services[name]
		if !found || svc.Scale == nil || *svc.Scale != 0 || svc.NetworkMode != "none" ||
			len(svc.Networks) != 0 || len(svc.Ports) != 0 {
			t.Errorf("%s must be present, held and disconnected", name)
		}
	}
	svc := cfg.Services["ghidra"]
	if svc.User != "10001:10001" || !svc.ReadOnly || len(svc.CapAdd) != 0 ||
		!slices.Equal(svc.CapDrop, []string{"ALL"}) || !slices.Equal(svc.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Error("Ghidra must keep its explicit non-root identity, read-only root and privilege restrictions")
	}
	if svc.PidsLimit <= 0 || len(svc.MemLimit) == 0 || len(svc.CPUs) == 0 {
		t.Error("missing Ghidra resource limits")
	}
	if len(svc.Tmpfs) != 0 || len(svc.Volumes) != 1 || !svc.Volumes[0].ReadOnly ||
		svc.Volumes[0].Source != "/etc/artex/isolated-vm" || svc.Volumes[0].Target != "/run/artex-isolated-vm" {
		t.Error("only the read-only approval mount is permitted")
	}
}
