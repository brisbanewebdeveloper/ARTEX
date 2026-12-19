package sandbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The panel and runner no longer share capture, task, engine or host access.
// Check the merged models, including inactive services and a supplied socket.
func TestComposeSandboxConfigBoundary(t *testing.T) {
	for _, files := range [][]string{
		{"../docker-compose.yml"},
		{"../docker-compose.ghcr.yml"},
		{"../docker-compose.yml", "../docker-compose.sandbox.yml"},
	} {
		t.Run(strings.Join(files, "+"), func(t *testing.T) {
			for _, file := range files {
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), "network_mode: none") || strings.Contains(string(raw), "DOCKER_SOCK") {
					t.Fatalf("%s must disconnect the application and omit engine configuration", file)
				}
			}
			if _, err := exec.LookPath("docker"); err != nil {
				t.Skip("docker CLI unavailable, only static checks ran")
			}
			dir := t.TempDir()
			args := []string{"compose", "--profile", "*", "--project-directory", dir, "--env-file", os.DevNull}
			for _, file := range files {
				args = append(args, "-f", file)
			}
			args = append(args, "config", "--format", "json")
			cmd := exec.Command("docker", args...)
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "DOCKER_CONFIG=" + dir,
				"DOCKER_HOST=unix:///nonexistent", "POSTGRES_PASSWORD=fixture",
				"ARTEX_DOCKER_SOCK=/run/user/1000/podman/podman.sock", "ARTEX_SANDBOX=off",
			}
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("render Compose model: %v", err)
			}
			var cfg struct {
				Services map[string]struct {
					Scale       *int              `json:"scale"`
					NetworkMode string            `json:"network_mode"`
					Networks    map[string]any    `json:"networks"`
					Ports       []any             `json:"ports"`
					Environment map[string]string `json:"environment"`
					Volumes     []struct {
						Source string `json:"source"`
						Target string `json:"target"`
					} `json:"volumes"`
				} `json:"services"`
			}
			if err := json.Unmarshal(out, &cfg); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"artex", "artex-runner", "artex-worker", "artex-egress-proxy"} {
				svc, found := cfg.Services[name]
				if !found || svc.Scale == nil || *svc.Scale != 0 || svc.NetworkMode != "none" ||
					len(svc.Networks) != 0 || len(svc.Ports) != 0 {
					t.Errorf("%s must be present, held and disconnected", name)
				}
			}
			if cfg.Services["artex"].Environment["ARTEX_SANDBOX"] != "required" {
				t.Error("panel must require isolation even with a conflicting environment")
			}
			for name, svc := range cfg.Services {
				for _, key := range []string{"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_SOCK", "ARTEX_DOCKER_SOCK", "CONTAINER_HOST"} {
					if _, exists := svc.Environment[key]; exists {
						t.Errorf("%s receives engine setting %s", name, key)
					}
				}
				for _, mount := range svc.Volumes {
					if strings.HasSuffix(mount.Source, ".sock") || strings.HasSuffix(mount.Target, ".sock") {
						t.Errorf("%s receives a socket", name)
					}
				}
			}
		})
	}
}
