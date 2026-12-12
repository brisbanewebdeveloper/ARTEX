package sandbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

// Even explicitly selecting all profiles and supplying an engine path
// must leave every service inert and disconnected.
func TestComposeQuarantine(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		cmd := exec.Command("docker", "compose", "--env-file", os.DevNull, "--profile", "*",
			"-f", "../"+file, "-f", "../docker-compose.sandbox.yml", "config", "--format", "json")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "ARTEX_DOCKER_SOCK=/run/test.sock"}
		data, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct{ Services map[string]map[string]any }
		if err = json.Unmarshal(data, &cfg); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Services) != 5 || cfg.Services["artex-runner"] == nil {
			t.Fatal("unexpected service inventory")
		}
		for name, svc := range cfg.Services {
			if svc["network_mode"] != "none" || svc["scale"] != float64(0) || svc["pull_policy"] != "never" ||
				svc["read_only"] != true || svc["user"] != "65534:65534" {
				t.Errorf("%s lost quarantine controls", name)
			}
			for _, key := range []string{"build", "networks", "ports", "volumes", "environment", "use_api_socket", "privileged", "cap_add"} {
				if _, ok := svc[key]; ok {
					t.Errorf("%s acquired %s", name, key)
				}
			}
		}
	}
}
