//go:build linux

package server

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"testing"
)

const sealHelperEnv = "ARTEX_SEAL_TEST_HELPER"
const sealParentOnly = "ARTEX_TEST_PARENT_ONLY"

func sealTestValues() map[string]string {
	return map[string]string{
		"ARTEX_PG_DSN":      "postgres://artex:p@ss@db.internal/artex?sslmode=disable\nsecond line\twith tab",
		"ARTEX_PG_PASSWORD": "p/ss w@rd?#%",
		"ARTEX_SECRET_KEY":  "",
		"ANTHROPIC_API_KEY": "sk-ant-test",
		"OPENAI_API_KEY":    "=leading-equals",
		// The Bedrock gateway reads a bearer token and supports multiline headers.
		"ARTEX_LLM_API_KEY":        "synthetic-gateway-token",
		"ARTEX_LLM_CUSTOM_HEADERS": "X-Example-Secret: synthetic-header-value\nX-Example-Route: demo",
		// Proxy and endpoint URLs can carry credentials in their userinfo.
		"ARTEX_LLM_PROXY":                    "http://proxyuser:proxypass@proxy.internal:3128",
		"ARTEX_LLM_BASE_URL":                 "https://apiuser:apipass@llm.internal/v1",
		"ARTEX_ARCHIVE_S3_ACCESS_KEY_ID":     "AKIATESTONLY",
		"ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY": "s3-secret-test",
		"ARTEX_ARCHIVE_S3_SESSION_TOKEN":     "",
		// Ambient AWS credentials the archive store reads when it has no override.
		"AWS_ACCESS_KEY_ID":                      "AKIAAMBIENTTEST",
		"AWS_ACCESS_KEY":                         "AKIAALTERNATETEST",
		"AWS_SECRET_ACCESS_KEY":                  "ambient-secret-test",
		"AWS_SECRET_KEY":                         "alternate-secret-test",
		"AWS_SESSION_TOKEN":                      "",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI":     "http://127.0.0.1:8080/credentials?id=1",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":      "container-token-test",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/token-file",
		"AWS_WEB_IDENTITY_TOKEN_FILE":            "/var/run/secrets/token",
		"AWS_ROLE_ARN":                           "arn:aws:iam::123456789012:role/test",
	}
}

// Start with only the fixtures. The helper re-execs itself during sealing,
// so it can compare restored values against the same table locally.
func sealTestCommand(values map[string]string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestSealedEnvironmentHandoff$")
	cmd.Env = []string{sealHelperEnv + "=1", "PATH=/usr/bin:/bin"}
	for name, value := range values {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	return cmd
}

func TestSealedEnvironmentHandoff(t *testing.T) {
	want := sealTestValues()
	if os.Getenv(sealHelperEnv) != "1" {
		t.Setenv(sealParentOnly, rand.Text())
		out, err := sealTestCommand(want).Output()
		// Never attach helper output to a failure, even if the report is malformed.
		if err != nil || !bytes.HasPrefix(out, []byte("SEAL done\n")) {
			t.Fatal("sealed environment helper did not complete")
		}
		return
	}

	if _, ok := os.LookupEnv(sealParentOnly); ok {
		t.Fatal("inherited the parent test environment")
	}
	SealProcessEnv()
	proc, err := os.ReadFile("/proc/self/environ")
	if err != nil {
		t.Fatal("cannot read the kernel environment")
	}
	for name, expected := range want {
		if value, present := os.LookupEnv(name); !present || value != expected {
			t.Fatalf("restored value mismatch for %s", name)
		}
		if bytes.Contains(proc, []byte(name+"=")) {
			t.Fatalf("kernel environment block still holds %s", name)
		}
	}

	ScrubSecretEnv()
	child, err := exec.Command("env").Output()
	if err != nil || !bytes.Contains(child, []byte(sealHelperEnv+"=1")) {
		t.Fatal("could not verify the child environment")
	}
	for name := range want {
		if bytes.Contains(child, []byte(name+"=")) {
			t.Fatalf("child process environment holds %s", name)
		}
	}
	fmt.Println("SEAL done")
}

func TestSealedEnvironmentFailureKeepsValuesPrivate(t *testing.T) {
	values := sealTestValues()
	marker := rand.Text()
	values["ARTEX_PG_PASSWORD"] = marker
	out, err := sealTestCommand(values).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("restored value mismatch for ARTEX_PG_PASSWORD")) {
		t.Fatal("helper did not detect the deliberate mismatch")
	}
	if bytes.Contains(out, []byte(marker)) || bytes.Contains(out, []byte(fmt.Sprintf("%x", marker))) {
		t.Fatal("helper disclosed a fixture value")
	}
}
