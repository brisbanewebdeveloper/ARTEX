package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

// The release hold forbids all application copies, downloads and build steps.
func TestContainerRecipesAreInert(t *testing.T) {
	const expected = `# QUARANTINE. Intentionally empty image. No base download, build steps or payload.
FROM scratch
LABEL org.opencontainers.image.description="ARTEX execution disabled pending security review"
USER 65534:65534
ENTRYPOINT ["/ARTEX-EXECUTION-DISABLED"]
`
	for _, name := range []string{"Dockerfile", "Dockerfile.runner", "Dockerfile.worker",
		"Dockerfile.egress-proxy", "Dockerfile.mcp-rea", "egress-guard/Dockerfile"} {
		raw, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != expected {
			t.Errorf("%s differs from the empty quarantine image", name)
		}
	}
}
