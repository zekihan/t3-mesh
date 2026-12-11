package agentconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPackagedWindowsConfig(t *testing.T) {
	const base = `C:\ProgramData\t3-mesh`

	template, err := os.ReadFile(
		filepath.Join("..", "..", "..", "packaging", "windows", "agent.yaml.example"),
	)
	if err != nil {
		t.Fatal(err)
	}

	render := strings.NewReplacer(
		"@NAME@",
		"agent-z-win",
		"@HUB@",
		"mesh.noqer.com",
		"@BASE@",
		base,
	)

	cfg, err := Parse([]byte(render.Replace(string(template))))
	if err != nil {
		t.Fatalf("Parse rendered installer config: %v", err)
	}

	for name, got := range map[string]string{
		"identity": cfg.Identity.Dir,
		"state":    cfg.StateDir,
		"install":  cfg.InstallDir,
	} {
		if want := filepath.Join(base, name); got != want {
			t.Errorf("%s dir = %q, want %q", name, got, want)
		}
	}

	if cfg.Serve["t3"] != "127.0.0.1:3773" || cfg.HubHost() != "mesh.noqer.com" {
		t.Errorf("config = %+v", cfg)
	}
}
