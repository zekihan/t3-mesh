//go:build !windows

package agentconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validDoc = `
identity:
  name: agent-z-arch
  dir: /var/lib/t3-mesh/identity
stateDir: /var/lib/t3-mesh/state
installDir: /var/lib/t3-mesh/install
hub: mesh.noqer.com
serve:
  t3: 127.0.0.1:3773
links:
  t3.devbox: 127.0.0.1:27301
  t3.z-mac:  127.0.0.1:27302
direct:
  enabled: true
  port: 27400
  cacheTTL: 168h
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validDoc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if cfg.Identity.Name != "agent-z-arch" || cfg.Identity.Dir != "/var/lib/t3-mesh/identity" {
		t.Fatalf("identity = %+v", cfg.Identity)
	}

	if cfg.StateDir != "/var/lib/t3-mesh/state" || cfg.InstallDir != "/var/lib/t3-mesh/install" {
		t.Fatalf("dirs = %q %q", cfg.StateDir, cfg.InstallDir)
	}

	if cfg.Serve["t3"] != "127.0.0.1:3773" {
		t.Fatalf("serve = %v", cfg.Serve)
	}

	if len(cfg.Links) != 2 || cfg.Links["t3.devbox"] != "127.0.0.1:27301" {
		t.Fatalf("links = %v", cfg.Links)
	}

	want := Direct{
		Enabled:  true,
		Port:     27400,
		CacheTTL: 168 * time.Hour,
		Devices:  Devices{Enabled: true, Port: DefaultDevicesPort},
	}
	if cfg.Direct != want {
		t.Fatalf("direct = %+v, want %+v", cfg.Direct, want)
	}

	if got := cfg.HubAddr(); got != "mesh.noqer.com:443" {
		t.Fatalf("HubAddr = %q", got)
	}

	if got := cfg.HubHost(); got != "mesh.noqer.com" {
		t.Fatalf("HubHost = %q", got)
	}
}

func TestParseSingleYAMLDocument(t *testing.T) {
	_, err := Parse([]byte("---\n" + validDoc + "...\n# trailing comment\n"))
	if err != nil {
		t.Fatalf("Parse rejected a single document with markers and comments: %v", err)
	}

	for name, tail := range map[string]string{
		"second config":    "---\nhub: other.example\n",
		"empty document":   "---\n",
		"malformed config": "---\nhub: [\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(validDoc + tail))
			if err == nil {
				t.Fatal("Parse accepted content after the first document")
			}
		})
	}
}

func TestParseDefaults(t *testing.T) {
	doc := `
identity:
  name: agent-z-mac
  dir: /Library/Application Support/t3-mesh/identity
hub: mesh.noqer.com:8443
`

	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if cfg.StateDir != "/Library/Application Support/t3-mesh/state" {
		t.Fatalf("StateDir = %q", cfg.StateDir)
	}

	if cfg.InstallDir != "/Library/Application Support/t3-mesh/install" {
		t.Fatalf("InstallDir = %q", cfg.InstallDir)
	}

	if cfg.Direct.Enabled || cfg.Direct.CacheTTL != 168*time.Hour {
		t.Fatalf("direct defaults = %+v", cfg.Direct)
	}

	if cfg.Direct.Devices.Enabled || cfg.Direct.Devices.Port != DefaultDevicesPort {
		t.Fatalf("devices defaults = %+v, want off on %d", cfg.Direct.Devices, DefaultDevicesPort)
	}

	if cfg.HubAddr() != "mesh.noqer.com:8443" || cfg.HubHost() != "mesh.noqer.com" {
		t.Fatalf("hub = %q %q", cfg.HubAddr(), cfg.HubHost())
	}
}

func TestLinkOrigins(t *testing.T) {
	cfg, err := Parse([]byte(validDoc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if strings.Join(cfg.LinkOrigins, ",") != "t3code://app" {
		t.Fatalf("default LinkOrigins = %q", cfg.LinkOrigins)
	}

	cfg, err = Parse([]byte(validDoc + "linkOrigins: [\"https://t3.example:8443\"]\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if strings.Join(cfg.LinkOrigins, ",") != "t3code://app,https://t3.example:8443" {
		t.Fatalf("LinkOrigins = %q", cfg.LinkOrigins)
	}
}

func TestDefaultCacheTTLWhenOmitted(t *testing.T) {
	doc := validDoc
	doc = strings.Replace(doc, "  cacheTTL: 168h\n", "", 1)

	cfg, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if cfg.Direct.CacheTTL != 168*time.Hour {
		t.Fatalf("CacheTTL = %v", cfg.Direct.CacheTTL)
	}
}

func TestHubForms(t *testing.T) {
	tests := []struct {
		hub      string
		wantAddr string
		wantHost string
	}{
		{"mesh.noqer.com", "mesh.noqer.com:443", "mesh.noqer.com"},
		{"mesh.noqer.com:9443", "mesh.noqer.com:9443", "mesh.noqer.com"},
		{"203.0.113.7", "203.0.113.7:443", "203.0.113.7"},
		{"[2001:db8::1]", "", ""},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443", "2001:db8::1"},
	}

	for _, tt := range tests {
		t.Run(tt.hub, func(t *testing.T) {
			cfg := &Config{Hub: tt.hub}
			if tt.wantAddr == "" {
				_, _, err := splitHub(tt.hub)
				if err == nil {
					t.Fatalf("splitHub(%q) accepted", tt.hub)
				}

				return
			}

			if got := cfg.HubAddr(); got != tt.wantAddr {
				t.Fatalf("HubAddr = %q, want %q", got, tt.wantAddr)
			}

			if got := cfg.HubHost(); got != tt.wantHost {
				t.Fatalf("HubHost = %q, want %q", got, tt.wantHost)
			}
		})
	}
}

func TestPackagedConfigWithIPv6Hub(t *testing.T) {
	const host, addr = "2001:db8::1", "[2001:db8::1]:8443"

	render := strings.NewReplacer("@NAME@", "agent-test", "@HUB@", addr)

	for _, platform := range []string{"linux", "darwin"} {
		t.Run(platform, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "packaging", platform, "agent.yaml.example")

			template, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			cfg, err := Parse([]byte(render.Replace(string(template))))
			if err != nil {
				t.Fatalf("Parse rendered installer config: %v", err)
			}

			if gotHost, gotAddr := cfg.HubHost(), cfg.HubAddr(); gotHost != host ||
				gotAddr != addr {
				t.Fatalf("hub = %q, %q, want %q, %q", gotHost, gotAddr, host, addr)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{"empty", ``},
		{
			"link origin with path",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinkOrigins: [\"https://a.example/x\"]\n",
		},
		{
			"link origin without scheme",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinkOrigins: [a.example]\n",
		},
		{
			"link origin with trailing slash",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinkOrigins: [\"https://a.example/\"]\n",
		},
		{"no identity name", "identity:\n  dir: /a/identity\nhub: h\n"},
		{"name without prefix", "identity:\n  name: z-arch\n  dir: /a/identity\nhub: h\n"},
		{"name only prefix", "identity:\n  name: agent-\n  dir: /a/identity\nhub: h\n"},
		{"relative identity dir", "identity:\n  name: agent-x\n  dir: identity\nhub: h\n"},
		{"missing hub", "identity:\n  name: agent-x\n  dir: /a/identity\n"},
		{"hub with scheme", "identity:\n  name: agent-x\n  dir: /a/identity\nhub: https://h\n"},
		{"hub bad port", "identity:\n  name: agent-x\n  dir: /a/identity\nhub: h:0\n"},
		{
			"hub unbracketed ipv6",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: \"2001:db8::1\"\n",
		},
		{
			"relative stateDir",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nstateDir: state\n",
		},
		{
			"relative installDir",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ninstallDir: install\n",
		},
		{
			"serve public address",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nserve:\n  t3: 0.0.0.0:3773\n",
		},
		{
			"serve non-loopback ip",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nserve:\n  t3: 192.168.1.5:3773\n",
		},
		{
			"serve no port",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nserve:\n  t3: 127.0.0.1\n",
		},
		{
			"serve dotted key",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nserve:\n  t3.x: 127.0.0.1:3773\n",
		},
		{
			"link key without dot",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3: 127.0.0.1:27301\n",
		},
		{
			"link key empty machine",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.: 127.0.0.1:27301\n",
		},
		{
			"link key empty svc",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  .z: 127.0.0.1:27301\n",
		},
		{
			"link localhost value",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: localhost:27301\n",
		},
		{
			"link other loopback",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.2:27301\n",
		},
		{
			"link public address",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 0.0.0.0:27301\n",
		},
		{
			"link port at ephemeral floor",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:32768\n",
		},
		{
			"link port zero",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:0\n",
		},
		{
			"link port too big",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:70000\n",
		},
		{
			"link port not a number",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:abc\n",
		},
		{
			"duplicate link port",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.a: 127.0.0.1:27301\n  t3.b: 127.0.0.1:27301\n",
		},
		{
			"direct port at ephemeral floor",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n  port: 40000\n",
		},
		{
			"direct enabled without port",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n",
		},
		{
			"direct port collides with link",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:27400\n" +
				"direct:\n  enabled: true\n  port: 27400\n",
		},
		{
			"direct disabled port collides",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nlinks:\n  t3.z: 127.0.0.1:27400\n" +
				"direct:\n  enabled: false\n  port: 27400\n",
		},
		{
			"direct port out of range",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n  port: 99999\n",
		},
		{
			"cacheTTL zero",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n  port: 27400\n  cacheTTL: 0s\n",
		},
		{
			"cacheTTL negative",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n  port: 27400\n  cacheTTL: -1h\n",
		},
		{
			"unknown top-level field",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\nbogus: 1\n",
		},
		{
			"unknown identity field",
			"identity:\n  name: agent-x\n  dir: /a/identity\n  extra: 1\nhub: h\n",
		},
		{
			"unknown direct field",
			"identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: true\n  port: 27400\n  ttl: 1h\n",
		},
		{"malformed yaml", "identity: [\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil {
				t.Fatal("Parse accepted invalid config")
			}
		})
	}
}

const devicesBase = "identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\n"

func TestDevicesListener(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want Devices
	}{
		{
			"on with direct, default port",
			devicesBase + "direct:\n  enabled: true\n  port: 27400\n",
			Devices{Enabled: true, Port: 27443},
		},
		{
			"port from config",
			devicesBase + "direct:\n  enabled: true\n  port: 27400\n  devices:\n    port: 27500\n",
			Devices{Enabled: true, Port: 27500},
		},
		{
			"switched off keeps the default port",
			devicesBase + "direct:\n  enabled: true\n  port: 27400\n  devices:\n    enabled: false\n",
			Devices{Enabled: false, Port: 27443},
		},
		{
			"off with direct",
			devicesBase + "direct:\n  enabled: false\n",
			Devices{Enabled: false, Port: 27443},
		},
		{
			"direct section absent",
			devicesBase,
			Devices{Enabled: false, Port: 27443},
		},
		{
			"an unused default port may sit on a link port",
			devicesBase + "links:\n  t3.a: 127.0.0.1:27443\ndirect:\n  enabled: false\n",
			Devices{Enabled: false, Port: 27443},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tt.doc))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if cfg.Direct.Devices != tt.want {
				t.Fatalf("devices = %+v, want %+v", cfg.Direct.Devices, tt.want)
			}
		})
	}
}

func TestDevicesListenerInvalid(t *testing.T) {
	const on = devicesBase + "direct:\n  enabled: true\n  port: 27400\n"

	tests := []struct {
		name string
		doc  string
	}{
		{"port at the ephemeral floor", on + "  devices:\n    port: 40000\n"},
		{"port out of range", on + "  devices:\n    port: 99999\n"},
		{"port equals direct.port", on + "  devices:\n    port: 27400\n"},
		{
			"port collides with a link",
			devicesBase + "links:\n  t3.a: 127.0.0.1:27443\ndirect:\n  enabled: true\n  port: 27400\n",
		},
		{
			"explicit port collides with a link while off",
			devicesBase + "links:\n  t3.a: 127.0.0.1:27500\ndirect:\n  enabled: false\n  devices:\n    port: 27500\n",
		},
		{
			"on without direct",
			devicesBase + "direct:\n  enabled: false\n  devices:\n    enabled: true\n",
		},
		{"unknown field", on + "  devices:\n    host: x\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc))
			if err == nil {
				t.Fatal("Parse accepted invalid config")
			}
		})
	}
}

func TestParseDirectDisabledWithoutPort(t *testing.T) {
	doc := "identity:\n  name: agent-x\n  dir: /a/identity\nhub: h\ndirect:\n  enabled: false\n"

	_, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")

	err := os.WriteFile(path, []byte(validDoc), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Identity.Name != "agent-z-arch" {
		t.Fatalf("name = %q", cfg.Identity.Name)
	}
}

func TestLoadErrors(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("Load accepted missing file")
	}

	path := filepath.Join(t.TempDir(), "bad.yaml")

	err = os.WriteFile(path, []byte("identity:\n  name: x\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Load(path)
	if err == nil {
		t.Fatal("Load accepted invalid file")
	}
}
