package conf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAnyTLSFallbackConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{
  "Nodes": [
    {
      "ApiHost": "https://panel.example.com",
      "NodeID": 1,
      "ApiKey": "key",
      "Timeout": 15,
      "AnyTLSFallback": {
        "Enabled": true,
        "Mode": "static",
        "StaticDir": "/var/www/anytls-fallback",
        "Index": "index.html"
      }
    }
  ]
}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFromPath(path); err != nil {
		t.Fatal(err)
	}
	if len(c.NodeConfigs) != 1 || c.NodeConfigs[0].AnyTLSFallback == nil {
		t.Fatalf("fallback config not loaded: %+v", c.NodeConfigs)
	}
	fb := c.NodeConfigs[0].AnyTLSFallback
	if fb.Enabled == nil || !*fb.Enabled || fb.Mode != "static" || fb.StaticDir != "/var/www/anytls-fallback" || fb.Index != "index.html" {
		t.Fatalf("unexpected fallback config: %+v", fb)
	}
}

func TestLoadNonAnyTLSNodeWithFallbackConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	data := `{
  "Nodes": [
    {
      "ApiHost": "https://panel.example.com",
      "NodeID": 2,
      "ApiKey": "key",
      "AnyTLSFallback": {"Enabled": false}
    }
  ]
}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFromPath(path); err != nil {
		t.Fatalf("fallback config must not fail loading for other node types: %v", err)
	}
	if len(c.NodeConfigs) != 1 || c.NodeConfigs[0].AnyTLSFallback == nil || c.NodeConfigs[0].AnyTLSFallback.Enabled == nil || *c.NodeConfigs[0].AnyTLSFallback.Enabled {
		t.Fatalf("unexpected fallback config: %+v", c.NodeConfigs)
	}
}
