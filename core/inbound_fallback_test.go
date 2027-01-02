package core

import (
	"encoding/json"
	"testing"

	panel "github.com/wyx2685/v2node/api/v2board"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

func testAnyTLSNode() *panel.NodeInfo {
	return &panel.NodeInfo{
		Type:     "anytls",
		Security: panel.Tls,
		Common: &panel.CommonNode{
			Protocol:   "anytls",
			Network:    "tcp",
			ServerPort: 443,
		},
	}
}

func TestBuildAnyTLSFallbackDefaultsAndScope(t *testing.T) {
	cfg, err := buildAnyTLSFallback(testAnyTLSNode())
	if err != nil || cfg == nil {
		t.Fatalf("default fallback: cfg=%v err=%v", cfg, err)
	}
	if !cfg.Enabled || cfg.Mode != "static" || cfg.StaticDir != "/var/www/anytls-fallback" || cfg.Index != "index.html" {
		t.Fatalf("unexpected default fallback: %+v", cfg)
	}

	node := testAnyTLSNode()
	node.Type = "vless"
	node.Common.Protocol = "vless"
	cfg, err = buildAnyTLSFallback(node)
	if err != nil || cfg != nil {
		t.Fatalf("non-anytls must ignore fallback: cfg=%v err=%v", cfg, err)
	}

	node = testAnyTLSNode()
	node.Security = panel.Reality
	cfg, err = buildAnyTLSFallback(node)
	if err != nil || cfg != nil {
		t.Fatalf("reality fallback must be ignored: cfg=%v err=%v", cfg, err)
	}

	node = testAnyTLSNode()
	node.Common.Network = "ws"
	cfg, err = buildAnyTLSFallback(node)
	if err != nil || cfg != nil {
		t.Fatalf("non-tcp fallback must be ignored: cfg=%v err=%v", cfg, err)
	}

	node = testAnyTLSNode()
	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: false}
	cfg, err = buildAnyTLSFallback(node)
	if err != nil || cfg != nil {
		t.Fatalf("disabled fallback should be nil: cfg=%v err=%v", cfg, err)
	}
}

func TestBuildAnyTLSFallbackValidation(t *testing.T) {
	node := testAnyTLSNode()
	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "static", LocalAddr: "127.0.0.1:8080"}
	if _, err := buildAnyTLSFallback(node); err == nil {
		t.Fatal("static mode with LocalAddr should fail")
	}

	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "proxy", StaticDir: "/tmp", LocalAddr: "127.0.0.1:8080"}
	if _, err := buildAnyTLSFallback(node); err == nil {
		t.Fatal("proxy mode with StaticDir should fail")
	}

	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "proxy", Index: "index.html", LocalAddr: "127.0.0.1:8080"}
	if _, err := buildAnyTLSFallback(node); err == nil {
		t.Fatal("proxy mode with Index should fail")
	}

	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "proxy"}
	if _, err := buildAnyTLSFallback(node); err == nil {
		t.Fatal("proxy mode without LocalAddr should fail")
	}

	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "proxy", LocalAddr: "127.0.0.1:443"}
	node.Common.ServerPort = 443
	if _, err := buildAnyTLSFallback(node); err == nil {
		t.Fatal("proxy mode using node port should fail")
	}

	node.AnyTLSFallback = &panel.AnyTLSFallback{Enabled: true, Mode: "proxy", LocalAddr: "127.0.0.1:8080"}
	cfg, err := buildAnyTLSFallback(node)
	if err != nil || cfg == nil || cfg.Mode != "proxy" || cfg.LocalAddr != "127.0.0.1:8080" {
		t.Fatalf("valid proxy config failed: cfg=%+v err=%v", cfg, err)
	}
	if cfg.StaticDir != "" || cfg.Index != "" {
		t.Fatalf("proxy config should not include static fields: %+v", cfg)
	}
}

func TestBuildAnyTLSInjectsDefaultFallbackSettings(t *testing.T) {
	node := testAnyTLSNode()
	in := &coreConf.InboundDetourConfig{}
	if err := buildAnyTLS(node, in); err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(*in.Settings, &settings); err != nil {
		t.Fatal(err)
	}
	fb, ok := settings["fallback"].(map[string]any)
	if !ok {
		t.Fatalf("fallback missing from settings: %s", string(*in.Settings))
	}
	if fb["enabled"] != true || fb["mode"] != "static" || fb["staticDir"] != "/var/www/anytls-fallback" || fb["index"] != "index.html" {
		t.Fatalf("unexpected fallback settings: %+v", fb)
	}
}
