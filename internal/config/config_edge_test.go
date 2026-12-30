package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const oneTarget = "targets:\n  - {name: nas, url: \"https://nas.local/\", interval: 30s}\n"

// URL のポート番号は 1〜65535 だけを受け付ける（境界値）。
func TestParseURLPortBoundary(t *testing.T) {
	tests := []struct {
		url     string
		wantErr string // 空なら成功
	}{
		{"https://nas.local:1/", ""},
		{"https://nas.local:65535/", ""},
		{"https://nas.local:0/", "ポート番号は 1〜65535 の範囲にしてください"},
		{"https://nas.local:65536/", "ポート番号は 1〜65535 の範囲にしてください"},
		{"https://nas.local/", ""}, // ポート省略
		{"HTTPS://nas.local/", ""}, // url.Parse はスキームを小文字にする
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			_, err := parseURL(tt.url)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("err = %v, want 成功", err)
			case tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr):
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// interval の境界。最小の正の値は通り、0 と負は通らない。
func TestParseIntervalBoundary(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"1ns", time.Nanosecond, false},
		{"1h30m", 90 * time.Minute, false},
		{"0", 0, true}, // 単位なしの 0 は ParseDuration では通るが、0 以下なので使えない
		{"0s", 0, true},
		{"-1ns", 0, true},
		{"", 0, true},
		{"1d", 0, true}, // Go の Duration に日の単位はない
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseInterval(tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("parseInterval(%q) = %s, %v; want %s, 誤り=%t", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// name と url の前後の空白は取り除いて保持する。
func TestParseTrimsWhitespace(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
webhook: {url: "  https://hooks.example.com/x  "}
dashboard: {listen: "  127.0.0.1:9000  "}
targets:
  - {name: "  nas  ", url: "  https://nas.local/  ", interval: 30s}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Targets[0].Name; got != "nas" {
		t.Errorf("Name = %q, want %q", got, "nas")
	}
	if got := cfg.Targets[0].URL.String(); got != "https://nas.local/" {
		t.Errorf("URL = %q", got)
	}
	if got := cfg.Webhook.URL.String(); got != "https://hooks.example.com/x" {
		t.Errorf("Webhook.URL = %q", got)
	}
	if got := cfg.Dashboard.Listen; got != "127.0.0.1:9000" {
		t.Errorf("Dashboard.Listen = %q", got)
	}
}

// YAML のアンカーとエイリアスで値を使い回せる。
func TestParseYAMLAlias(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
targets:
  - {name: a, url: "https://a.local/", interval: &i 45s}
  - {name: b, url: "https://b.local/", interval: *i}
`))
	if err != nil {
		t.Fatal(err)
	}
	for i, tg := range cfg.Targets {
		if tg.Interval != 45*time.Second {
			t.Errorf("targets[%d].Interval = %s, want 45s", i, tg.Interval)
		}
	}
}

func TestParseWebhookEdges(t *testing.T) {
	tests := []struct {
		name, yaml string
		wantURL    bool
		wantErr    string // 空なら成功。含まれるべき文
	}{
		{"url が null（~）なら無効", "webhook: {url: ~}\n", false, ""},
		{"timeout が負", "webhook: {timeout: -1s}\n", false, "webhook: timeout:"},
		{"timeout の値なし", "webhook:\n  timeout:\n", false, "webhook: timeout:"},
		{"timeout の最小に近い値", "webhook: {url: \"https://hooks.example.com/x\", timeout: 1ms}\n", true, ""},
		{"webhook の二重定義", "webhook: {url: \"https://a.example/\", url: \"https://b.example/\"}\n", false, "webhook: url: 同じ項目が 2 回書かれています"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(tt.yaml + oneTarget))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q を含む", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "example") {
					t.Errorf("エラー文に URL が含まれています: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Webhook.URL != nil; got != tt.wantURL {
				t.Errorf("Webhook.URL あり = %t, want %t", got, tt.wantURL)
			}
		})
	}
}

func TestValidationErrorMessage(t *testing.T) {
	e := &ValidationError{Problems: []string{"a", "b"}}
	want := "設定に 2 件の誤りがあります:\n  - a\n  - b"
	if got := e.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()

	ok := filepath.Join(dir, "ok.yaml")
	if err := os.WriteFile(ok, []byte(oneTarget), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(ok)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Targets) != 1 || cfg.Targets[0].Name != "nas" {
		t.Errorf("Targets = %+v", cfg.Targets)
	}

	// 検証エラーには、ファイルのパスが付き、*ValidationError として取り出せる。
	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("targets: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Load(bad)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v, want *ValidationError", err)
	}
	if !strings.Contains(err.Error(), "設定ファイル "+bad+":") {
		t.Errorf("エラー文にパスがありません: %v", err)
	}
}

// 既定値は、設定ファイルに書かなくても Config に入る。
func TestDefaultsWithMinimalConfig(t *testing.T) {
	cfg, err := Parse(strings.NewReader(oneTarget))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSWarnDays != defaultTLSWarnDays || cfg.Dashboard.Listen != defaultDashboardListen ||
		cfg.Webhook.Timeout != defaultWebhookTimeout || cfg.Webhook.URL != nil {
		t.Errorf("既定値が違います: %+v", cfg)
	}
}
