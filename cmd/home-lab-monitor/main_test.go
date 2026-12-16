package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleConfig = "../../config.example.yaml"

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	invalid := write("invalid.yaml", "targets:\n  - name: nas\n")
	secret := write("secret.yaml", "targets:\n  - {name: nas, url: \"https://user:dummy-pass@nas.local/\", interval: 30s}\n")

	tests := []struct {
		name     string
		args     []string
		wantCode int
		want     string
		notWant  string
	}{
		{"サンプル設定で起動", []string{"-config", sampleConfig}, 0, `name="nas" url=https://nas.local:5001/ interval=1m0s`, ""},
		{"サンプル設定を検証", []string{"-check", "-config", sampleConfig}, 0, "設定に問題はありません", "監視対象: name="},
		{"誤った設定", []string{"-check", "-config", invalid}, 1, "設定に 2 件の誤りがあります", ""},
		{"パスワードをログに出さない", []string{"-config", secret}, 0, "nas.local", "dummy-pass"},
		{"余分な引数", []string{"config.yaml"}, 2, "-config で指定", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			if code := run(tt.args, &out); code != tt.wantCode {
				t.Errorf("終了コード = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("出力に %q がありません:\n%s", tt.want, out.String())
			}
			if tt.notWant != "" && strings.Contains(out.String(), tt.notWant) {
				t.Errorf("出力に %q が含まれています:\n%s", tt.notWant, out.String())
			}
		})
	}
}
