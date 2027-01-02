package config

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseValid(t *testing.T) {
	cfg, err := Parse(strings.NewReader(`
targets:
  - name: nas
    url: https://nas.local:5001/
    interval: 30s
  - name: blog
    url: http://blog.example.com/health
    interval: 1m30s
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name, url string
		interval  time.Duration
	}{
		{"nas", "https://nas.local:5001/", 30 * time.Second},
		{"blog", "http://blog.example.com/health", 90 * time.Second},
	}
	if len(cfg.Targets) != len(want) {
		t.Fatalf("対象数 = %d, want %d", len(cfg.Targets), len(want))
	}
	for i, w := range want {
		got := cfg.Targets[i]
		if got.Name != w.name || got.URL.String() != w.url || got.Interval != w.interval {
			t.Errorf("targets[%d] = %+v, want %+v", i, got, w)
		}
	}
}

func TestParseTLSWarnDays(t *testing.T) {
	const targets = "targets:\n  - {name: nas, url: \"https://nas.local/\", interval: 30s}\n"
	tests := []struct {
		name, yaml string
		want       int
	}{
		{"省略すると既定値", "", 14},
		{"指定した値", "tls_warn_days: 30\n", 30},
		{"0 で期限前の警告なし", "tls_warn_days: 0\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(tt.yaml + targets))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TLSWarnDays != tt.want {
				t.Errorf("TLSWarnDays = %d, want %d", cfg.TLSWarnDays, tt.want)
			}
		})
	}
}

func TestParseDashboardListen(t *testing.T) {
	const targets = "targets:\n  - {name: nas, url: \"https://nas.local/\", interval: 30s}\n"
	tests := []struct{ name, yaml, want string }{
		{"dashboard を省略すると既定値", "", "127.0.0.1:8080"},
		{"listen を省略すると既定値", "dashboard: {}\n", "127.0.0.1:8080"},
		{"指定した値", "dashboard:\n  listen: 0.0.0.0:9090\n", "0.0.0.0:9090"},
		{"IPv6", "dashboard:\n  listen: \"[::1]:8080\"\n", "[::1]:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(tt.yaml + targets))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Dashboard.Listen != tt.want {
				t.Errorf("Dashboard.Listen = %q, want %q", cfg.Dashboard.Listen, tt.want)
			}
		})
	}
}

func TestParseWebhook(t *testing.T) {
	const targets = "targets:\n  - {name: nas, url: \"https://nas.local/\", interval: 30s}\n"
	tests := []struct {
		name, yaml  string
		wantURL     string // 空なら通知なし
		wantTimeout time.Duration
	}{
		{"webhook を省略すると無効", "", "", 5 * time.Second},
		{"url が空なら無効", "webhook: {url: \"\"}\n", "", 5 * time.Second},
		{"url の値なしも無効", "webhook:\n  url:\n", "", 5 * time.Second},
		{"url だけ", "webhook: {url: \"https://hooks.example.com/x\"}\n", "https://hooks.example.com/x", 5 * time.Second},
		{"timeout も指定", "webhook: {url: \"https://hooks.example.com/x\", timeout: 2s}\n", "https://hooks.example.com/x", 2 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(tt.yaml + targets))
			if err != nil {
				t.Fatal(err)
			}
			var got string
			if cfg.Webhook.URL != nil {
				got = cfg.Webhook.URL.String()
			}
			if got != tt.wantURL || cfg.Webhook.Timeout != tt.wantTimeout {
				t.Errorf("Webhook = %q, %s, want %q, %s", got, cfg.Webhook.Timeout, tt.wantURL, tt.wantTimeout)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	// target は、指定した 3 行だけを持つ対象 1 件の設定を作る。
	target := func(name, url, interval string) string {
		return "targets:\n  - " + name + "\n    " + url + "\n    " + interval + "\n"
	}
	const (
		okName      = "name: nas"
		okURL       = "url: https://nas.local/"
		okInterval  = "interval: 30s"
		label       = `1 番目の対象 "nas"（2 行目）: `
		badFormat   = " は間隔として解釈できません（単位を付けて 30s、1m のように書いてください）"
		badScheme   = label + "url: http:// または https:// で始まる URL にしてください"
		badWarnDays = "tls_warn_days: 0 以上の整数（日数）で書いてください（1 行目、例: 14）"
		badListen   = "dashboard: listen: 「アドレス:ポート」の形で書いてください（1 行目、例: 127.0.0.1:8080）"
		badTimeout  = "webhook: timeout: 0 より大きい時間を、単位を付けて書いてください（1 行目、例: 5s）"
		badURL      = label + "url: URL として解釈できません（例: https://nas.local:5001/）"
	)

	tests := []struct {
		name string
		yaml string
		want []string
	}{
		{"空ファイル", "", []string{"targets: 必須です（設定が空です）"}},
		{"targets なし", "{}", []string{"targets: 必須です"}},
		{"targets が空リスト", "targets: []", []string{"targets: 監視対象を 1 件以上書いてください"}},
		{"targets がリストでない", "targets: nas", []string{"targets: 「- name: ...」の形のリストで書いてください（1 行目）"}},

		{"name なし", target("# なし", okURL, okInterval), []string{"1 番目の対象（3 行目）: name: 必須です"}},
		{"name が空白だけ", target(`name: " "`, okURL, okInterval), []string{"1 番目の対象（2 行目）: name: 必須です（空になっています）"}},
		{"url なし", target(okName, "", okInterval), []string{label + "url: 必須です"}},
		{"interval なし", target(okName, okURL, ""), []string{label + "interval: 必須です"}},
		{"interval の値なし", target(okName, okURL, "interval:"), []string{label + "interval: 必須です"}},

		{"url のスキームなし", target(okName, "url: nas.local", okInterval), []string{badScheme}},
		{"url が http 以外", target(okName, "url: ftp://nas.local/", okInterval), []string{badScheme}},
		{"url のホストなし", target(okName, "url: https:///health", okInterval), []string{label + "url: ホスト名がありません（例: https://nas.local:5001/）"}},
		{"url のポート範囲外", target(okName, "url: https://nas.local:70000/", okInterval), []string{label + "url: ポート番号は 1〜65535 の範囲にしてください"}},
		{"壊れた url の認証情報を出さない", target(okName, "url: https://user:dummy@nas.local:abc/", okInterval), []string{badURL}},
		{"url がリスト", target(okName, "url: [https://nas.local/]", okInterval), []string{label + "url: リストなどではなく 1 つの値で書いてください"}},

		{"interval の単位なし", target(okName, okURL, "interval: 30"), []string{label + `interval: "30"` + badFormat}},
		{"interval が文字列", target(okName, okURL, "interval: often"), []string{label + `interval: "often"` + badFormat}},
		{"interval がゼロ", target(okName, okURL, "interval: 0s"), []string{label + `interval: "0s" は使えません。0 より大きい間隔にしてください`}},
		{"interval が負", target(okName, okURL, "interval: -5s"), []string{label + `interval: "-5s" は使えません。0 より大きい間隔にしてください`}},

		{"tls_warn_days が負", "tls_warn_days: -1\n" + target(okName, okURL, okInterval), []string{badWarnDays}},
		{"tls_warn_days が小数", "tls_warn_days: 1.5\n" + target(okName, okURL, okInterval), []string{badWarnDays}},
		{"tls_warn_days に単位", "tls_warn_days: 14d\n" + target(okName, okURL, okInterval), []string{badWarnDays}},
		{"tls_warn_days の値なし", "tls_warn_days:\n" + target(okName, okURL, okInterval), []string{badWarnDays}},
		{"tls_warn_days がリスト", "tls_warn_days: [14]\n" + target(okName, okURL, okInterval), []string{badWarnDays}},
		{"tls_warn_days と targets の誤りを両方集める", "tls_warn_days: -1", []string{badWarnDays, "targets: 必須です"}},

		{"listen のアドレスなし", "dashboard: {listen: 8080}\n" + target(okName, okURL, okInterval), []string{badListen}},
		{"listen のポート範囲外", "dashboard: {listen: \"127.0.0.1:70000\"}\n" + target(okName, okURL, okInterval), []string{badListen}},
		{"listen のポート 0", "dashboard: {listen: \"127.0.0.1:0\"}\n" + target(okName, okURL, okInterval), []string{badListen}},
		{"listen の値なし", "dashboard: {listen: }\n" + target(okName, okURL, okInterval), []string{badListen}},
		{"listen がリスト", "dashboard: {listen: [\"127.0.0.1:8080\"]}\n" + target(okName, okURL, okInterval), []string{badListen}},
		{"dashboard の値なし", "dashboard:\n" + target(okName, okURL, okInterval), []string{
			"dashboard: 「項目: 値」の形で書いてください（使える項目: listen）",
		}},

		{"webhook.url のスキームなし", "webhook: {url: hooks.example.com/dummy}\n" + target(okName, okURL, okInterval), []string{
			"webhook: url: http:// または https:// で始まる URL にしてください（1 行目）",
		}},
		{"壊れた webhook.url の値を出さない", "webhook: {url: \"https://hooks.example.com:abc/dummy\"}\n" + target(okName, okURL, okInterval), []string{
			"webhook: url: URL として解釈できません（例: https://nas.local:5001/）（1 行目）",
		}},
		{"webhook.url がリスト", "webhook: {url: [\"https://hooks.example.com/\"]}\n" + target(okName, okURL, okInterval), []string{
			"webhook: url: リストなどではなく 1 つの値で書いてください（1 行目）",
		}},
		{"webhook.timeout の単位なし", "webhook: {timeout: 5}\n" + target(okName, okURL, okInterval), []string{badTimeout}},
		{"webhook.timeout がゼロ", "webhook: {timeout: 0s}\n" + target(okName, okURL, okInterval), []string{badTimeout}},
		{"webhook に URL を直接書いた", "webhook: https://hooks.example.com/dummy\n" + target(okName, okURL, okInterval), []string{
			"webhook: 「項目: 値」の形で書いてください（使える項目: url, timeout）",
		}},
		{"webhook.url のポート範囲外", "webhook: {url: \"https://SECRET.example:70000/tok\"}\n" + target(okName, okURL, okInterval), []string{
			"webhook: url: ポート番号は 1〜65535 の範囲にしてください（1 行目）",
		}},
		{"webhook の url: の後の空白忘れ", "webhook: {url:https://SECRET.example/tok, timeout: 5s}\n" + target(okName, okURL, okInterval), []string{
			"webhook: 不明な項目があります（1 行目、使える項目: url, timeout）",
		}},
		{"webhook の項目名に URL を書いた", "webhook:\n  https://SECRET.example/tok: x\n" + target(okName, okURL, okInterval), []string{
			"webhook: 不明な項目があります（2 行目、使える項目: url, timeout）",
		}},
		{"webhook の字下げ忘れで URL が最上位の項目名になった", "webhook: {}\nhttps://SECRET.example/tok: x\n" + target(okName, okURL, okInterval), []string{
			"設定全体: 不明な項目があります（2 行目、使える項目: targets, tls_warn_days, dashboard, webhook）",
		}},
		{"対象の url: の後の空白忘れ", "targets:\n  - {name: nas, url:https://user:dummy@SECRET.example/, interval: 30s}\n", []string{
			label + "不明な項目があります（2 行目、使える項目: name, url, interval）",
			label + "url: 必須です",
		}},

		{"項目名の打ち間違い", target(okName, okURL, "intervall: 30s"), []string{
			label + `"intervall" は不明な項目です（4 行目、使える項目: name, url, interval）`,
			label + "interval: 必須です",
		}},
		{"項目の二重定義", target(okName, okURL, okInterval+"\n    interval: 1m"), []string{
			label + "interval: 同じ項目が 2 回書かれています（5 行目）",
		}},
		{"名前の重複", `
targets:
  - {name: nas, url: "https://nas.local/", interval: 30s}
  - {name: blog, url: "https://blog.example.com/", interval: 30s}
  - {name: nas, url: "https://nas2.local/", interval: 30s}
`, []string{`3 番目の対象 "nas"（5 行目）: name: 1 番目の対象と名前が重複しています`}},
		{"複数の誤りを全件集める", `
targets:
  - just-a-string
  - name: nas
    url: nas.local
    interval: 30
  - url: https://blog.example.com/
`, []string{
			"1 番目の対象（3 行目）: 「項目: 値」の形で書いてください（使える項目: name, url, interval）",
			`2 番目の対象 "nas"（4 行目）: url: http:// または https:// で始まる URL にしてください`,
			`2 番目の対象 "nas"（4 行目）: interval: "30"` + badFormat,
			"3 番目の対象（7 行目）: name: 必須です",
			"3 番目の対象（7 行目）: interval: 必須です",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.yaml))
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("err = %v, want *ValidationError", err)
			}
			if strings.Contains(err.Error(), "SECRET.example") {
				t.Errorf("エラー文に URL が含まれています: %v", err)
			}
			if !slices.Equal(ve.Problems, tt.want) {
				t.Errorf("問題一覧が違います\n got: %s\nwant: %s",
					strings.Join(ve.Problems, "\n      "), strings.Join(tt.want, "\n      "))
			}
		})
	}
}

func TestParseRejectsUnreadableYAML(t *testing.T) {
	tests := []struct{ name, yaml, want string }{
		{"構文エラー", "targets: [", "YAML として読み込めません"},
		{"複数ドキュメント", "targets: []\n---\ntargets: []\n", "YAML ドキュメントは 1 つだけ"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q を含む", err, tt.want)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "config.yaml"))
	if err == nil || !strings.Contains(err.Error(), "見つかりません") {
		t.Errorf("err = %v, want 見つからない旨のエラー", err)
	}
}

func TestRedactedURL(t *testing.T) {
	tests := []struct{ name, url, want string }{
		{"ホスト名だけ", "https://nas.local", "https://nas.local"},
		{"ポート", "http://nas.local:5001/", "http://nas.local:5001"},
		{"IPv6", "http://[::1]:8080/health", "http://[::1]:8080"},
		{"パス", "https://nas.local/hooks/dummy", "https://nas.local"},
		{"エスケープを含むパス", "https://nas.local/dum%2Fmy", "https://nas.local"},
		{"パスワード", "https://user:dummy@nas.local/", "https://nas.local"},
		{"ユーザー名だけのトークン", "https://dummy@nas.local/", "https://nas.local"},
		{"クエリ", "https://nas.local/?token=dummy&v=1", "https://nas.local"},
		{"名前のないクエリ", "https://nas.local?dummy", "https://nas.local"},
		{"フラグメント", "https://nas.local/#dum%2Fmy", "https://nas.local"},
		{"すべて", "https://user:dummy@nas.local:5001/dummy?token=dummy#dummy", "https://nas.local:5001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := parseURL(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			if got := (Target{URL: u}).RedactedURL(); got != tt.want {
				t.Errorf("RedactedURL() = %q, want %q", got, tt.want)
			}
			if u.String() != tt.url {
				t.Errorf("元の URL が変わっています: %q", u)
			}
		})
	}
}
