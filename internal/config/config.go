// Package config は監視対象の設定ファイル（YAML）を読み込み、検証する。
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// defaultTLSWarnDays は tls_warn_days を省略したときの値。
const defaultTLSWarnDays = 14

// defaultDashboardListen は dashboard.listen を省略したときの値。
// ダッシュボードには認証がないため、明示されないかぎり外部へ公開しない。
const defaultDashboardListen = "127.0.0.1:8080"

// defaultWebhookTimeout は webhook.timeout を省略したときの値。
const defaultWebhookTimeout = 5 * time.Second

// Config は検証済みの設定。
type Config struct {
	Targets     []Target
	TLSWarnDays int // 証明書の残り日数がこれを下回ったら警告する
	Dashboard   Dashboard
	Webhook     Webhook
}

// Dashboard はダッシュボードの設定。
type Dashboard struct {
	Listen string // 待ち受ける「アドレス:ポート」
}

// Webhook は通知の送信先の設定。URL は秘密を含みうるため、どの部分もログに出さないこと。
type Webhook struct {
	URL     *url.URL      // nil なら通知しない
	Timeout time.Duration // 送信 1 回にかける時間の上限
}

// Target は監視対象 1 件。
type Target struct {
	Name     string
	URL      *url.URL
	Interval time.Duration
}

// RedactedURL はログや画面に出せる形の URL を、スキームとホスト名（とポート）だけで返す。
// 認証情報・パス・クエリ・フラグメントは、どの部分が秘密か決められないため丸ごと落とす。
// 同じホストの対象は区別できないので、識別には重複のない Name を使うこと。
func (t Target) RedactedURL() string {
	return (&url.URL{Scheme: t.URL.Scheme, Host: t.URL.Host}).String()
}

// ValidationError は設定ファイルで見つかった問題をまとめて持つ。
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("設定に %d 件の誤りがあります:\n  - %s",
		len(e.Problems), strings.Join(e.Problems, "\n  - "))
}

// Load は path の設定ファイルを読み込んで検証する。
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("設定ファイル %s が見つかりません（config.example.yaml をコピーして作成してください）: %w", path, err)
		}
		return nil, fmt.Errorf("設定ファイル %s を開けません: %w", path, err)
	}
	defer f.Close()

	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("設定ファイル %s: %w", path, err)
	}
	return cfg, nil
}

// Parse は YAML を読み込んで検証する。
// 内容の誤りは最初の 1 件で止めず、全件を *ValidationError にまとめて返す。
func Parse(r io.Reader) (*Config, error) {
	dec := yaml.NewDecoder(r)
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &ValidationError{Problems: []string{"targets: 必須です（設定が空です）"}}
		}
		return nil, fmt.Errorf("YAML として読み込めません: %w", err)
	}
	// 2 つ目以降のドキュメントを黙って無視すると、監視漏れに気づけない。
	if err := dec.Decode(new(yaml.Node)); err == nil {
		return nil, errors.New("YAML ドキュメントは 1 つだけにしてください（--- で区切られています）")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("YAML として読み込めません: %w", err)
	}

	var p parser
	cfg := p.config(doc.Content[0])
	if len(p.problems) > 0 {
		return nil, &ValidationError{Problems: p.problems}
	}
	return cfg, nil
}

// parser は YAML ノードを直接たどり、見つけた問題をためていく。
// 構造体へのデコードと違い、型の誤りがある対象も何番目・何行目かを示せる。
type parser struct {
	problems []string
}

func (p *parser) addf(format string, args ...any) {
	p.problems = append(p.problems, fmt.Sprintf(format, args...))
}

func (p *parser) config(root *yaml.Node) *Config {
	fields, ok := p.mapping("設定全体", root, "targets", "tls_warn_days", "dashboard", "webhook")
	if !ok {
		return nil
	}
	cfg := &Config{
		TLSWarnDays: p.tlsWarnDays(fields["tls_warn_days"]),
		Dashboard:   p.dashboard(fields["dashboard"]),
		Webhook:     p.webhook(fields["webhook"]),
	}
	list := fields["targets"]
	if isNull(list) {
		p.addf("targets: 必須です")
		return nil
	}
	if list.Kind != yaml.SequenceNode {
		p.addf("targets: 「- name: ...」の形のリストで書いてください（%d 行目）", list.Line)
		return nil
	}
	if len(list.Content) == 0 {
		p.addf("targets: 監視対象を 1 件以上書いてください")
		return nil
	}

	firstByName := map[string]int{}
	for i, n := range list.Content {
		cfg.Targets = append(cfg.Targets, p.target(i+1, n, firstByName))
	}
	return cfg
}

// tlsWarnDays は、項目そのものがなければ既定値を返す。
// 値だけが空のときは書き忘れの可能性があるため、既定値にせずエラーにする。
func (p *parser) tlsWarnDays(n *yaml.Node) int {
	if n == nil {
		return defaultTLSWarnDays
	}
	days, err := strconv.Atoi(n.Value) // リストなどの Value は空なので、ここでエラーになる。
	if err != nil || days < 0 {
		p.addf("tls_warn_days: 0 以上の整数（日数）で書いてください（%d 行目、例: 14）", n.Line)
	}
	return days
}

// dashboard も、項目そのものがないときだけ既定値を使う。
func (p *parser) dashboard(n *yaml.Node) Dashboard {
	d := Dashboard{Listen: defaultDashboardListen}
	if n == nil {
		return d
	}
	fields, ok := p.mapping("dashboard", n, "listen")
	if !ok || fields["listen"] == nil {
		return d
	}
	listen := fields["listen"]
	d.Listen = strings.TrimSpace(listen.Value) // リストなどの Value は空なので、下でエラーになる。
	_, port, err := net.SplitHostPort(d.Listen)
	if err == nil {
		var portNum uint64
		portNum, err = strconv.ParseUint(port, 10, 16)
		if err == nil && portNum == 0 {
			// 内部用のエラー文言。利用者には表示されず、下の固定メッセージに置き換わる。
			err = errors.New("ポート 0 は使えない") // 空きポートが選ばれ、利用者が URL を知れなくなるため。
		}
	}
	if err != nil {
		p.addf("dashboard: listen: 「アドレス:ポート」の形で書いてください（%d 行目、例: %s）", listen.Line, defaultDashboardListen)
	}
	return d
}

// webhook は、url がないか空なら通知なしとする。エラーに url の値は載せない。
func (p *parser) webhook(n *yaml.Node) Webhook {
	w := Webhook{Timeout: defaultWebhookTimeout}
	if n == nil {
		return w
	}
	fields, ok := p.mapping("webhook", n, "url", "timeout")
	if !ok {
		return w
	}
	if u := fields["url"]; u != nil {
		if s := strings.TrimSpace(u.Value); u.Kind != yaml.ScalarNode {
			p.addf("webhook: url: リストなどではなく 1 つの値で書いてください（%d 行目）", u.Line)
		} else if s != "" && !isNull(u) {
			parsed, err := parseURL(s)
			if err != nil {
				p.addf("webhook: url: %v（%d 行目）", err, u.Line)
			}
			w.URL = parsed
		}
	}
	if t := fields["timeout"]; t != nil {
		d, err := time.ParseDuration(t.Value) // リストなどの Value は空なので、ここでエラーになる。
		if err != nil || d <= 0 {
			p.addf("webhook: timeout: 0 より大きい時間を、単位を付けて書いてください（%d 行目、例: 5s）", t.Line)
		}
		w.Timeout = d
	}
	return w
}

// target は num 番目（1 始まり）の監視対象を読む。
// firstByName は、名前からそれが最初に現れた番号を引く表。
func (p *parser) target(num int, n *yaml.Node, firstByName map[string]int) Target {
	label := fmt.Sprintf("%d 番目の対象（%d 行目）", num, n.Line)
	if m := resolve(n); m.Kind == yaml.MappingNode {
		// 先に名前を拾い、以降のすべてのメッセージに添える。
		for i := 0; i+1 < len(m.Content); i += 2 {
			v := resolve(m.Content[i+1])
			if m.Content[i].Value == "name" && v.Kind == yaml.ScalarNode && strings.TrimSpace(v.Value) != "" {
				label = fmt.Sprintf("%d 番目の対象 %q（%d 行目）", num, strings.TrimSpace(v.Value), n.Line)
				break
			}
		}
	}

	var t Target
	fields, ok := p.mapping(label, n, "name", "url", "interval")
	if !ok {
		return t
	}

	if name, ok := p.required(label, "name", fields); ok {
		if first, dup := firstByName[name]; dup {
			p.addf("%s: name: %d 番目の対象と名前が重複しています", label, first)
		} else {
			firstByName[name] = num
		}
		t.Name = name
	}
	if s, ok := p.required(label, "url", fields); ok {
		u, err := parseURL(s)
		if err != nil {
			p.addf("%s: url: %v", label, err)
		}
		t.URL = u
	}
	if s, ok := p.required(label, "interval", fields); ok {
		d, err := parseInterval(s)
		if err != nil {
			p.addf("%s: interval: %v", label, err)
		}
		t.Interval = d
	}
	return t
}

// mapping はマッピングの各項目を取り出し、未知の項目と二重定義を報告する。
// 「url:https://...」のような空白忘れでは URL が項目名になる。そのため webhook の未知の項目名と、
// ほかの場所でも「:」を含む項目名は、エラーに載せない。
func (p *parser) mapping(label string, n *yaml.Node, known ...string) (map[string]*yaml.Node, bool) {
	n = resolve(n)
	if n.Kind != yaml.MappingNode {
		p.addf("%s: 「項目: 値」の形で書いてください（使える項目: %s）", label, strings.Join(known, ", "))
		return nil, false
	}
	fields := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key := n.Content[i]
		switch {
		case !slices.Contains(known, key.Value) && (label == "webhook" || strings.Contains(key.Value, ":")):
			p.addf("%s: 不明な項目があります（%d 行目、使える項目: %s）", label, key.Line, strings.Join(known, ", "))
		case !slices.Contains(known, key.Value):
			p.addf("%s: %q は不明な項目です（%d 行目、使える項目: %s）", label, key.Value, key.Line, strings.Join(known, ", "))
		case fields[key.Value] != nil:
			p.addf("%s: %s: 同じ項目が 2 回書かれています（%d 行目）", label, key.Value, key.Line)
		default:
			fields[key.Value] = resolve(n.Content[i+1])
		}
	}
	return fields, true
}

// required は必須の文字列項目を取り出す。前後の空白は除く。
func (p *parser) required(label, key string, fields map[string]*yaml.Node) (string, bool) {
	n := fields[key]
	if isNull(n) {
		p.addf("%s: %s: 必須です", label, key)
		return "", false
	}
	if n.Kind != yaml.ScalarNode {
		p.addf("%s: %s: リストなどではなく 1 つの値で書いてください", label, key)
		return "", false
	}
	s := strings.TrimSpace(n.Value)
	if s == "" {
		p.addf("%s: %s: 必須です（空になっています）", label, key)
		return "", false
	}
	return s, true
}

// parseURL のエラーには、秘密が含まれうる URL のどの部分も載せない。
func parseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, errors.New("URL として解釈できません（例: https://nas.local:5001/）")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("http:// または https:// で始まる URL にしてください")
	}
	if u.Hostname() == "" {
		return nil, errors.New("ホスト名がありません（例: https://nas.local:5001/）")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, errors.New("ポート番号は 1〜65535 の範囲にしてください")
		}
	}
	return u, nil
}

func parseInterval(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%q は間隔として解釈できません（単位を付けて 30s、1m のように書いてください）", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%q は使えません。0 より大きい間隔にしてください", s)
	}
	return d, nil
}

// resolve は YAML のエイリアス（*name）を参照先のノードに置き換える。
func resolve(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func isNull(n *yaml.Node) bool {
	return n == nil || n.Tag == "!!null"
}
