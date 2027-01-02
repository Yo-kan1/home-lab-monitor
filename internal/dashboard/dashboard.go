// Package dashboard は監視結果を 1 枚の HTML にして返す。
package dashboard

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

const (
	// refreshInterval はページを自動で読み直す間隔。
	// サンプル設定で最も短い監視間隔に合わせている。これより短くしても結果はほとんど変わらない。
	refreshInterval = 30 * time.Second

	// stripLimit は「○×」の並びで見せる履歴の件数。スマートフォンの幅でも 1 行に収まる数にする。
	stripLimit = 20
	// recentLimit は時刻や理由まで見せる履歴の件数。
	recentLimit = 5

	timeLayout = "01/02 15:04:05"
)

//go:embed index.html.tmpl
var indexHTML string

var indexTemplate = template.Must(template.New("index").Parse(indexHTML))

// Options は Handler の設定。
type Options struct {
	Snapshots   func() []monitor.Snapshot // 表示する状態。リクエストのたびに並行に呼ばれる
	TLSWarnDays int                       // 警告の理由として表示するしきい値。判定は monitor が行う
	Logger      *log.Logger
}

// Handler はダッシュボードの HTTP ハンドラを返す。
func Handler(opts Options) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		// 途中で失敗したときに壊れたページを返さないよう、書き出す前に組み立て終える。
		var buf bytes.Buffer
		if err := indexTemplate.Execute(&buf, newPage(opts.Snapshots(), opts.TLSWarnDays, time.Now())); err != nil {
			opts.Logger.Printf("ダッシュボードを表示できません: %v", err)
			http.Error(w, "ダッシュボードを表示できません", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.Write(buf.Bytes())
	})
	return mux
}

// badge は状態の表示。色だけに頼らないよう、必ず文字と組にする。
type badge struct {
	Class string // CSS のクラス名。good、warning、critical、unknown のどれか
	Label string
}

type page struct {
	RefreshSeconds int
	UpdatedAt      string
	Summary        badge
	Cards          []card
}

type card struct {
	Name      string
	Origin    string
	Status    badge
	CheckedAt string // 最後の確認時刻。まだなければ空
	Cert      *cert  // HTTPS でない対象では nil
	Strip     []entry
	Recent    []entry // 新しい順
}

type entry struct {
	Status  badge
	Mark    string // 幅の狭い並びで使う 1 文字の状態
	At      string
	Latency string
	Detail  string
}

type cert struct {
	Status  badge
	Days    string // 残り日数。分からないときは空
	Expires string // 期限。分からないときは空
	Reason  string
}

func newPage(snaps []monitor.Snapshot, warnDays int, now time.Time) page {
	p := page{
		RefreshSeconds: int(refreshInterval / time.Second),
		UpdatedAt:      now.Format("2006-01-02 15:04:05 MST"),
	}
	var down, certAlerts, unknown int
	for _, s := range snaps {
		c := newCard(s, warnDays)
		p.Cards = append(p.Cards, c)
		// 死活も証明書も確認前の対象は 1 件として数える（二重に数えない）。
		switch {
		case s.Status == monitor.StatusDown:
			down++
		case s.Status == monitor.StatusUnknown,
			s.Cert != nil && s.Cert.Status == monitor.CertUnknown:
			unknown++
		}
		if c.Cert != nil && (c.Cert.Status.Class == "warning" || c.Cert.Status.Class == "critical") {
			certAlerts++
		}
	}
	p.Summary = summarize(down, certAlerts, unknown)
	return p
}

func summarize(down, certAlerts, unknown int) badge {
	switch {
	case down > 0 && certAlerts > 0:
		return badge{"critical", fmt.Sprintf("DOWN %d 件・証明書の警告 %d 件", down, certAlerts)}
	case down > 0:
		return badge{"critical", fmt.Sprintf("DOWN %d 件", down)}
	case certAlerts > 0:
		return badge{"warning", fmt.Sprintf("証明書の警告 %d 件", certAlerts)}
	case unknown > 0:
		return badge{"unknown", fmt.Sprintf("確認中 %d 件", unknown)}
	default:
		return badge{"good", "すべて OK"}
	}
}

func newCard(s monitor.Snapshot, warnDays int) card {
	c := card{
		Name: s.Target.Name,
		// 認証なしで見られるページなので、トークンを含みうるパス以降と認証情報は出さない。
		Origin: s.Target.RedactedURL(),
		Status: statusBadge(s.Status),
	}
	for _, r := range s.History[max(0, len(s.History)-stripLimit):] {
		c.Strip = append(c.Strip, newEntry(r))
	}
	if n := len(c.Strip); n > 0 {
		c.CheckedAt = c.Strip[n-1].At
		c.Recent = slices.Clone(c.Strip[max(0, n-recentLimit):])
		slices.Reverse(c.Recent)
	}
	if s.Cert != nil {
		c.Cert = newCert(*s.Cert, warnDays)
	}
	return c
}

func newEntry(r monitor.Result) entry {
	e := entry{
		Status:  statusBadge(r.Status),
		Mark:    "○",
		At:      r.CheckedAt.Format(timeLayout),
		Latency: fmt.Sprintf("%d ms", r.Latency.Milliseconds()),
		Detail:  r.Error,
	}
	if r.Status == monitor.StatusDown {
		e.Mark = "×"
	}
	if e.Detail == "" {
		e.Detail = fmt.Sprintf("HTTP %d", r.StatusCode)
	}
	return e
}

func newCert(r monitor.CertResult, warnDays int) *cert {
	c := &cert{Status: certBadge(r.Status), Reason: r.Error}
	if !r.NotAfter.IsZero() {
		c.Expires = r.NotAfter.Local().Format("2006-01-02 15:04")
		if r.DaysLeft >= 0 {
			c.Days = fmt.Sprintf("残り %d 日", r.DaysLeft)
		}
	}
	if r.Status == monitor.CertWarning {
		reason := fmt.Sprintf("残り日数がしきい値の %d 日を下回っています", warnDays)
		if r.Error != "" {
			reason += "。" + r.Error
		}
		c.Reason = reason
	}
	return c
}

func statusBadge(s monitor.Status) badge {
	switch s {
	case monitor.StatusUp:
		return badge{"good", "OK"}
	case monitor.StatusDown:
		return badge{"critical", "DOWN"}
	default:
		return badge{"unknown", "確認中"}
	}
}

func certBadge(s monitor.CertStatus) badge {
	switch s {
	case monitor.CertOK:
		return badge{"good", "OK"}
	case monitor.CertWarning:
		return badge{"warning", "警告"}
	case monitor.CertExpired:
		return badge{"critical", "期限切れ"}
	case monitor.CertError:
		return badge{"critical", "エラー"}
	default:
		return badge{"unknown", "確認中"}
	}
}
