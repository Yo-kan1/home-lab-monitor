package dashboard

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

// 全体の状態は、重い順（DOWN、証明書の警告、確認中、OK）に選ぶ。DOWN と証明書の警告が重なるときは両方を併記する。
func TestSummarize(t *testing.T) {
	tests := []struct {
		name                     string
		down, certAlerts, unknwn int
		wantClass, wantLabel     string
	}{
		{"すべて OK", 0, 0, 0, "good", "すべて OK"},
		{"確認中", 0, 0, 2, "unknown", "確認中 2 件"},
		{"証明書の警告は確認中より優先", 0, 1, 2, "warning", "証明書の警告 1 件"},
		{"DOWN は確認中より優先", 3, 0, 2, "critical", "DOWN 3 件"},
		{"DOWN と証明書の警告", 1, 2, 5, "critical", "DOWN 1 件・証明書の警告 2 件"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summarize(tt.down, tt.certAlerts, tt.unknwn)
			if got.Class != tt.wantClass || got.Label != tt.wantLabel {
				t.Errorf("summarize = %+v, want %s / %q", got, tt.wantClass, tt.wantLabel)
			}
		})
	}
}

// 死活が up でも証明書が未確認なら「すべて OK」にしない。両方未確認の対象は 1 件と数える。DOWN・証明書の警告は従来どおり優先する。
func TestNewPageCertUnknown(t *testing.T) {
	mk := func(name string, st monitor.Status, cs monitor.CertStatus) monitor.Snapshot {
		s := newSnapshot(t, name, "https://"+name+".local/", st)
		s.Cert = &monitor.CertResult{Status: cs}
		return s
	}
	tests := []struct {
		name  string
		snaps []monitor.Snapshot
		want  string
	}{
		{"up かつ証明書未確認", []monitor.Snapshot{mk("a", monitor.StatusUp, monitor.CertUnknown)}, "確認中 1 件"},
		{"両方未確認は二重に数えない", []monitor.Snapshot{mk("a", monitor.StatusUnknown, monitor.CertUnknown)}, "確認中 1 件"},
		{"DOWN が優先", []monitor.Snapshot{mk("a", monitor.StatusDown, monitor.CertUnknown), mk("b", monitor.StatusUp, monitor.CertUnknown)}, "DOWN 1 件"},
		{"証明書の警告が優先", []monitor.Snapshot{mk("a", monitor.StatusUp, monitor.CertWarning), mk("b", monitor.StatusUp, monitor.CertUnknown)}, "証明書の警告 1 件"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := newPage(tt.snaps, 14, base).Summary.Label; got != tt.want {
				t.Errorf("Summary = %q, want %q", got, tt.want)
			}
		})
	}
}

// 対象が 0 件でも、全体の状態は「すべて OK」でページは崩れない。
func TestNoTargets(t *testing.T) {
	wantContains(t, render(t), "すべて OK")
}

func TestSecurityHeaders(t *testing.T) {
	h := request(t, http.MethodGet, "/").Header()
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP に %q がありません: %q", want, csp)
		}
	}
	// JavaScript も外部読み込みも使わない（README の「外部の CDN やフォントは使わない」の裏付け）。
	for _, bad := range []string{"script-src", "http://", "https://", "'unsafe-eval'"} {
		if strings.Contains(csp, bad) {
			t.Errorf("CSP に %q が含まれています: %q", bad, csp)
		}
	}
}

func TestNewEntry(t *testing.T) {
	tests := []struct {
		name             string
		r                monitor.Result
		wantMark, wantCl string
		wantDetail       string
		wantLatency      string
	}{
		{"up", monitor.Result{Status: monitor.StatusUp, StatusCode: 204, Latency: 1500 * time.Microsecond}, "○", "good", "HTTP 204", "1 ms"},
		{"1ms 未満は切り捨て", monitor.Result{Status: monitor.StatusUp, StatusCode: 200, Latency: 999 * time.Microsecond}, "○", "good", "HTTP 200", "0 ms"},
		{"応答つきの down", monitor.Result{Status: monitor.StatusDown, StatusCode: 503}, "×", "critical", "HTTP 503", "0 ms"},
		{"エラーがあれば HTTP コードより優先", monitor.Result{Status: monitor.StatusDown, Error: "接続エラー"}, "×", "critical", "接続エラー", "0 ms"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEntry(tt.r)
			if e.Mark != tt.wantMark || e.Status.Class != tt.wantCl || e.Detail != tt.wantDetail || e.Latency != tt.wantLatency {
				t.Errorf("newEntry = %+v", e)
			}
		})
	}
}

// 履歴の件数ごとの、並び（strip）・詳細（recent）・最終確認の表示。
func TestNewCardHistoryBoundaries(t *testing.T) {
	mk := func(n int) monitor.Snapshot {
		s := newSnapshot(t, "nas", "http://nas.local/", monitor.StatusUp)
		for i := range n {
			s.History = append(s.History, monitor.Result{
				CheckedAt: base.Add(time.Duration(i) * time.Minute), Status: monitor.StatusUp, StatusCode: 200,
			})
		}
		return s
	}
	tests := []struct {
		history, wantStrip, wantRecent int
		wantChecked                    bool
	}{
		{0, 0, 0, false},
		{1, 1, 1, true},
		{recentLimit, recentLimit, recentLimit, true},
		{recentLimit + 1, recentLimit + 1, recentLimit, true},
		{stripLimit, stripLimit, recentLimit, true},
		{stripLimit + 1, stripLimit, recentLimit, true},
		{monitor.HistoryLimit, stripLimit, recentLimit, true},
	}
	for _, tt := range tests {
		c := newCard(mk(tt.history), 14)
		if len(c.Strip) != tt.wantStrip || len(c.Recent) != tt.wantRecent || (c.CheckedAt != "") != tt.wantChecked {
			t.Errorf("履歴 %d 件: strip=%d recent=%d checked=%q, want strip=%d recent=%d",
				tt.history, len(c.Strip), len(c.Recent), c.CheckedAt, tt.wantStrip, tt.wantRecent)
		}
		if tt.history > 1 && c.Recent[0].At <= c.Recent[1].At {
			t.Errorf("履歴 %d 件: 詳細が新しい順ではありません: %s, %s", tt.history, c.Recent[0].At, c.Recent[1].At)
		}
	}
}

func TestNewCert(t *testing.T) {
	notAfter := base.Add(10 * 24 * time.Hour)
	wantExpires := notAfter.Local().Format("2006-01-02 15:04")
	tests := []struct {
		name                                          string
		r                                             monitor.CertResult
		wantClass, wantDays, wantExpires, wantReason string
	}{
		{"確認前", monitor.CertResult{Status: monitor.CertUnknown}, "unknown", "", "", ""},
		{"警告は理由にしきい値を入れる", monitor.CertResult{Status: monitor.CertWarning, NotAfter: notAfter, DaysLeft: 10},
			"warning", "残り 10 日", wantExpires, "残り日数がしきい値の 14 日を下回っています"},
		{"警告に検証エラーを添える", monitor.CertResult{Status: monitor.CertWarning, NotAfter: notAfter, DaysLeft: 10, Error: "自己署名"},
			"warning", "残り 10 日", wantExpires, "残り日数がしきい値の 14 日を下回っています。自己署名"},
		{"期限切れは日数を出さない", monitor.CertResult{Status: monitor.CertExpired, NotAfter: notAfter, DaysLeft: -3},
			"critical", "", wantExpires, ""},
		{"期限が分からなければ期限も日数も出さない", monitor.CertResult{Status: monitor.CertError, Error: "取得できません"},
			"critical", "", "", "取得できません"},
		{"検証エラーだけ（期限は十分）", monitor.CertResult{Status: monitor.CertError, NotAfter: notAfter, DaysLeft: 10, Error: "ホスト名の不一致"},
			"critical", "残り 10 日", wantExpires, "ホスト名の不一致"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCert(tt.r, 14)
			if c.Status.Class != tt.wantClass || c.Days != tt.wantDays || c.Expires != tt.wantExpires || c.Reason != tt.wantReason {
				t.Errorf("newCert = %+v", c)
			}
		})
	}
}

func TestBadges(t *testing.T) {
	statuses := []struct {
		s    monitor.Status
		want badge
	}{
		{monitor.StatusUp, badge{"good", "OK"}},
		{monitor.StatusDown, badge{"critical", "DOWN"}},
		{monitor.StatusUnknown, badge{"unknown", "確認中"}},
		{monitor.Status("想定外"), badge{"unknown", "確認中"}}, // 想定外の値でも、色だけに頼らない文字つきで出す
	}
	for _, tt := range statuses {
		if got := statusBadge(tt.s); got != tt.want {
			t.Errorf("statusBadge(%q) = %+v, want %+v", tt.s, got, tt.want)
		}
	}
	certs := []struct {
		s    monitor.CertStatus
		want badge
	}{
		{monitor.CertOK, badge{"good", "OK"}},
		{monitor.CertWarning, badge{"warning", "警告"}},
		{monitor.CertExpired, badge{"critical", "期限切れ"}},
		{monitor.CertError, badge{"critical", "エラー"}},
		{monitor.CertUnknown, badge{"unknown", "確認中"}},
	}
	for _, tt := range certs {
		if got := certBadge(tt.s); got != tt.want {
			t.Errorf("certBadge(%q) = %+v, want %+v", tt.s, got, tt.want)
		}
	}
}
