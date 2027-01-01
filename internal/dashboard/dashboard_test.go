package dashboard

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

var base = time.Date(2026, 12, 17, 9, 0, 0, 0, time.Local)

func newSnapshot(t *testing.T, name, rawURL string, status monitor.Status) monitor.Snapshot {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return monitor.Snapshot{Target: config.Target{Name: name, URL: u, Interval: time.Minute}, Status: status}
}

func request(t *testing.T, method, path string, snaps ...monitor.Snapshot) *httptest.ResponseRecorder {
	t.Helper()
	h := Handler(Options{
		Snapshots:   func() []monitor.Snapshot { return snaps },
		TLSWarnDays: 14,
		Logger:      log.New(io.Discard, "", 0),
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func render(t *testing.T, snaps ...monitor.Snapshot) string {
	t.Helper()
	rec := request(t, http.MethodGet, "/", snaps...)
	if rec.Code != http.StatusOK {
		t.Fatalf("ステータスコード = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", got)
	}
	return rec.Body.String()
}

func wantContains(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("HTML に %q がありません", want)
		}
	}
	if t.Failed() {
		t.Log(body)
	}
}

func TestPage(t *testing.T) {
	nas := newSnapshot(t, "nas", "https://nas.local:5001/", monitor.StatusUp)
	nas.History = []monitor.Result{{CheckedAt: base, Status: monitor.StatusUp, StatusCode: 200, Latency: 12 * time.Millisecond}}
	nas.Cert = &monitor.CertResult{Status: monitor.CertWarning, NotAfter: base.Add(13 * 24 * time.Hour), DaysLeft: 13}
	pi := newSnapshot(t, "raspberry-pi", "http://pi.local:8080/health", monitor.StatusDown)
	pi.History = []monitor.Result{{CheckedAt: base, Status: monitor.StatusDown, Latency: 10 * time.Second, Error: "タイムアウト（上限 10s）"}}

	wantContains(t, render(t, nas, pi),
		`<meta name="viewport" content="width=device-width, initial-scale=1">`,
		`<meta http-equiv="refresh" content="30">`,
		"DOWN 1 件・証明書の警告 1 件",
		"<h2>nas</h2>", `<span class="badge good">OK</span>`, "https://nas.local:5001",
		"12/17 09:00:00", "12 ms", "HTTP 200",
		`<span class="badge warning">警告</span>`, "残り 13 日", "期限 2026-12-30 09:00", "しきい値の 14 日を下回っています",
		"<h2>raspberry-pi</h2>", `<span class="badge critical">DOWN</span>`, "10000 ms", "タイムアウト（上限 10s）", "対象外（HTTP）",
	)
}

// lang は読み上げの言語を決め、title は総合状態をタブ名や履歴で先に見せる。どちらも壊れると気づきにくいので固定する。
func TestLangAndTitle(t *testing.T) {
	up := newSnapshot(t, "nas", "http://nas.local/", monitor.StatusUp)
	down := newSnapshot(t, "pi", "http://pi.local/", monitor.StatusDown)
	unknown := newSnapshot(t, "pi", "http://pi.local/", monitor.StatusUnknown)
	tests := []struct {
		name  string
		snaps []monitor.Snapshot
		title string
	}{
		{"すべて OK", []monitor.Snapshot{up}, "すべて OK"},
		{"DOWN", []monitor.Snapshot{up, down}, "DOWN 1 件"},
		{"確認中", []monitor.Snapshot{unknown}, "確認中 1 件"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := render(t, tt.snaps...)
			wantContains(t, body,
				`<html lang="ja">`,
				"<title>"+tt.title+" - home-lab-monitor</title>",
			)
		})
	}
}

func TestCert(t *testing.T) {
	notAfter := base.Add(60 * 24 * time.Hour)
	tests := []struct {
		name          string
		cert          monitor.CertResult
		want          []string
		wantDaysShown bool
	}{
		{"確認中", monitor.CertResult{Status: monitor.CertUnknown},
			[]string{`<span class="badge unknown">確認中</span>`}, false},
		{"正常", monitor.CertResult{Status: monitor.CertOK, NotAfter: notAfter, DaysLeft: 60},
			[]string{"すべて OK", "残り 60 日"}, true},
		{"当日", monitor.CertResult{Status: monitor.CertWarning, NotAfter: notAfter, DaysLeft: 0, Error: "検証エラー"},
			[]string{"証明書の警告 1 件", "残り 0 日", "下回っています。検証エラー"}, true},
		{"期限切れ", monitor.CertResult{Status: monitor.CertExpired, NotAfter: notAfter, DaysLeft: -1},
			[]string{"証明書の警告 1 件", "期限切れ", "期限 2027-02-15 09:00"}, false},
		{"取得失敗", monitor.CertResult{Status: monitor.CertError, Error: "証明書を取得できません"},
			[]string{"証明書の警告 1 件", "エラー", "証明書を取得できません"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSnapshot(t, "nas", "https://nas.local/", monitor.StatusUp)
			s.Cert = &tt.cert
			body := render(t, s)
			wantContains(t, body, tt.want...)
			if got := strings.Contains(body, "<strong>残り "); got != tt.wantDaysShown {
				t.Errorf("残り日数の表示 = %t, want %t", got, tt.wantDaysShown)
			}
		})
	}
}

func TestHistoryShowsLatest(t *testing.T) {
	s := newSnapshot(t, "nas", "http://nas.local/", monitor.StatusUp)
	for i := range stripLimit + 1 {
		s.History = append(s.History, monitor.Result{
			CheckedAt: base.Add(time.Duration(i) * time.Minute), Status: monitor.StatusUp, StatusCode: 200,
		})
	}
	body := render(t, s)
	if got := strings.Count(body, ">○</li>"); got != stripLimit {
		t.Errorf("並びの件数 = %d, want %d", got, stripLimit)
	}
	if strings.Contains(body, "09:00:00") {
		t.Error("上限を超えた最も古い結果が表示されています")
	}
	if got := strings.Count(body, `<li class="line">`); got != recentLimit {
		t.Errorf("詳細の件数 = %d, want %d", got, recentLimit)
	}
	wantContains(t, body, "最終確認 12/17 09:20:00")
	if strings.Index(body, "<span>12/17 09:20:00") > strings.Index(body, "<span>12/17 09:19:00") {
		t.Error("詳細が新しい順に並んでいません")
	}
}

// 履歴の並びは ○ / × と色だけでなく、読み上げ用に時刻・OK / DOWN の文字・応答時間・詳細も持つ（title と同じ内容）。
func TestHistoryHasAccessibleLabels(t *testing.T) {
	s := newSnapshot(t, "nas", "http://nas.local/", monitor.StatusDown)
	s.History = []monitor.Result{
		{CheckedAt: base, Status: monitor.StatusUp, StatusCode: 200, Latency: 120 * time.Millisecond},
		{CheckedAt: base.Add(time.Minute), Status: monitor.StatusDown, Error: "接続エラー", Latency: 3500 * time.Millisecond},
	}
	wantContains(t, render(t, s),
		`aria-label="12/17 09:00:00 OK 120 ms HTTP 200"`,
		`aria-label="12/17 09:01:00 DOWN 3500 ms 接続エラー"`,
		">○</li>", ">×</li>")
}

func TestBeforeFirstCheck(t *testing.T) {
	wantContains(t, render(t, newSnapshot(t, "nas", "http://nas.local/", monitor.StatusUnknown)),
		"確認中 1 件", "まだ確認が終わっていません")
}

func TestEscapesAndHidesSecrets(t *testing.T) {
	body := render(t, newSnapshot(t, "<script>x</script>",
		"https://user:dummy-secret@nas.local/dummy-secret?token=dummy-secret#dummy-secret", monitor.StatusUp))
	if strings.Contains(body, "<script>") {
		t.Error("対象名がエスケープされていません")
	}
	if strings.Contains(body, "dummy-secret") || strings.Contains(body, "user") {
		t.Error("URL の秘密が含まれています")
	}
	wantContains(t, body, "https://nas.local<")
}

// 対象ごとのカードは設定ファイルの順に並ぶ。ステータスが重さ順にも軽さ順にもならない入力（重さは DOWN > 確認中 > OK）で、描画の順序が入力順のままかを確かめる。
// 名前はアルファベット順（名前順）とも逆順とも違う並びにしてあるが、この入力で検出できるのは「入力順から変わる並べ替え」だけ。
func TestCardOrder(t *testing.T) {
	body := render(t,
		newSnapshot(t, "zeta", "http://zeta.local/", monitor.StatusUp),
		newSnapshot(t, "alpha", "http://alpha.local/", monitor.StatusDown),
		newSnapshot(t, "mid", "http://mid.local/", monitor.StatusUnknown),
	)
	prev := -1
	for _, name := range []string{"zeta", "alpha", "mid"} {
		heading := "<h2>" + name + "</h2>"
		i := strings.Index(body, heading)
		if i < 0 {
			t.Fatalf("HTML に %q がありません", heading)
		}
		if i <= prev {
			t.Errorf("カードの順序が入力順と一致しません: %q の位置 = %d, 直前のカードより後ろである必要があります (%d)", name, i, prev)
		}
		prev = i
	}
}

func TestRoutes(t *testing.T) {
	if got := request(t, http.MethodGet, "/other").Code; got != http.StatusNotFound {
		t.Errorf("GET /other = %d, want 404", got)
	}
	if got := request(t, http.MethodPost, "/").Code; got != http.StatusMethodNotAllowed {
		t.Errorf("POST / = %d, want 405", got)
	}
}
