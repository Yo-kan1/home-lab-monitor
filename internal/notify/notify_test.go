package notify

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

// receiver は受け取った通知を記録する、テスト用の送信先。
type receiver struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
}

// newReceiver は、num 回目（1 始まり）の受信に respond で応答する送信先を作る。nil なら 200 を返す。
func newReceiver(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, num int)) *receiver {
	t.Helper()
	rc := &receiver{}
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 本文を読み終えないと、相手の切断が r.Context() に伝わらない。
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s %s を受信しました", r.Method, r.Header.Get("Content-Type"))
		}
		rc.mu.Lock()
		rc.bodies = append(rc.bodies, string(body))
		num := len(rc.bodies)
		rc.mu.Unlock()
		if respond != nil {
			respond(w, r, num)
		}
	}))
	t.Cleanup(rc.Close)
	return rc
}

func (rc *receiver) received() []string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return slices.Clone(rc.bodies)
}

// statuses は受け取った通知を「対象 種別 状態」の形で返す。
func (rc *receiver) statuses(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, b := range rc.received() {
		var ev Event
		if err := json.Unmarshal([]byte(b), &ev); err != nil {
			t.Fatalf("JSON として読めません: %v\n%s", err, b)
		}
		out = append(out, ev.Target+" "+string(ev.Kind)+" "+ev.Status)
	}
	return out
}

// secretPath は送信先 URL の、ログに出てはいけない部分。
const secretPath = "/dummy-secret?token=dummy-secret"

// start は、試し直すまでの時間を縮めた Notifier を動かす。
// ログは Close の後に読むこと。
func start(t *testing.T, rawURL string, timeout time.Duration) (*Notifier, *strings.Builder) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	n := newNotifier(config.Webhook{URL: u, Timeout: timeout}, log.New(&out, "", 0))
	n.retryDelay = time.Millisecond
	n.closeGrace = 5 * time.Second
	go n.run()
	return n, &out
}

var checkedAt = time.Date(2026, 12, 17, 18, 0, 0, 123, time.FixedZone("JST", 9*60*60))

func change(from, to monitor.Status, code int, errText string) monitor.Change {
	return monitor.Change{
		Target: config.Target{Name: "nas"}, From: from, To: to,
		Result: monitor.Result{CheckedAt: checkedAt, Status: to, StatusCode: code, Error: errText},
	}
}

func certResult(status monitor.CertStatus, days int, errText string) monitor.CertResult {
	return monitor.CertResult{
		CheckedAt: checkedAt, Status: status, DaysLeft: days, Error: errText,
		NotAfter: checkedAt.Add(time.Duration(days)*24*time.Hour + time.Hour),
	}
}

func TestPayload(t *testing.T) {
	rc := newReceiver(t, nil)
	n, _ := start(t, rc.URL+secretPath, 5*time.Second)
	n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 0, "タイムアウト（上限 10s）"))
	n.StatusChange(change(monitor.StatusDown, monitor.StatusUp, 200, ""))
	n.CertChecked(config.Target{Name: "nas"}, certResult(monitor.CertWarning, 13, ""))
	n.CertChecked(config.Target{Name: "nas"}, certResult(monitor.CertExpired, -1, "検証エラー"))
	n.Close()

	want := []string{
		`{"target":"nas","kind":"http","status":"down","time":"2026-12-17T09:00:00Z","detail":"タイムアウト（上限 10s）"}`,
		`{"target":"nas","kind":"http","status":"up","time":"2026-12-17T09:00:00Z","detail":"HTTP 200"}`,
		`{"target":"nas","kind":"cert","status":"warning","time":"2026-12-17T09:00:00Z","detail":"残り 13 日（期限 2026-12-30T10:00:00Z）"}`,
		`{"target":"nas","kind":"cert","status":"expired","time":"2026-12-17T09:00:00Z","detail":"期限切れ（期限 2026-12-16T10:00:00Z） 検証エラー"}`,
	}
	if got := rc.received(); !slices.Equal(got, want) {
		t.Errorf("受信した通知が違います\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

func TestFirstStatus(t *testing.T) {
	rc := newReceiver(t, nil)
	n, _ := start(t, rc.URL, 5*time.Second)
	n.StatusChange(change(monitor.StatusUnknown, monitor.StatusUp, 200, ""))
	n.StatusChange(change(monitor.StatusUnknown, monitor.StatusDown, 500, ""))
	n.Close()
	if got, want := rc.statuses(t), []string{"nas http down"}; !slices.Equal(got, want) {
		t.Errorf("通知 = %q, want %q", got, want)
	}
}

func TestCertTransitions(t *testing.T) {
	var (
		ok       = certResult(monitor.CertOK, 60, "")
		warning  = certResult(monitor.CertWarning, 13, "")
		expired  = certResult(monitor.CertExpired, -1, "検証エラー")
		unfetch  = monitor.CertResult{CheckedAt: checkedAt, Status: monitor.CertError, Error: "取得できません"}
		unverify = certResult(monitor.CertError, 60, "検証エラー")
	)
	tests := []struct {
		name    string
		results []monitor.CertResult
		want    []string
	}{
		{"最初から ok なら送らない", []monitor.CertResult{ok, ok}, nil},
		{"警告の発生と解消", []monitor.CertResult{ok, warning, warning, ok, ok}, []string{"warning", "ok"}},
		{"最初から警告", []monitor.CertResult{warning, warning}, []string{"warning"}},
		{"警告から期限切れ", []monitor.CertResult{warning, expired, expired, ok}, []string{"warning", "expired", "ok"}},
		{"取得の失敗をはさんでも送り直さない", []monitor.CertResult{warning, unfetch, warning}, []string{"warning"}},
		{"取得の失敗と検証エラーだけなら送らない", []monitor.CertResult{unfetch, unverify, unfetch}, nil},
		{"停止をはさんで自己署名の証明書を更新", []monitor.CertResult{warning, unfetch, unverify, warning}, []string{"warning", "ok", "warning"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := newReceiver(t, nil)
			n, _ := start(t, rc.URL, 5*time.Second)
			for _, r := range tt.results {
				n.CertChecked(config.Target{Name: "nas"}, r)
			}
			n.Close()
			var want []string
			for _, s := range tt.want {
				want = append(want, "nas cert "+s)
			}
			if got := rc.statuses(t); !slices.Equal(got, want) {
				t.Errorf("通知 = %q, want %q", got, want)
			}
		})
	}
}

func TestCertStatePerTarget(t *testing.T) {
	rc := newReceiver(t, nil)
	n, _ := start(t, rc.URL, 5*time.Second)
	for _, name := range []string{"nas", "blog"} {
		n.CertChecked(config.Target{Name: name}, certResult(monitor.CertWarning, 13, ""))
	}
	n.Close()
	if got, want := rc.statuses(t), []string{"nas cert warning", "blog cert warning"}; !slices.Equal(got, want) {
		t.Errorf("通知 = %q, want %q", got, want)
	}
}

func TestDeliveryFailure(t *testing.T) {
	status := func(code int) func(http.ResponseWriter, *http.Request, int) {
		return func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(code) }
	}
	tests := []struct {
		name      string
		respond   func(http.ResponseWriter, *http.Request, int)
		wantTries int
		wantLog   string
	}{
		{"5xx は 1 回だけ試し直す", status(500), 2, "HTTP 500 が返されました"},
		{"4xx は試し直さない", status(404), 1, "HTTP 404 が返されました"},
		{"リダイレクトは追わない", func(w http.ResponseWriter, r *http.Request, _ int) {
			http.Redirect(w, r, "/dummy-secret/moved", http.StatusFound)
		}, 1, "HTTP 302 が返されました"},
		{"応答なし", func(_ http.ResponseWriter, r *http.Request, _ int) { <-r.Context().Done() }, 2, "タイムアウト（上限 50ms）"},
		{"切断", func(http.ResponseWriter, *http.Request, int) { panic(http.ErrAbortHandler) }, 2, "送信先と通信できません"},
		{"試し直して成功", func(w http.ResponseWriter, _ *http.Request, num int) {
			if num == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}, 2, "Webhook で通知しました"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := newReceiver(t, tt.respond)
			timeout := 5 * time.Second
			if tt.name == "応答なし" {
				timeout = 50 * time.Millisecond
			}
			n, out := start(t, rc.URL+secretPath, timeout)
			n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 500, ""))
			n.Close()
			if got := len(rc.received()); got != tt.wantTries {
				t.Errorf("送信回数 = %d, want %d", got, tt.wantTries)
			}
			checkLog(t, out.String(), rc.URL, tt.wantLog, `name="nas" kind=http status=down`)
		})
	}
}

func TestUnreachable(t *testing.T) {
	rc := newReceiver(t, nil)
	rc.Close() // 待ち受けのないポートにする。
	n, out := start(t, rc.URL+secretPath, 5*time.Second)
	n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 500, ""))
	n.Close()
	checkLog(t, out.String(), rc.URL, "送信先と通信できません")
}

// checkLog は want がすべてログにあり、送信先の URL が一部でも出ていないことを確かめる。
func checkLog(t *testing.T, out, serverURL string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("ログに %q がありません:\n%s", w, out)
		}
	}
	for _, secret := range []string{"dummy-secret", strings.TrimPrefix(serverURL, "http://"), "127.0.0.1"} {
		if strings.Contains(out, secret) {
			t.Errorf("ログに送信先の %q が含まれています:\n%s", secret, out)
		}
	}
}

// 送信先が応答しなくても、渡す側は待たされず、終了も待たされない。
func TestHangingReceiverDoesNotBlock(t *testing.T) {
	rc := newReceiver(t, func(_ http.ResponseWriter, r *http.Request, _ int) { <-r.Context().Done() })
	n, out := start(t, rc.URL+secretPath, time.Hour)
	n.closeGrace = 50 * time.Millisecond

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range queueLimit + 10 {
			n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 500, ""))
		}
		n.Close()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("応答しない送信先に待たされています")
	}
	checkLog(t, out.String(), rc.URL, "送信待ちが多すぎるため捨てました", "終了処理のため中断しました")
}

func TestDisabled(t *testing.T) {
	n := New(config.Webhook{Timeout: time.Second}, log.New(io.Discard, "", 0))
	if n != nil {
		t.Fatal("送信先がないのに有効になっています")
	}
	n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 500, ""))
	n.CertChecked(config.Target{Name: "nas"}, certResult(monitor.CertWarning, 13, ""))
	n.Close()
}
