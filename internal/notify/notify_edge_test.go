package notify

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

// fakeTimeout はタイムアウトを表す net.Error。
type fakeTimeout struct{}

func (fakeTimeout) Error() string   { return "i/o timeout to secret-host.invalid:443" }
func (fakeTimeout) Timeout() bool   { return true }
func (fakeTimeout) Temporary() bool { return true }

// 送信エラーは、URL やホスト名を含まない決まった文に置き換わる。
func TestSummarize(t *testing.T) {
	u, _ := url.Parse("https://hooks.example.com/dummy")
	n := newNotifier(config.Webhook{URL: u, Timeout: 5 * time.Second}, log.New(io.Discard, "", 0))
	defer n.cancel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"タイムアウト", fakeTimeout{}, "タイムアウト（上限 5s）"},
		{"名前解決のタイムアウトもタイムアウト", &net.DNSError{Err: "x", Name: "secret-host.invalid", IsTimeout: true}, "タイムアウト（上限 5s）"},
		{"名前解決の失敗", &net.DNSError{Err: "no such host", Name: "secret-host.invalid"}, "送信先の名前を解決できません"},
		{"証明書の検証エラー", &tls.CertificateVerificationError{Err: errors.New("x509: secret-host.invalid")}, "送信先の証明書を検証できません"},
		{"その他", errors.New("dial tcp 192.0.2.1:443: refused"), "送信先と通信できません"},
		{"包まれたタイムアウト", errors.Join(errors.New("wrap"), fakeTimeout{}), "タイムアウト（上限 5s）"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := n.summarize(tt.err).Error()
			if got != tt.want {
				t.Errorf("summarize = %q, want %q", got, tt.want)
			}
			if strings.Contains(got, "secret-host") || strings.Contains(got, "192.0.2.1") {
				t.Errorf("ホスト名か IP アドレスが含まれています: %q", got)
			}
		})
	}

	// 終了処理で取り消された後は、原因が何であれ中断として扱う。
	n.cancel()
	if got := n.summarize(fakeTimeout{}).Error(); got != "終了処理のため中断しました" {
		t.Errorf("取り消し後の summarize = %q", got)
	}
}

// 証明書を検証できない送信先には届かず、ログに理由だけが残る（URL は出ない）。
func TestUntrustedReceiver(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // 検証失敗のログでテスト出力を汚さない
	srv.StartTLS()
	t.Cleanup(srv.Close)

	n, out := start(t, srv.URL+secretPath, 5*time.Second)
	n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 500, ""))
	n.Close()

	checkLog(t, out.String(), strings.Replace(srv.URL, "https://", "http://", 1), "送信先の証明書を検証できません", `name="nas" kind=http status=down`)
	if strings.Contains(out.String(), strings.TrimPrefix(srv.URL, "https://")) {
		t.Errorf("ログに送信先が含まれています:\n%s", out.String())
	}
}

// 期限の警告に検証エラーが付いているときは、detail の末尾に添える。
func TestCertDetailAppendsError(t *testing.T) {
	rc := newReceiver(t, nil)
	n, _ := start(t, rc.URL, 5*time.Second)
	n.CertChecked(config.Target{Name: "nas"}, certResult(monitor.CertWarning, 13, "検証エラー"))
	n.Close()

	var ev Event
	got := rc.received()
	if len(got) != 1 {
		t.Fatalf("通知 = %d 件, want 1", len(got))
	}
	if err := json.Unmarshal([]byte(got[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if want := "残り 13 日（期限 2026-12-30T10:00:00Z） 検証エラー"; ev.Detail != want {
		t.Errorf("Detail = %q, want %q", ev.Detail, want)
	}
}

// 本文の項目名は README に載せた形で固定する。
func TestEventJSONKeys(t *testing.T) {
	b, err := json.Marshal(Event{Target: "nas", Kind: KindCert, Status: "ok", Time: checkedAt, Detail: "d"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if want := []string{"detail", "kind", "status", "target", "time"}; !slices.Equal(keys, want) {
		t.Errorf("JSON の項目 = %v, want %v", keys, want)
	}
	if m["kind"] != "cert" {
		t.Errorf("kind = %v, want cert", m["kind"])
	}
}

// 応答があるときは detail が「HTTP コード」になり、エラーがあるときはその文になる。
func TestStatusChangeDetail(t *testing.T) {
	rc := newReceiver(t, nil)
	n, _ := start(t, rc.URL, 5*time.Second)
	n.StatusChange(change(monitor.StatusUp, monitor.StatusDown, 503, ""))
	n.StatusChange(change(monitor.StatusDown, monitor.StatusDown, 0, "接続エラー"))
	n.Close()

	var details []string
	for _, b := range rc.received() {
		var ev Event
		if err := json.Unmarshal([]byte(b), &ev); err != nil {
			t.Fatal(err)
		}
		details = append(details, ev.Detail)
	}
	if want := []string{"HTTP 503", "接続エラー"}; !slices.Equal(details, want) {
		t.Errorf("detail = %q, want %q", details, want)
	}
}

// 復旧と、unknown から down の最初の通知の組み合わせ。
func TestStatusChangeTransitions(t *testing.T) {
	tests := []struct {
		name     string
		from, to monitor.Status
		want     []string
	}{
		{"unknown から up は送らない", monitor.StatusUnknown, monitor.StatusUp, nil},
		{"unknown から down は送る", monitor.StatusUnknown, monitor.StatusDown, []string{"nas http down"}},
		{"up から down は送る", monitor.StatusUp, monitor.StatusDown, []string{"nas http down"}},
		{"down から up（復旧）は送る", monitor.StatusDown, monitor.StatusUp, []string{"nas http up"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := newReceiver(t, nil)
			n, _ := start(t, rc.URL, 5*time.Second)
			n.StatusChange(change(tt.from, tt.to, 200, ""))
			n.Close()
			if got := rc.statuses(t); !slices.Equal(got, tt.want) {
				t.Errorf("通知 = %q, want %q", got, tt.want)
			}
		})
	}
}
