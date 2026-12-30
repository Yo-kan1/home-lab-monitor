package monitor

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

// fakeTimeout はタイムアウトを表す net.Error。
type fakeTimeout struct{}

func (fakeTimeout) Error() string   { return "i/o timeout" }
func (fakeTimeout) Timeout() bool   { return true }
func (fakeTimeout) Temporary() bool { return true }

func TestStatusFor(t *testing.T) {
	tests := []struct {
		code int
		want Status
	}{
		{100, StatusDown}, {199, StatusDown},
		{200, StatusUp}, {204, StatusUp}, {304, StatusUp}, {399, StatusUp},
		{400, StatusDown}, {404, StatusDown}, {500, StatusDown}, {0, StatusDown},
	}
	for _, tt := range tests {
		if got := statusFor(tt.code); got != tt.want {
			t.Errorf("statusFor(%d) = %s, want %s", tt.code, got, tt.want)
		}
	}
}

// エラーの概要には、URL・クエリ・Location の値を載せない。
func TestSummarizeProbeError(t *testing.T) {
	secret := &url.Error{Op: "Get", URL: "https://host.invalid/?token=dummy-token", Err: io.EOF}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"タイムアウト", &url.Error{Op: "Get", URL: "https://host.invalid/?token=dummy-token", Err: fakeTimeout{}}, "タイムアウト（上限 3s）"},
		{"証明書", &url.Error{Op: "Get", URL: "https://host.invalid/?token=dummy-token", Err: &tls.CertificateVerificationError{Err: errors.New("x509: unknown authority")}},
			"証明書を検証できません: x509: unknown authority"},
		{"接続エラー", &url.Error{Op: "Get", URL: "https://host.invalid/?token=dummy-token", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("refused")}},
			"接続エラー: dial tcp: refused"},
		{"HTTPS に HTTP", &url.Error{Op: "Get", URL: "https://host.invalid/?token=dummy-token", Err: http.ErrSchemeMismatch},
			"HTTPS の URL に HTTP で応答されました"},
		{"応答前の切断", secret, "応答の前に接続が切られました"},
		{"その他は決まった文", errors.New("Get \"https://host.invalid/?token=dummy-token\": stopped after 10 redirects"),
			"HTTP の応答を正しく受け取れませんでした（不正な応答やリダイレクトの繰り返しなど）"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := summarize(tt.err, 3*time.Second)
			if got != tt.want {
				t.Errorf("summarize = %q, want %q", got, tt.want)
			}
			if strings.Contains(got, "dummy-token") {
				t.Errorf("概要にトークンが含まれています: %q", got)
			}
		})
	}
}

func TestSummarizeCertError(t *testing.T) {
	if got, want := summarizeCertError(fakeTimeout{}, 80*time.Millisecond), "証明書を取得できません: タイムアウト（上限 80ms）"; got != want {
		t.Errorf("タイムアウト = %q, want %q", got, want)
	}
	if got, want := summarizeCertError(errors.New("refused"), time.Second), "証明書を取得できません: refused"; got != want {
		t.Errorf("その他 = %q, want %q", got, want)
	}
}

// 履歴は空でも使え、スナップショットを書き換えても内部の履歴や証明書の結果は変わらない。
func TestSnapshotIsACopy(t *testing.T) {
	m := New([]config.Target{newTarget(t, "nas", "https://nas.invalid/", time.Minute)}, Options{})
	empty := m.Snapshots()[0]
	if empty.History == nil || len(empty.History) != 0 {
		t.Errorf("確認前の History = %#v, want 空のスライス", empty.History)
	}
	if empty.Cert == nil || empty.Cert.Status != CertUnknown {
		t.Errorf("確認前の Cert = %+v, want unknown（HTTPS の対象）", empty.Cert)
	}

	m.targets[0].record(Result{Status: StatusUp, StatusCode: 200})
	m.targets[0].recordCert(CertResult{Status: CertOK})

	s := m.Snapshots()[0]
	s.History[0].StatusCode = 999
	s.Cert.Status = CertExpired

	again := m.Snapshots()[0]
	if again.History[0].StatusCode != 200 {
		t.Errorf("スナップショットの変更が履歴に伝わりました: %d", again.History[0].StatusCode)
	}
	if again.Cert.Status != CertOK {
		t.Errorf("スナップショットの変更が証明書の結果に伝わりました: %s", again.Cert.Status)
	}
}

func TestCertOnlyForHTTPSTargets(t *testing.T) {
	m := New([]config.Target{
		newTarget(t, "plain", "http://pi.invalid/", time.Minute),
		newTarget(t, "tls", "https://nas.invalid/", time.Minute),
	}, Options{})
	snaps := m.Snapshots()
	if snaps[0].Cert != nil {
		t.Errorf("http の対象に証明書の結果があります: %+v", snaps[0].Cert)
	}
	if snaps[1].Cert == nil {
		t.Error("https の対象に証明書の結果がありません")
	}
	// 設定ファイルの順を保つ。
	if snaps[0].Target.Name != "plain" || snaps[1].Target.Name != "tls" {
		t.Errorf("順序 = %s, %s", snaps[0].Target.Name, snaps[1].Target.Name)
	}
}

// タイムアウトは間隔の 8 割と 10 秒のうち短いほう。境界は 12.5 秒。
func TestTimeoutForBoundary(t *testing.T) {
	tests := []struct{ interval, want time.Duration }{
		{12500 * time.Millisecond, 10 * time.Second},
		{12 * time.Second, 9600 * time.Millisecond},
		{13 * time.Second, 10 * time.Second},
	}
	for _, tt := range tests {
		if got := timeoutFor(tt.interval); got != tt.want {
			t.Errorf("timeoutFor(%s) = %s, want %s", tt.interval, got, tt.want)
		}
		if got := timeoutFor(tt.interval); got >= tt.interval {
			t.Errorf("timeoutFor(%s) = %s は間隔以上です", tt.interval, got)
		}
	}
}
