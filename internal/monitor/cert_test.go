package monitor

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

// newCert は ip 用の自己署名証明書を、今から validFor 後を期限として作る。
func newCert(t *testing.T, ip string, validFor time.Duration) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-365 * day),
		NotAfter:     time.Now().Add(validFor),
		IPAddresses:  []net.IP{net.ParseIP(ip)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// newTLSServer は、接続のたびに cert の証明書を提示するサーバーを作る。
func newTLSServer(t *testing.T, cert func() *tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*cert()}}, nil
	}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestCertStatus(t *testing.T) {
	const (
		self  = "127.0.0.1"
		other = "192.0.2.1"
	)
	tests := []struct {
		name      string
		ip        string
		validFor  time.Duration
		trusted   bool
		warnDays  int
		want      CertStatus
		wantDays  int
		wantError bool
	}{
		{"十分先", self, 60*day + time.Hour, true, 14, CertOK, 60, false},
		{"しきい値ちょうどは下回っていない", self, 14*day + time.Hour, true, 14, CertOK, 14, false},
		{"しきい値を下回る", self, 14*day - time.Hour, true, 14, CertWarning, 13, false},
		{"しきい値を広げると警告", self, 60*day + time.Hour, true, 90, CertWarning, 60, false},
		{"しきい値 0 は当日でも警告しない", self, time.Hour, true, 0, CertOK, 0, false},
		{"期限切れ", self, -3*day + time.Hour, true, 14, CertExpired, -3, true},
		{"期限切れ直後", self, -time.Hour, true, 14, CertExpired, -1, true},
		{"しきい値 0 でも期限切れは分かる", self, -time.Hour, true, 0, CertExpired, -1, true},
		{"自己署名", self, 60*day + time.Hour, false, 14, CertError, 60, true},
		{"自己署名で期限間近", self, 3*day + time.Hour, false, 14, CertWarning, 3, true},
		{"自己署名で期限切れ", self, -time.Hour, false, 14, CertExpired, -1, true},
		{"ホスト名の不一致", other, 60*day + time.Hour, true, 14, CertError, 60, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := newCert(t, tt.ip, tt.validFor)
			srv := newTLSServer(t, func() *tls.Certificate { return cert })
			m := New([]config.Target{newTarget(t, "nas", srv.URL, time.Minute)}, Options{TLSWarnDays: tt.warnDays})
			m.roots = x509.NewCertPool()
			if tt.trusted {
				m.roots.AddCert(cert.Leaf)
			}
			if c := m.Snapshots()[0].Cert; c == nil || c.Status != CertUnknown {
				t.Errorf("確認前 = %+v, want unknown", c)
			}

			m.checkCertOnce(context.Background(), m.targets[0])
			c := m.Snapshots()[0].Cert
			if c.Status != tt.want || c.DaysLeft != tt.wantDays {
				t.Errorf("結果 = %+v, want %s で残り %d 日", c, tt.want, tt.wantDays)
			}
			if !c.NotAfter.Equal(cert.Leaf.NotAfter) {
				t.Errorf("NotAfter = %s, want %s", c.NotAfter, cert.Leaf.NotAfter)
			}
			if (c.Error != "") != tt.wantError {
				t.Errorf("Error = %q, want エラーあり = %t", c.Error, tt.wantError)
			}
		})
	}
}

// newChain はルート → 中間 → サーバー証明書の 3 段を作り、ルートと、
// サーバーが提示する証明書（サーバー証明書と中間証明書。ルートは含まない）を返す。
func newChain(t *testing.T, ip string, validFor time.Duration) (*x509.Certificate, *tls.Certificate) {
	t.Helper()
	// issue は parent の鍵で tmpl に署名する。parent が nil なら自己署名にする。
	issue := func(tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(validFor)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	newCA := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: name},
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}
	root, rootKey := issue(newCA(1, "test root"), nil, nil)
	inter, interKey := issue(newCA(2, "test intermediate"), root, rootKey)
	leaf, leafKey := issue(&x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "test server"},
		IPAddresses:  []net.IP{net.ParseIP(ip)},
	}, inter, interKey)
	return root, &tls.Certificate{Certificate: [][]byte{leaf.Raw, inter.Raw}, PrivateKey: leafKey, Leaf: leaf}
}

// サーバーが送る中間証明書を使って、信頼済みのルートまでたどれること。
func TestCertIntermediate(t *testing.T) {
	root, cert := newChain(t, "127.0.0.1", 60*day+time.Hour)
	srv := newTLSServer(t, func() *tls.Certificate { return cert })
	m := New([]config.Target{newTarget(t, "nas", srv.URL, time.Minute)}, Options{TLSWarnDays: 14})
	m.roots = x509.NewCertPool()
	m.roots.AddCert(root)

	m.checkCertOnce(context.Background(), m.targets[0])
	if c := m.Snapshots()[0].Cert; c.Status != CertOK || c.Error != "" {
		t.Errorf("結果 = %+v, want ok でエラーなし", c)
	}
}

func TestCertFetchFailure(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	plain := httptest.NewUnstartedServer(http.NotFoundHandler())
	plain.Config.ErrorLog = log.New(io.Discard, "", 0)
	plain.Start()
	t.Cleanup(plain.Close)
	// 接続は受け付けるが、ハンドシェイクに応じない。
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })

	tests := []struct{ name, addr, want string }{
		{"接続エラー", closed.Listener.Addr().String(), "証明書を取得できません"},
		{"TLS でない応答", plain.Listener.Addr().String(), "証明書を取得できません"},
		{"タイムアウト", silent.Addr().String(), "タイムアウト（上限 400ms）"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newTarget(t, "nas", "https://user:dummy-secret@"+tt.addr+"/?token=dummy-secret", 500*time.Millisecond)
			m := New([]config.Target{target}, Options{TLSWarnDays: 14})
			m.checkCertOnce(context.Background(), m.targets[0])
			c := m.Snapshots()[0].Cert
			if c.Status != CertError || !c.NotAfter.IsZero() || !strings.Contains(c.Error, tt.want) {
				t.Errorf("結果 = %+v, want error で %q を含む", c, tt.want)
			}
			if strings.Contains(c.Error, "dummy-secret") {
				t.Errorf("Error に秘密が含まれています: %q", c.Error)
			}
		})
	}
}

func TestCertChange(t *testing.T) {
	good, soon, expired := newCert(t, "127.0.0.1", 60*day), newCert(t, "127.0.0.1", 3*day), newCert(t, "127.0.0.1", -day)
	var current atomic.Pointer[tls.Certificate]
	srv := newTLSServer(t, current.Load)

	var changes []CertChange
	m := New([]config.Target{newTarget(t, "nas", srv.URL, time.Minute)}, Options{
		TLSWarnDays:  14,
		OnCertChange: func(c CertChange) { changes = append(changes, c) },
	})
	m.roots = x509.NewCertPool()
	for _, c := range []*tls.Certificate{good, soon, expired} {
		m.roots.AddCert(c.Leaf)
	}

	for _, c := range []*tls.Certificate{good, good, soon, soon, expired, good} {
		current.Store(c)
		m.checkCertOnce(context.Background(), m.targets[0])
	}
	want := []CertStatus{CertUnknown, CertOK, CertWarning, CertExpired, CertOK}
	if len(changes) != len(want)-1 {
		t.Fatalf("通知 = %+v, want %d 件", changes, len(want)-1)
	}
	for i, c := range changes {
		if c.From != want[i] || c.To != want[i+1] || c.Result.Status != c.To || c.Target.Name != "nas" {
			t.Errorf("通知[%d] = %+v, want %s → %s", i, c, want[i], want[i+1])
		}
	}

	// 終了処理による中断は記録も通知もしない。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.checkCertOnce(ctx, m.targets[0])
	if c := m.Snapshots()[0].Cert; c.Status != CertOK || len(changes) != len(want)-1 {
		t.Errorf("中断後 = %+v（通知 %d 件）, want 変化なし", c, len(changes))
	}
}

func TestRunChecksCertOnlyForHTTPS(t *testing.T) {
	cert := newCert(t, "127.0.0.1", 60*day)
	secure := newTLSServer(t, func() *tls.Certificate { return cert })
	plain := newServer(t, func(http.ResponseWriter, *http.Request) {})

	changes := make(chan CertChange, 10)
	m := New([]config.Target{
		newTarget(t, "plain", plain.URL, 10*time.Millisecond),
		newTarget(t, "secure", secure.URL, time.Hour),
	}, Options{TLSWarnDays: 90, OnCertChange: func(c CertChange) { changes <- c }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()

	select {
	case c := <-changes:
		if c.Target.Name != "secure" || c.To != CertWarning {
			t.Errorf("通知 = %+v, want secure の warning", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("起動直後に証明書が確認されません")
	}
	for deadline := time.Now().Add(5 * time.Second); len(m.Snapshots()[0].History) < 3; {
		if time.Now().After(deadline) {
			t.Fatal("HTTP の対象の確認が進みません")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if c := m.Snapshots()[0].Cert; c != nil {
		t.Errorf("HTTP の対象の証明書 = %+v, want nil", c)
	}
	if len(changes) != 0 {
		t.Errorf("余分な通知があります: %+v", <-changes)
	}
}

func TestDaysUntil(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		left time.Duration
		want int
	}{
		{day, 1},
		{day - 1, 0},
		{0, 0}, // 期限ちょうどはまだ有効
		{-1, -1},
		{-day, -1},
		{-day - 1, -2},
	}
	for _, tt := range tests {
		if got := daysUntil(now.Add(tt.left), now); got != tt.want {
			t.Errorf("残り %s: daysUntil = %d, want %d", tt.left, got, tt.want)
		}
	}
}

func TestCertDelay(t *testing.T) {
	fetched := CertResult{NotAfter: time.Now()}
	tests := []struct {
		name     string
		interval time.Duration
		result   CertResult
		want     time.Duration
	}{
		{"短い間隔は 1 時間に延ばす", time.Minute, fetched, time.Hour},
		{"長い間隔はそのまま", 6 * time.Hour, fetched, 6 * time.Hour},
		{"取得できなければ対象の間隔で試し直す", time.Minute, CertResult{Status: CertError}, time.Minute},
	}
	for _, tt := range tests {
		if got := certDelay(tt.interval, tt.result); got != tt.want {
			t.Errorf("%s: certDelay = %s, want %s", tt.name, got, tt.want)
		}
	}
}
