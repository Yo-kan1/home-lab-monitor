package monitor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

const (
	// certInterval は証明書を確認する間隔の下限。期限は日単位でしか変わらないため、
	// 死活監視と同じ頻度で接続を増やす必要はない。
	certInterval = time.Hour

	day = 24 * time.Hour
)

// CertStatus は証明書の状態。
type CertStatus string

const (
	CertUnknown CertStatus = "unknown" // まだ一度も確認が終わっていない
	CertOK      CertStatus = "ok"
	CertWarning CertStatus = "warning" // 有効期間内だが、残り日数がしきい値を下回った
	CertExpired CertStatus = "expired"
	CertError   CertStatus = "error" // 取得できない、または期限以外の理由で検証に通らない
)

// CertResult は証明書の確認 1 回分の結果。
type CertResult struct {
	CheckedAt time.Time // 確認を始めた時刻
	Status    CertStatus
	NotAfter  time.Time // サーバー証明書の期限。取得できなかったときはゼロ値
	DaysLeft  int       // CheckedAt から期限までの日数（端数切り捨て）。期限切れは必ず負。NotAfter がゼロ値なら無意味
	Error     string    // 取得できない理由か、検証に通らない理由。warning と expired でも入ることがある
}

// CertChange は証明書の状態の変化。最初の確認による unknown からの変化も含む。
type CertChange struct {
	Target config.Target
	From   CertStatus
	To     CertStatus
	Result CertResult // 変化のきっかけになった結果
}

// probeCert は u のサーバーと TLS ハンドシェイクだけを行い、証明書の状態を返す。
// roots が nil なら、システムの認証局を使って検証する。
func probeCert(ctx context.Context, u *url.URL, timeout time.Duration, roots *x509.CertPool, warnDays int) CertResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	certs, err := fetchCerts(ctx, u)
	if err != nil {
		return CertResult{CheckedAt: start, Status: CertError, Error: summarizeCertError(err, timeout)}
	}
	return judgeCert(certs, u.Hostname(), roots, start, warnDays)
}

// fetchCerts はサーバーが提示した証明書を、サーバー証明書を先頭にして返す。
func fetchCerts(ctx context.Context, u *url.URL) ([]*x509.Certificate, error) {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	// 検証を有効にすると、期限切れの証明書では接続が失敗して期限を読めない。
	// 検証は judgeCert で別に行う。この接続では URL の認証情報などを一切送らないこと。
	dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("サーバーが証明書を提示しませんでした")
	}
	return certs, nil
}

// judgeCert は now 時点の証明書の状態を判定する。
//
// 期限はサーバー証明書だけで見る。サーバーは検証に使われない古い中間証明書も送ることがあり、
// それで警告すると誤報になる。必要な中間証明書の期限切れは、検証エラーとして分かる。
//
// 期限の判定を検証エラーより優先する。自己署名の証明書でも、期限が近づいたことに気づけるようにするため。
func judgeCert(certs []*x509.Certificate, host string, roots *x509.CertPool, now time.Time, warnDays int) CertResult {
	leaf := certs[0]
	r := CertResult{CheckedAt: now, NotAfter: leaf.NotAfter, DaysLeft: daysUntil(leaf.NotAfter, now)}

	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
	})
	if err != nil {
		r.Error = "証明書を検証できません: " + err.Error()
	}

	switch {
	case r.DaysLeft < 0:
		r.Status = CertExpired
	case r.DaysLeft < warnDays:
		r.Status = CertWarning
	case err != nil:
		r.Status = CertError
	default:
		r.Status = CertOK
	}
	return r
}

// daysUntil は now から t までの日数を、小さいほうへ丸めて返す。
// 残り 24 時間未満は 0、期限を過ぎていれば直後でも -1 になり、当日と期限切れが混ざらない。
func daysUntil(t, now time.Time) int {
	left := t.Sub(now)
	days := left / day
	if left%day < 0 {
		days--
	}
	return int(days)
}

// certDelay は次に証明書を確認するまでの時間を返す。
// 証明書を取得できなかったときは、一時的な障害から早く復帰できるよう対象の間隔で試し直す。
func certDelay(interval time.Duration, r CertResult) time.Duration {
	if r.NotAfter.IsZero() {
		return interval
	}
	return max(interval, certInterval)
}

// summarizeCertError は証明書を取得できなかった理由の概要を返す。
// ハンドシェイクではホスト名とポートしか使わないので、エラーに URL の秘密は含まれない。
func summarizeCertError(err error, timeout time.Duration) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Sprintf("証明書を取得できません: タイムアウト（上限 %s）", timeout)
	}
	return "証明書を取得できません: " + err.Error()
}
