package monitor

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
)

// probe は u へ GET を 1 回送り、結果を返す。リダイレクトは標準の上限（10 回）まで追う。
func probe(ctx context.Context, client *http.Client, u *url.URL, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	code, err := get(ctx, client, u)
	r := Result{CheckedAt: start, Latency: time.Since(start), StatusCode: code}
	if err != nil {
		r.Status = StatusDown
		r.Error = summarize(err, timeout)
		return r
	}
	r.Status = statusFor(code)
	return r
}

// get は応答ヘッダーまでを受け取り、ステータスコードを返す。
// 死活の判定に本文は要らないため、読まずに閉じる。
func get(ctx context.Context, client *http.Client, u *url.URL) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// statusFor は 2xx と 3xx を up、それ以外を down とする。
// リダイレクトは追った後なので、ここに届く 3xx は 304 など転送先のない正常な応答。
// 4xx はサーバーが動いていても、設定した URL が期待どおりに使えていないため down とする。
func statusFor(code int) Status {
	if code >= 200 && code < 400 {
		return StatusUp
	}
	return StatusDown
}

// summarize はエラーの概要を返す。
// http.Client のエラーは URL や Location ヘッダーの値（トークンを含みうる）を載せるため、
// 秘密を含まないと分かっている種類だけ詳細を出し、それ以外は決まった文にする。
func summarize(err error, timeout time.Duration) string {
	var (
		netErr  net.Error
		opErr   *net.OpError
		certErr *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("タイムアウト（上限 %s）", timeout)
	case errors.As(err, &certErr):
		return "証明書を検証できません: " + certErr.Err.Error()
	case errors.As(err, &opErr):
		return "接続エラー: " + opErr.Error()
	case errors.Is(err, http.ErrSchemeMismatch):
		return "HTTPS の URL に HTTP で応答されました"
	case errors.Is(err, io.EOF):
		return "応答の前に接続が切られました"
	default:
		return "HTTP の応答を正しく受け取れませんでした（不正な応答やリダイレクトの繰り返しなど）"
	}
}
