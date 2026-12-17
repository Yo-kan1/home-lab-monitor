// Package notify は監視対象の状態の変化を Webhook で知らせる。
//
// Webhook の URL はそれ自体が秘密（トークンを含む）であることが多いため、ホスト名も含めてログに出さない。
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

const (
	// queueLimit は送信待ちにできる件数。超えた分は捨て、監視は待たせない。
	queueLimit = 100

	// defaultRetryDelay は送信に失敗してから、1 回だけ試し直すまでの時間。
	defaultRetryDelay = time.Second

	// defaultCloseGrace は終了時に、残りの通知の送信を待つ時間の上限。
	defaultCloseGrace = time.Second
)

// Kind は通知の種別。
type Kind string

const (
	KindHTTP Kind = "http" // 死活。Status は down か up
	KindCert Kind = "cert" // 証明書の期限。Status は warning、expired、ok のどれか
)

// Event は通知 1 件。そのまま JSON にして送る。
type Event struct {
	Target string    `json:"target"`
	Kind   Kind      `json:"kind"`
	Status string    `json:"status"`
	Time   time.Time `json:"time"` // 変化に気づいた確認の時刻（UTC、秒単位）
	Detail string    `json:"detail"`
}

// Notifier は通知を順番に送る。nil の Notifier は何もしない。
type Notifier struct {
	url        string
	timeout    time.Duration
	retryDelay time.Duration
	closeGrace time.Duration
	client     *http.Client
	logger     *log.Logger

	ctx    context.Context // 取り消すと、送信中のものも含めて打ち切る
	cancel context.CancelFunc
	queue  chan Event
	done   chan struct{}

	mu    sync.Mutex
	certs map[string]monitor.CertStatus // 対象名ごとの、証明書の期限の状態（ok、warning、expired）
}

// New は通知の送信を始める。送信先が設定されていなければ nil を返す。
func New(cfg config.Webhook, logger *log.Logger) *Notifier {
	if cfg.URL == nil {
		return nil
	}
	n := newNotifier(cfg, logger)
	go n.run()
	return n
}

func newNotifier(cfg config.Webhook, logger *log.Logger) *Notifier {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableKeepAlives = true // 通知はまれなので、接続を残しておく意味がない。
	ctx, cancel := context.WithCancel(context.Background())
	return &Notifier{
		url:        cfg.URL.String(),
		timeout:    cfg.Timeout,
		retryDelay: defaultRetryDelay,
		closeGrace: defaultCloseGrace,
		client: &http.Client{
			Transport: transport,
			// 301 や 302 を追うと POST が本文のない GET に変わり、届いていないのに成功と見えることがある。
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
		queue:  make(chan Event, queueLimit),
		done:   make(chan struct{}),
		certs:  map[string]monitor.CertStatus{},
	}
}

// StatusChange は死活の変化を通知する。送信を待たずに戻る。
// 起動後の最初の確認が up だったときは、知らせることがないので送らない。
func (n *Notifier) StatusChange(c monitor.Change) {
	if n == nil || c.From == monitor.StatusUnknown && c.To == monitor.StatusUp {
		return
	}
	detail := c.Result.Error
	if detail == "" {
		detail = fmt.Sprintf("HTTP %d", c.Result.StatusCode)
	}
	n.enqueue(Event{
		Target: c.Target.Name,
		Kind:   KindHTTP,
		Status: string(c.To),
		Time:   eventTime(c.Result.CheckedAt),
		Detail: detail,
	})
}

// CertChecked は証明書の確認結果を受け取り、期限の状態が変わっていれば通知する。送信を待たずに戻る。
// 起動後の最初の状態が ok だったときは送らない。
//
// 通知するのは期限のことだけで、monitor.CertError は通知しない。
// 取得の失敗や検証エラーは、死活の down としてすでに知らせているため。
func (n *Notifier) CertChecked(t config.Target, r monitor.CertResult) {
	if n == nil {
		return
	}
	status := r.Status
	if status == monitor.CertError {
		if r.NotAfter.IsZero() {
			return // 期限が分からないだけなので、前の状態のままとする。復帰後に同じ警告を送り直さない。
		}
		status = monitor.CertOK // 検証には通らないが、期限には余裕がある。
	}

	n.mu.Lock()
	from, seen := n.certs[t.Name]
	n.certs[t.Name] = status
	n.mu.Unlock()
	if status == from || !seen && status == monitor.CertOK {
		return
	}

	detail := fmt.Sprintf("残り %d 日（期限 %s）", r.DaysLeft, r.NotAfter.UTC().Format(time.RFC3339))
	if status == monitor.CertExpired {
		detail = fmt.Sprintf("期限切れ（期限 %s）", r.NotAfter.UTC().Format(time.RFC3339))
	}
	if r.Error != "" {
		detail += " " + r.Error
	}
	n.enqueue(Event{
		Target: t.Name,
		Kind:   KindCert,
		Status: string(status),
		Time:   eventTime(r.CheckedAt),
		Detail: detail,
	})
}

// Close は残りの通知を短い時間だけ待って送り、送信を止める。
// 監視が止まった後に 1 回だけ呼ぶ。以後は通知を渡してはならない。
func (n *Notifier) Close() {
	if n == nil {
		return
	}
	close(n.queue)
	timer := time.AfterFunc(n.closeGrace, n.cancel)
	<-n.done
	timer.Stop()
	n.cancel()
}

func eventTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Second)
}

func (n *Notifier) enqueue(ev Event) {
	select {
	case n.queue <- ev:
	default:
		n.logFailure(ev, errors.New("送信待ちが多すぎるため捨てました"))
	}
}

// run は通知を 1 件ずつ送る。並行に送ると、ダウンと復旧の届く順が入れ替わりうる。
func (n *Notifier) run() {
	defer close(n.done)
	for ev := range n.queue {
		if err := n.deliver(ev); err != nil {
			n.logFailure(ev, err)
			continue
		}
		n.logger.Printf("Webhook で通知しました: name=%q kind=%s status=%s", ev.Target, ev.Kind, ev.Status)
	}
}

func (n *Notifier) logFailure(ev Event, err error) {
	n.logger.Printf("Webhook で通知できませんでした（監視は続けます）: name=%q kind=%s status=%s error=%q",
		ev.Target, ev.Kind, ev.Status, err)
}

// deliver は ev を送る。一時的と思われる失敗のときだけ、1 回だけ試し直す。
// 返すエラーに URL は含まれない。
func (n *Notifier) deliver(ev Event) error {
	body, err := json.Marshal(ev)
	if err != nil {
		return errors.New("JSON を作れませんでした")
	}
	temporary, err := n.post(body)
	if err == nil || !temporary {
		return err
	}
	select {
	case <-n.ctx.Done():
		return err
	case <-time.After(n.retryDelay):
	}
	_, err = n.post(body)
	return err
}

// post は body を 1 回送る。失敗したとき、試し直す価値があれば temporary が true になる。
func (n *Notifier) post(body []byte) (temporary bool, err error) {
	ctx, cancel := context.WithTimeout(n.ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("リクエストを作れませんでした")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "home-lab-monitor")
	resp, err := n.client.Do(req)
	if err != nil {
		return true, n.summarize(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode >= 500, fmt.Errorf("HTTP %d が返されました", resp.StatusCode)
	}
	return false, nil
}

// summarize は送信エラーを、決まった文に置き換える。
// 元のエラーは URL やホスト名、IP アドレスを含むため、詳細は載せない。
func (n *Notifier) summarize(err error) error {
	var (
		netErr  net.Error
		dnsErr  *net.DNSError
		certErr *tls.CertificateVerificationError
	)
	switch {
	case n.ctx.Err() != nil:
		return errors.New("終了処理のため中断しました")
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Errorf("タイムアウト（上限 %s）", n.timeout)
	case errors.As(err, &dnsErr):
		return errors.New("送信先の名前を解決できません")
	case errors.As(err, &certErr):
		return errors.New("送信先の証明書を検証できません")
	default:
		return errors.New("送信先と通信できません")
	}
}
