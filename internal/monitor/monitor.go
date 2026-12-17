// Package monitor は監視対象の死活と TLS 証明書の期限を定期的に確認し、状態と直近の履歴を保持する。
package monitor

import (
	"context"
	"crypto/x509"
	"net/http"
	"sync"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

const (
	// HistoryLimit は対象ごとに保持する履歴の件数。超えた分は古いものから捨てる。
	HistoryLimit = 100

	// maxTimeout は 1 回の確認にかける時間の上限。
	maxTimeout = 10 * time.Second
)

// Status は監視対象の状態。
type Status string

const (
	StatusUnknown Status = "unknown" // まだ一度も確認が終わっていない
	StatusUp      Status = "up"
	StatusDown    Status = "down"
)

// Result は確認 1 回分の結果。
type Result struct {
	CheckedAt  time.Time // 確認を始めた時刻
	Status     Status
	StatusCode int           // 応答がなかったときは 0
	Latency    time.Duration // 応答ヘッダーを受け取るまで（失敗時は失敗が分かるまで）の時間
	Error      string        // 応答がなかった理由の概要。応答があれば空。URL の秘密は含まない
}

// Change は状態の変化。最初の確認による unknown からの変化も含む。
type Change struct {
	Target config.Target
	From   Status
	To     Status
	Result Result // 変化のきっかけになった結果
}

// Snapshot は対象 1 件の、ある時点の状態の写し。
type Snapshot struct {
	Target  config.Target
	Status  Status
	History []Result    // 古い順
	Cert    *CertResult // 最新の証明書の確認結果。HTTPS でない対象では nil
}

// Monitor は複数の対象を並行して監視する。
type Monitor struct {
	targets []*target
	client  *http.Client
	opts    Options
	roots   *x509.CertPool // 証明書の検証に使う認証局。nil ならシステムのもの
}

// Options は Monitor の動作の設定。
//
// OnChange と OnCertChange は状態が変わるたびに、OnCertChecked は証明書を確認するたびに呼ばれる（nil も可）。
// 対象ごと、死活と証明書ごとに別の goroutine から並行に呼ばれる。時間のかかる処理をすると、
// その対象の次の確認が遅れる（ほかの対象には影響しない）。
type Options struct {
	TLSWarnDays  int // 証明書の残り日数がこれを下回ったら warning とする
	OnChange     func(Change)
	OnCertChange func(CertChange)

	// CertError のまま理由や期限だけが変わることもあり、それは OnCertChange では分からない。
	OnCertChecked func(config.Target, CertResult)
}

// New は Monitor を作る。
func New(targets []config.Target, opts Options) *Monitor {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// 以前の接続を使い回すと、新しい接続を受け付けなくなった障害に気づけない。
	transport.DisableKeepAlives = true

	m := &Monitor{client: &http.Client{Transport: transport}, opts: opts}
	for _, t := range targets {
		mt := &target{
			Target:  t,
			timeout: timeoutFor(t.Interval),
			status:  StatusUnknown,
		}
		if t.URL.Scheme == "https" {
			mt.cert = &CertResult{Status: CertUnknown}
		}
		m.targets = append(m.targets, mt)
	}
	return m
}

// Run は全対象の監視を始め、ctx が取り消されて全対象の監視が止まるまで戻らない。
// 1 回目の確認はすぐに行う。
func (m *Monitor) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, t := range m.targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.watch(ctx, t)
		}()
		if t.URL.Scheme == "https" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m.watchCert(ctx, t)
			}()
		}
	}
	wg.Wait()
}

// Snapshots は全対象の現在の状態と履歴を、設定ファイルの順に返す。
// Run の実行中に呼んでもよい。
func (m *Monitor) Snapshots() []Snapshot {
	snaps := make([]Snapshot, 0, len(m.targets))
	for _, t := range m.targets {
		snaps = append(snaps, t.snapshot())
	}
	return snaps
}

func (m *Monitor) watch(ctx context.Context, t *target) {
	ticker := time.NewTicker(t.Interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		m.checkOnce(ctx, t)
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

// checkOnce は対象を 1 回確認して記録し、状態が変わっていれば知らせる。
func (m *Monitor) checkOnce(ctx context.Context, t *target) {
	r := probe(ctx, m.client, t.URL, t.timeout)
	if r.Status == StatusDown && ctx.Err() != nil {
		return // 終了処理による中断を、対象のダウンとして記録しない。
	}
	from := t.record(r)
	if from != r.Status && m.opts.OnChange != nil {
		m.opts.OnChange(Change{Target: t.Target, From: from, To: r.Status, Result: r})
	}
}

func (m *Monitor) watchCert(ctx context.Context, t *target) {
	for ctx.Err() == nil {
		r := m.checkCertOnce(ctx, t)
		select {
		case <-ctx.Done():
		case <-time.After(certDelay(t.Interval, r)):
		}
	}
}

// checkCertOnce は証明書を 1 回確認して記録し、状態が変わっていれば知らせる。
func (m *Monitor) checkCertOnce(ctx context.Context, t *target) CertResult {
	r := probeCert(ctx, t.URL, t.timeout, m.roots, m.opts.TLSWarnDays)
	if ctx.Err() != nil {
		return r // 終了処理による中断を、証明書のエラーとして記録しない。
	}
	from := t.recordCert(r)
	if from != r.Status && m.opts.OnCertChange != nil {
		m.opts.OnCertChange(CertChange{Target: t.Target, From: from, To: r.Status, Result: r})
	}
	if m.opts.OnCertChecked != nil {
		m.opts.OnCertChecked(t.Target, r)
	}
	return r
}

// timeoutFor は確認が次の回に重ならないよう、間隔より短いタイムアウトを返す。
func timeoutFor(interval time.Duration) time.Duration {
	return min(maxTimeout, interval-interval/5)
}

// target は監視対象 1 件と、その状態。ロックは対象ごとに分け、互いに待たせない。
type target struct {
	config.Target
	timeout time.Duration

	mu      sync.Mutex
	status  Status
	history history
	cert    *CertResult // HTTPS でない対象では nil
}

// record は結果を履歴に加えて状態を更新し、更新前の状態を返す。
func (t *target) record(r Result) Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	from := t.status
	t.status = r.Status
	t.history.add(r)
	return from
}

// recordCert は証明書の結果を最新のものに置き換え、更新前の状態を返す。
func (t *target) recordCert(r CertResult) CertStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	from := t.cert.Status
	t.cert = &r
	return from
}

func (t *target) snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := Snapshot{Target: t.Target, Status: t.status, History: t.history.list()}
	if t.cert != nil {
		c := *t.cert
		s.Cert = &c
	}
	return s
}

// history は直近 HistoryLimit 件を持つリングバッファ。
type history struct {
	buf  []Result
	next int // 満杯のとき、次に上書きする位置（＝最も古い結果の位置）
}

func (h *history) add(r Result) {
	if len(h.buf) < HistoryLimit {
		h.buf = append(h.buf, r)
		return
	}
	h.buf[h.next] = r
	h.next = (h.next + 1) % HistoryLimit
}

// list は履歴の写しを古い順に返す。
func (h *history) list() []Result {
	out := make([]Result, 0, len(h.buf))
	out = append(out, h.buf[h.next:]...)
	return append(out, h.buf[:h.next]...)
}
