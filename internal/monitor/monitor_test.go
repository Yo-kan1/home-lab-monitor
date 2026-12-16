package monitor

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

func newTarget(t *testing.T, name, rawURL string, interval time.Duration) config.Target {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return config.Target{Name: name, URL: u, Interval: interval}
}

func newServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// hang はクライアントが切断するまで応答しない。
func hang(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// checkURL は rawURL を 1 回確認した結果を返す。
func checkURL(t *testing.T, rawURL string, interval time.Duration) Result {
	t.Helper()
	m := New([]config.Target{newTarget(t, "test", rawURL, interval)}, Options{})
	m.checkOnce(context.Background(), m.targets[0])
	s := m.Snapshots()[0]
	if len(s.History) != 1 {
		t.Fatalf("履歴 = %d 件, want 1", len(s.History))
	}
	if s.Status != s.History[0].Status {
		t.Errorf("現在の状態 %s と最新の結果 %s が違います", s.Status, s.History[0].Status)
	}
	return s.History[0]
}

func TestStatusCode(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
		case "/not-modified":
			w.WriteHeader(http.StatusNotModified)
		case "/to-ok":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/to-error":
			http.Redirect(w, r, "/error", http.StatusFound)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	tests := []struct {
		path string
		want Status
		code int
	}{
		{"/ok", StatusUp, 200},
		{"/not-modified", StatusUp, 304},
		{"/to-ok", StatusUp, 200},
		{"/to-error", StatusDown, 500},
		{"/error", StatusDown, 500},
		{"/missing", StatusDown, 404},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			before := time.Now()
			r := checkURL(t, srv.URL+tt.path, time.Minute)
			if r.Status != tt.want || r.StatusCode != tt.code || r.Error != "" {
				t.Errorf("結果 = %+v, want %s（%d）でエラーなし", r, tt.want, tt.code)
			}
			if r.Latency <= 0 || r.CheckedAt.Before(before) {
				t.Errorf("応答時間か確認時刻が記録されていません: %+v", r)
			}
		})
	}
}

func TestNoResponseIsDown(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	hanging := newServer(t, hang)
	aborting := newServer(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	badRedirect := newServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://[broken/?token=dummy-token")
		w.WriteHeader(http.StatusFound)
	})
	selfSigned := httptest.NewUnstartedServer(http.NotFoundHandler())
	selfSigned.Config.ErrorLog = log.New(io.Discard, "", 0) // 検証失敗のログでテスト出力を汚さない
	selfSigned.StartTLS()
	t.Cleanup(selfSigned.Close)

	tests := []struct {
		name, url string
		interval  time.Duration
		want      string
	}{
		{"接続エラー", closed.URL, time.Minute, "接続エラー"},
		{"タイムアウト", hanging.URL, 100 * time.Millisecond, "タイムアウト（上限 80ms）"},
		{"応答前の切断", aborting.URL, time.Minute, "接続が切られました"},
		{"不正なリダイレクト", badRedirect.URL, time.Minute, "正しく受け取れません"},
		{"自己署名証明書", selfSigned.URL, time.Minute, "証明書を検証できません"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := checkURL(t, tt.url+"/?token=dummy-token", tt.interval)
			if r.Status != StatusDown || r.StatusCode != 0 {
				t.Errorf("結果 = %+v, want 応答なしの down", r)
			}
			if !strings.Contains(r.Error, tt.want) {
				t.Errorf("Error = %q, want %q を含む", r.Error, tt.want)
			}
			if strings.Contains(r.Error, "dummy-token") {
				t.Errorf("Error にトークンが含まれています: %q", r.Error)
			}
		})
	}
}

func TestStatusChange(t *testing.T) {
	var code atomic.Int32
	srv := newServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(code.Load())) })

	var changes []Change
	m := New([]config.Target{newTarget(t, "nas", srv.URL, time.Minute)}, Options{OnChange: func(c Change) { changes = append(changes, c) }})
	if s := m.Snapshots()[0]; s.Status != StatusUnknown || len(s.History) != 0 {
		t.Errorf("確認前 = %+v, want unknown で履歴なし", s)
	}

	steps := []struct {
		code     int32
		from, to Status // 変化しない場合は空
	}{
		{200, StatusUnknown, StatusUp},
		{204, "", ""},
		{500, StatusUp, StatusDown},
		{503, "", ""},
		{200, StatusDown, StatusUp},
	}
	for i, st := range steps {
		changes = nil
		code.Store(st.code)
		m.checkOnce(context.Background(), m.targets[0])
		if st.to == "" {
			if len(changes) != 0 {
				t.Errorf("%d 回目: 変化していないのに通知されました: %+v", i+1, changes)
			}
			continue
		}
		if len(changes) != 1 {
			t.Fatalf("%d 回目: 通知 = %d 件, want 1", i+1, len(changes))
		}
		c := changes[0]
		if c.From != st.from || c.To != st.to || c.Target.Name != "nas" || c.Result.StatusCode != int(st.code) {
			t.Errorf("%d 回目: 通知 = %+v, want %s → %s", i+1, c, st.from, st.to)
		}
		if got := m.Snapshots()[0].Status; got != st.to {
			t.Errorf("%d 回目: 状態 = %s, want %s", i+1, got, st.to)
		}
	}
}

func TestHistoryKeepsLatest(t *testing.T) {
	m := New([]config.Target{newTarget(t, "nas", "http://nas.invalid/", time.Minute)}, Options{})
	// リングバッファが 2 周しても順序が保たれることまで見る。
	const total = HistoryLimit*2 + 5
	for i := 1; i <= total; i++ {
		m.targets[0].record(Result{Status: StatusUp, StatusCode: i})

		h := m.Snapshots()[0].History
		if want := min(i, HistoryLimit); len(h) != want {
			t.Fatalf("%d 件記録後の履歴 = %d 件, want %d", i, len(h), want)
		}
		for j, r := range h {
			if want := i - len(h) + 1 + j; r.StatusCode != want {
				t.Fatalf("%d 件記録後の履歴[%d] = %d 番目の結果, want %d 番目", i, j, r.StatusCode, want)
			}
		}
	}
}

func TestSlowTargetDoesNotBlockOthers(t *testing.T) {
	slow := newServer(t, hang)
	fast := newServer(t, func(http.ResponseWriter, *http.Request) {})

	changes := make(chan Change, 10)
	m := New([]config.Target{
		newTarget(t, "slow", slow.URL, time.Hour),
		newTarget(t, "fast", fast.URL, 10*time.Millisecond),
	}, Options{OnChange: func(c Change) { changes <- c }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.Run(ctx)
	}()

	// slow のタイムアウト（10 秒）より十分早く、fast の確認が何度も進むこと。
	deadline := time.Now().Add(5 * time.Second)
	for len(m.Snapshots()[1].History) < 3 {
		if time.Now().After(deadline) {
			t.Fatal("遅い対象がほかの対象の確認を止めています")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s := m.Snapshots()[0]; s.Status != StatusUnknown || len(s.History) != 0 {
		t.Errorf("slow = %+v, want 確認中（unknown）", s)
	}

	// 確認の途中でもすぐ終了し、中断した確認をダウンとして扱わないこと。
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("取り消しても Run が終了しません")
	}
	if s := m.Snapshots()[0]; s.Status != StatusUnknown || len(s.History) != 0 {
		t.Errorf("終了後の slow = %+v, want 記録なし", s)
	}
	close(changes)
	for c := range changes {
		if c.To == StatusDown {
			t.Errorf("終了時の中断がダウンとして通知されました: %+v", c)
		}
	}
}

func TestTimeoutFor(t *testing.T) {
	tests := []struct{ interval, want time.Duration }{
		{5 * time.Minute, 10 * time.Second},
		{30 * time.Second, 10 * time.Second},
		{10 * time.Second, 8 * time.Second},
		{time.Second, 800 * time.Millisecond},
	}
	for _, tt := range tests {
		if got := timeoutFor(tt.interval); got != tt.want {
			t.Errorf("timeoutFor(%s) = %s, want %s", tt.interval, got, tt.want)
		}
	}
}
