package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 監視から通知までを通しで動かし、状態が変わったときだけ届くことと、
// 送信先が壊れていても監視が続くことを確かめる。
func TestRunNotifiesWebhook(t *testing.T) {
	tests := []struct {
		name    string
		respond func(http.ResponseWriter, *http.Request)
		working bool
	}{
		{"正常な送信先", func(http.ResponseWriter, *http.Request) {}, true},
		{"エラーを返す送信先", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, false},
		{"応答しない送信先", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var failing atomic.Bool
			var downChecks atomic.Int32
			web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if failing.Load() {
					downChecks.Add(1)
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer web.Close()
			// 自己署名なので、死活は down、証明書はしきい値が大きいので warning になる。
			tlsSrv := httptest.NewUnstartedServer(http.NotFoundHandler())
			tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
			tlsSrv.StartTLS()
			defer tlsSrv.Close()

			var mu sync.Mutex
			var events []string
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ev struct{ Target, Kind, Status string }
				if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
					t.Errorf("通知を読めません: %v", err)
				}
				io.Copy(io.Discard, r.Body)
				mu.Lock()
				events = append(events, ev.Target+" "+ev.Kind+" "+ev.Status)
				mu.Unlock()
				tt.respond(w, r)
			}))
			defer hook.Close()
			received := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(events)
			}

			path := filepath.Join(t.TempDir(), "config.yaml")
			body := "tls_warn_days: 100000\ndashboard: {listen: \"127.0.0.1:0\"}\n" +
				"webhook: {url: \"" + hook.URL + "/dummy-secret?token=dummy-secret\", timeout: 30s}\ntargets:\n" +
				"  - {name: tls, url: \"" + tlsSrv.URL + "\", interval: 1h}\n" +
				"  - {name: web, url: \"" + web.URL + "\", interval: 200ms}\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out syncBuffer
			code := make(chan int, 1)
			go func() { code <- run(ctx, []string{"-config", path}, &out) }()
			waitFor := func(what string, ok func() bool) {
				t.Helper()
				deadline := time.Now().Add(5 * time.Second)
				for !ok() {
					if time.Now().After(deadline) {
						t.Fatalf("%s になりません\n通知: %q\n出力:\n%s", what, received(), out.String())
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			waitForLog := func(want string) {
				t.Helper()
				waitFor(want, func() bool { return strings.Contains(out.String(), want) })
			}

			waitForLog(`name="web" unknown → up`)
			waitForLog(`証明書の状態変化: name="tls" unknown → warning`)
			failing.Store(true)
			waitForLog(`name="web" up → down`)
			waitFor("ダウンのまま 3 回確認", func() bool { return downChecks.Load() >= 3 })
			failing.Store(false)
			waitForLog(`name="web" down → up`)
			if tt.working {
				waitFor("通知 4 件", func() bool { return len(received()) >= 4 })
			}

			cancel()
			select {
			case c := <-code:
				if c != 0 {
					t.Errorf("終了コード = %d, want 0", c)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("取り消しても終了しません")
			}

			s := out.String()
			for _, secret := range []string{"dummy-secret", strings.TrimPrefix(hook.URL, "http://")} {
				if strings.Contains(s, secret) {
					t.Errorf("ログに送信先の %q が含まれています:\n%s", secret, s)
				}
			}
			if !tt.working {
				if !strings.Contains(s, "Webhook で通知できませんでした") {
					t.Errorf("送信の失敗がログにありません:\n%s", s)
				}
				return
			}
			got := received()
			if i, j := slices.Index(got, "web http down"), slices.Index(got, "web http up"); i > j {
				t.Errorf("ダウンと復旧の順が逆です: %q", got)
			}
			slices.Sort(got)
			if want := []string{"tls cert warning", "tls http down", "web http down", "web http up"}; !slices.Equal(got, want) {
				t.Errorf("通知 = %q, want %q", got, want)
			}
		})
	}
}
