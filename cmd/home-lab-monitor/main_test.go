package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const sampleConfig = "../../config.example.yaml"

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	invalid := write("invalid.yaml", "targets:\n  - name: nas\n")
	// 実行環境で使用中のポートとぶつからないよう、空いているポートで待ち受ける。
	sample, err := os.ReadFile(sampleConfig)
	if err != nil {
		t.Fatal(err)
	}
	startable := write("sample.yaml", strings.Replace(string(sample), "127.0.0.1:8080", "127.0.0.1:0", 1))
	used, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer used.Close()
	inUse := write("in-use.yaml", "dashboard: {listen: \""+used.Addr().String()+"\"}\ntargets:\n  - {name: nas, url: \"https://nas.local/\", interval: 30s}\n")
	secret := write("secret.yaml", "dashboard: {listen: \"127.0.0.1:0\"}\ntargets:\n  - {name: nas, url: \"https://dummy-user:dummy-secret@nas.local:5001/dummy-secret?token=dummy-secret#dummy-secret\", interval: 30s}\n")

	tests := []struct {
		name     string
		args     []string
		wantCode int
		want     string
		notWant  string
	}{
		{"サンプル設定で起動", []string{"-config", startable}, 0, `name="nas" url=https://nas.local:5001 interval=1m0s`, ""},
		{"サンプル設定を検証", []string{"-check", "-config", sampleConfig}, 0, "設定に問題はありません", "監視対象: name="},
		{"誤った設定", []string{"-check", "-config", invalid}, 1, "設定に 2 件の誤りがあります", ""},
		{"URL のパス・クエリ・認証情報をログに出さない", []string{"-config", secret}, 0, `name="nas" url=https://nas.local:5001 interval=30s`, "dummy-"},
		{"ダッシュボードのポートが使用中", []string{"-config", inUse}, 1, "ダッシュボードを開始できません", "監視を開始します"},
		{"余分な引数", []string{"config.yaml"}, 2, "-config で指定", ""},
		{"-h でフラグ説明を表示", []string{"-h"}, 0, "-config", ""},
		{"未定義のフラグ", []string{"-nope"}, 2, "flag provided but not defined: -nope", ""},
	}
	// 取り消し済みの ctx を渡し、設定の URL へ接続せずに終了させる。
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out strings.Builder
			if code := run(ctx, tt.args, &out); code != tt.wantCode {
				t.Errorf("終了コード = %d, want %d", code, tt.wantCode)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Errorf("出力に %q がありません:\n%s", tt.want, out.String())
			}
			if tt.notWant != "" && strings.Contains(out.String(), tt.notWant) {
				t.Errorf("出力に %q が含まれています:\n%s", tt.notWant, out.String())
			}
		})
	}
}

// syncBuffer は、書き込み中に別の goroutine から読めるバッファ。
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestRunMonitorsUntilCanceled(t *testing.T) {
	var failing atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	// httptest の証明書は自己署名で、期限は 2084 年。しきい値を大きくして warning にする。
	tlsSrv := httptest.NewUnstartedServer(http.NotFoundHandler())
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsSrv.StartTLS()
	defer tlsSrv.Close()
	path := filepath.Join(t.TempDir(), "config.yaml")
	// once は間隔が長いので、起動直後に確認しなければログに現れない。
	body := "tls_warn_days: 100000\ndashboard: {listen: \"127.0.0.1:0\"}\ntargets:\n" +
		"  - {name: tls, url: \"" + tlsSrv.URL + "/dummy-secret?token=dummy-secret\", interval: 1h}\n" +
		"  - {name: once, url: \"" + srv.URL + "\", interval: 1h}\n" +
		"  - {name: web, url: \"" + srv.URL + "/dummy-secret?token=dummy-secret\", interval: 500ms}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out syncBuffer
	code := make(chan int, 1)
	go func() { code <- run(ctx, []string{"-config", path}, &out) }()

	waitFor := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(out.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("出力に %q が現れません:\n%s", want, out.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(`name="once" unknown → up status=200`)
	waitFor(`name="web" unknown → up status=200`)
	waitFor(`証明書の状態変化: name="tls" unknown → warning days_left=`)

	_, rest, _ := strings.Cut(out.String(), "ダッシュボード: ")
	dashboardURL, _, _ := strings.Cut(rest, "\n")
	resp, err := http.Get(dashboardURL)
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<h2>once</h2>", "<h2>tls</h2>", "HTTP 200", "しきい値の 100000 日"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("ダッシュボードに %q がありません:\n%s", want, page)
		}
	}

	failing.Store(true)
	waitFor(`name="web" up → down status=500`)
	failing.Store(false)
	waitFor(`name="web" down → up status=200`)

	cancel()
	select {
	case c := <-code:
		if c != 0 {
			t.Errorf("終了コード = %d, want 0", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取り消しても終了しません")
	}
	if s := out.String(); !strings.Contains(s, "監視を終了しました") || strings.Contains(s, "dummy-secret") {
		t.Errorf("終了のログがないか、トークンが含まれています:\n%s", s)
	}
	if s := out.String(); strings.Contains(s, `証明書の状態変化: name="web"`) {
		t.Errorf("HTTP の対象で証明書を確認しています:\n%s", s)
	}
}
