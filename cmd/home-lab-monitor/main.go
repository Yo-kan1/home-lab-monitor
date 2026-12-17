// home-lab-monitor は自宅サーバーの死活と証明書の期限を見張る監視ツール。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/dashboard"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
	"github.com/Yo-kan1/home-lab-monitor/internal/notify"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

// run は ctx が取り消されるまで監視を続ける。
// 戻り値は終了コード（0: 成功、1: 設定の誤りか、ダッシュボードを開始できない、2: 引数の誤り）。
func run(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("home-lab-monitor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "config.yaml", "設定ファイルの`パス`")
	check := fs.Bool("check", false, "設定を検証するだけで終了する")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "不明な引数です: %q（設定ファイルは -config で指定してください）\n", fs.Args())
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	logger := log.New(stderr, "", log.LstdFlags)
	if *check {
		logger.Printf("設定に問題はありません: %s（監視対象 %d 件）", *configPath, len(cfg.Targets))
		return 0
	}

	logger.Printf("設定を読み込みました: %s（監視対象 %d 件）", *configPath, len(cfg.Targets))
	for _, t := range cfg.Targets {
		logger.Printf("監視対象: name=%q url=%s interval=%s", t.Name, t.RedactedURL(), t.Interval)
	}

	// 使用中のポートなどにすぐ気づけるよう、監視を始める前に待ち受けを確かめる。
	ln, err := net.Listen("tcp", cfg.Dashboard.Listen)
	if err != nil {
		logger.Printf("ダッシュボードを開始できません（dashboard.listen を確認してください）: %v", err)
		return 1
	}

	notifier := notify.New(cfg.Webhook, logger)
	if notifier != nil {
		logger.Print("Webhook 通知: 有効")
	} else {
		logger.Print("Webhook 通知: 無効（webhook.url が設定されていません）")
	}
	m := monitor.New(cfg.Targets, monitor.Options{
		TLSWarnDays: cfg.TLSWarnDays,
		OnChange: func(c monitor.Change) {
			logChange(logger, c)
			notifier.StatusChange(c)
		},
		OnCertChange:  func(c monitor.CertChange) { logCertChange(logger, c) },
		OnCertChecked: notifier.CertChecked,
	})
	stopDashboard := serveDashboard(ln, dashboard.Handler(dashboard.Options{
		Snapshots:   m.Snapshots,
		TLSWarnDays: cfg.TLSWarnDays,
		Logger:      logger,
	}), logger)
	defer stopDashboard()
	logger.Printf("ダッシュボード: http://%s/", ln.Addr())

	logger.Print("監視を開始します（Ctrl-C で終了）")
	m.Run(ctx)
	notifier.Close()
	logger.Print("監視を終了しました")
	return 0
}

// serveDashboard は ln でダッシュボードを配信し、配信を止める関数を返す。
// 配信が途中で失敗しても、監視とログは続ける。
func serveDashboard(ln net.Listener, h http.Handler, logger *log.Logger) (stop func()) {
	srv := &http.Server{
		Handler:      h,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  time.Minute,
		ErrorLog:     logger,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("ダッシュボードが止まりました（監視は続けます）: %v", err)
		}
	}()
	return func() {
		// 表示の途中なら少しだけ待ち、残った接続は切る。
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
		<-done
	}
}

func logChange(logger *log.Logger, c monitor.Change) {
	detail := fmt.Sprintf("status=%d", c.Result.StatusCode)
	if c.Result.Error != "" {
		detail = fmt.Sprintf("error=%q", c.Result.Error)
	}
	logger.Printf("状態変化: name=%q %s → %s %s time=%s",
		c.Target.Name, c.From, c.To, detail, c.Result.Latency.Round(time.Millisecond))
}

func logCertChange(logger *log.Logger, c monitor.CertChange) {
	var detail string
	if !c.Result.NotAfter.IsZero() {
		detail = fmt.Sprintf(" days_left=%d not_after=%s", c.Result.DaysLeft, c.Result.NotAfter.UTC().Format(time.RFC3339))
	}
	if c.Result.Error != "" {
		detail += fmt.Sprintf(" error=%q", c.Result.Error)
	}
	logger.Printf("証明書の状態変化: name=%q %s → %s%s", c.Target.Name, c.From, c.To, detail)
}
