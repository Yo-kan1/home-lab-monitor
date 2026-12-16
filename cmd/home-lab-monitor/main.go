// home-lab-monitor は自宅サーバーの死活と証明書の期限を見張る監視ツール。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
	"github.com/Yo-kan1/home-lab-monitor/internal/monitor"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

// run は ctx が取り消されるまで監視を続ける。
// 戻り値は終了コード（0: 成功、1: 設定の誤り、2: 引数の誤り）。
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

	logger.Print("監視を開始します（Ctrl-C で終了）")
	monitor.New(cfg.Targets, monitor.Options{
		TLSWarnDays:  cfg.TLSWarnDays,
		OnChange:     func(c monitor.Change) { logChange(logger, c) },
		OnCertChange: func(c monitor.CertChange) { logCertChange(logger, c) },
	}).Run(ctx)
	logger.Print("監視を終了しました")
	return 0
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
