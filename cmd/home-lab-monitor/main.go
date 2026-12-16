// home-lab-monitor は自宅サーバーの死活を見張る監視ツール。
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/Yo-kan1/home-lab-monitor/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

// run は終了コードを返す（0: 成功、1: 設定の誤り、2: 引数の誤り）。
func run(args []string, stderr io.Writer) int {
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
		// Redacted は URL に埋め込まれたパスワードを伏せる。
		logger.Printf("監視対象: name=%q url=%s interval=%s", t.Name, t.URL.Redacted(), t.Interval)
	}
	// TODO(#2): ここで監視ループを開始する。
	logger.Print("監視ループは未実装のため終了します")
	return 0
}
