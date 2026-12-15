# home-lab-monitor

自宅サーバー（Raspberry Pi / NAS / Cloudflare Tunnel 経由のサービス）の死活と証明書期限を見張る、小さな監視ツール。

## 技術構成（予定）
- Go（単一バイナリ、設定は YAML）
- 監視対象は設定ファイルで指定（実ホスト名やトークンはリポジトリにコミットしない。サンプル設定のみ置く）

## 開発の進め方
- タスク: GitHub Issues（1 Issue = 1 PR）
