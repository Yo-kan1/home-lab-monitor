# home-lab-monitor

自宅サーバー（Raspberry Pi / NAS / Cloudflare Tunnel 経由のサービス）の死活と証明書期限を見張る、小さな監視ツール。

## 技術構成（予定）
- Go（単一バイナリ、設定は YAML）
- 監視対象は設定ファイルで指定（実ホスト名やトークンはリポジトリにコミットしない。サンプル設定のみ置く）

## 開発の進め方
- タスク: GitHub Issues（1 Issue = 1 PR）

## 使い方

Go 1.23.4 以上が必要。

```sh
# ビルド
go build -o home-lab-monitor ./cmd/home-lab-monitor

# サンプル設定で起動
./home-lab-monitor -config config.example.yaml

# 自分の設定を作る（config.yaml は .gitignore 済み）
cp config.example.yaml config.yaml
./home-lab-monitor -check   # 検証だけして終了
./home-lab-monitor          # 起動
```

現時点では、設定を読み込んで監視対象の一覧をログに出すところまで。監視ループは #2 で実装する。

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `-config` | `config.yaml` | 設定ファイルのパス |
| `-check` | `false` | 設定を検証するだけで終了する |

終了コードは、成功が 0、設定の誤りが 1、引数の誤りが 2。

### 設定形式

```yaml
targets:
  - name: nas
    url: https://nas.local:5001/
    interval: 1m
```

| 項目 | 必須 | 説明 |
| --- | --- | --- |
| `name` | ○ | 対象の名前。重複不可 |
| `url` | ○ | `http://` または `https://` の URL |
| `interval` | ○ | 監視間隔。`30s`、`1m`、`1m30s` のように単位を付ける。0 より大きい値 |

`targets` は 1 件以上必要。上の表にない項目や、同じ項目の二重定義は、打ち間違いに気づけるようエラーにする。

誤りがあると起動せず、見つかったものをまとめて表示する。

```text
設定ファイル config.yaml: 設定に 2 件の誤りがあります:
  - 1 番目の対象 "nas"（2 行目）: url: http:// または https:// で始まる URL にしてください
  - 2 番目の対象 "blog"（5 行目）: interval: 必須です
```

## 開発

```sh
go vet ./...
go test ./...
go build ./...
```

CI（GitHub Actions）でも同じ 3 つを実行する。
