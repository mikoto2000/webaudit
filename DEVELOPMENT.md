# 開発者向けガイド

利用方法と対応範囲は[README.md](README.md)を参照してください。

## 開発環境とビルド

開発環境はGo 1.27.4。公式の安定版情報とSHA-256を確認して選定しました。MMDBリーダーの依存ソースとライセンスは`vendor/`に保存し、ネットワークなしでビルドできます。

```sh
go test ./...
go vet ./...
go build -trimpath -buildvcs=false -o dist/webaudit ./cmd/webaudit
```

Windowsでのビルド例:

```powershell
go build -trimpath -buildvcs=false -o dist/webaudit-windows-amd64.exe ./cmd/webaudit
$env:GOOS = "linux"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -trimpath -buildvcs=false -o dist/webaudit-linux-amd64 ./cmd/webaudit
```

## リリース

`v1.2.3` のように `v` で始まるタグをpushすると、[リリースワークフロー](.github/workflows/release.yml)が実行されます。タグが指すコミットでテストと静的解析を実行し、成功した場合にWindows / Linux / macOSのamd64・arm64向けバイナリをクロスビルドします。全ビルドが成功すると、GitHub Releaseに以下の6種類のバイナリを添付します。リリースノートは`docs/releases/<tag>.md`があれば使用し、なければ自動生成します。タグと実行ファイルのバージョン一致を確認し、`LICENSE`、`THIRD_PARTY_NOTICES.md`、`SHA256SUMS.txt`も添付します。

- `webaudit-windows-amd64.exe`
- `webaudit-windows-arm64.exe`
- `webaudit-linux-amd64`
- `webaudit-linux-arm64`
- `webaudit-darwin-amd64`
- `webaudit-darwin-arm64`

```sh
git tag v1.2.3
git push origin v1.2.3
```

認証にはGitHub Actionsの`GITHUB_TOKEN`を使用します。リリース作成ジョブに`contents: write`権限を設定しているため、追加のシークレットは不要です。

## 開発用評価

```sh
go run ./tools/evaluate
go run ./tools/benchmark -lines 1000000
go run ./tools/benchmark -lines 1000000 -padding 3000
go run ./tools/watch-benchmark -mode engine -lines 10000
go run ./tools/watch-benchmark -mode simulated -lines 86400
go test ./audit -run='^$' -fuzz=FuzzParse -fuzztime=10s -parallel=4
```

手元のログでバッチ解析を1回実行し、CPU時間の内訳を確認できます。`-bench-log` には入力ログの絶対パスを指定します。

```sh
go test ./audit -run='^$' -bench='^BenchmarkLogFile$/^analysis$' -benchtime=1x -cpuprofile=analysis.prof -args -bench-log=/absolute/path/to/access.log
go tool pprof -top -cum analysis.prof
```

レポート一式の生成を含める場合は `^analysis$` を `^bundle$` に変更します。ベンチマークは既定設定で実行し、生成したレポートを一時ディレクトリから削除します。

## 調査・設計資料

[競合調査](docs/competitor-analysis.md)、[ルール台帳](docs/rule-inventory.md)、[検知設計](docs/detection-design.md) を参照してください。外部データリストは無条件に移植せず、未対応の理由を台帳に記録しています。

監視・Hookは[watch設計](docs/watch-design.md)、[状態設計](docs/watch-state-design.md)、
[Hook設計](docs/hook-design.md)、[検証・性能記録](docs/watch-validation.md)を参照してください。
Linux CIは `CGO_ENABLED=1 go test -race ./...` と、seccompで通信を禁止したwatch/SIGINT試験も実行します。
