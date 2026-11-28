Synthetic demonstration only. The 2xx sensitive-resource sequence suggests exposure but does not confirm it; the SQLi 500 remains unknown. JSON/CSV examples use portable source references to examples/sample.log. Generated technical HTML and its embedded annexes record the source paths from the generation environment.

HTMLのサンプルは単一ファイルの技術者向け報告で、既定の日本語です。一式のサンプルは `investigation-ja/index.html` / `investigation-en/index.html` から幹部向け・技術者向けを選べます。英語で生成する場合は`webaudit examples/sample.log --lang en -o report-en.html`を実行してください。元ログやルールIDは翻訳しません。

## GeoIP合成例

`geoip-sample-report.html`と`geoip-sample.log`は合成MMDBによる例です。公開IPも架空の国・ASNへ割り当てており、現実の所在地・運営者を示しません。再生成はリポジトリルートで`go run ./tools/geoip-example`。実DBや通信は不要です。
