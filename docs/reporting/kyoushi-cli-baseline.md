# Kyoushi Scenario 1 における v2.3.0 の CLI 計測

全408,477行の通常解析は全行をパースし、未解析は0行だった。
同じ入力のレポート生成は 699.34 秒で既定の成果物上限1 GiBに達し、マニフェストを生成せず終了した。不審CSVの出力は終了し、関連CSVの途中で停止した。終了時は両CSVと `INCOMPLETE` の3ファイル、合計1,073,740,393バイトだった。一時スプールは削除され、検出CSV・HTML・マニフェストは生成されなかった。

## 測定条件

2026-12-05、Windows 11 Pro 10.0.26300 x64、Core i9-12900（24論理CPU）、メモリ約128 GiB。実行ファイルは v2.3.0 の Windows amd64 配布版、SHA-256 は `cd99c9228796e25ad9d5cb46bbd5520c85960e72290807c3842f809fc9489118`。全ケースに同じバイナリと既定設定を使用した。各条件1回、ベンチマーク同士は順次実行した。開発機の他プロセスによる負荷を含む。

ピークメモリは Windows のプロセスの PeakWorkingSetSize。一時記録は100 ms間隔で観測した非公開リクエストスプールの最大ファイルサイズ。最終出力は終了時に残ったレポートディレクトリの全ファイルの合計で、出力途中のファイルも含む。通常解析はコンソール要約だけを出すためレポートディレクトリは作らない。

## 実ログの結果

| 入力行 | モード | 経過秒 | ピークメモリ MiB | 一時記録 MiB | 終了時の出力 MiB | 終了コード | manifest.complete |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 4,000 | 通常 | 1.03 | 28.04 | 0.00 | 0.00 | 1 | 対象外 |
| 4,000 | レポート一式 | 4.19 | 59.83 | 5.05 | 15.15 | 1 | false |
| 40,000 | 通常 | 7.55 | 33.28 | 0.00 | 0.00 | 1 | 対象外 |
| 40,000 | レポート一式 | 59.39 | 58.65 | 49.50 | 119.07 | 1 | false |
| 408,477 | 通常 | 106.05 | 36.37 | 0.00 | 0.00 | 1 | 対象外 |
| 408,477 | レポート一式 | 699.34 | 43.62 | 469.73 | 1,024.00 | 1 | 未生成 |

4,000行と40,000行ではマニフェストと両HTMLを生成した。未解析は0行。両方で異なる値の保持上限に達し、40,000行では追跡キー・統計詳細の上限も記録した。CLI終了コード1と `complete=false` は、この場合は成果物を生成した部分解析を表す。

### ファイルが最初に見えた時刻

CLI起動からの秒数。100 ms間隔でファイルの存在を観測したため、区間には隣接する処理も含む。短時間で終了して観測できなかった場合は「—」とする。

| 入力行 | 不審CSV | 関連CSV | 検出CSV | report.json | 技術者向けHTML | 終了 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4,000 | 1.34 | 1.55 | 3.38 | 3.98 | 4.09 | 4.19 |
| 40,000 | 11.39 | 14.55 | 56.89 | 58.98 | 59.19 | 59.39 |
| 408,477 | 215.25 | 311.33 | — | — | — | 699.34 |

### 不審・関連リクエストの出力

| 入力行 | 不審CSV MiB | 関連CSV MiB | 不審CSV行 | 関連CSV行 |
| ---: | ---: | ---: | ---: | ---: |
| 4,000 | 0.18 | 7.55 | 86 | 4,000 |
| 40,000 | 1.32 | 108.85 | 452 | 40,000 |
| 408,477 | 150.87 | 873.13 | 52,064 | 314,703 |

全件試験のCSV行数は終了時に残ったファイルをCSVリーダーで数えた値。出力が中断されたファイルでは末尾に不完全なレコードが含まれ得る。解析対象の総件数としては使用できない。

## 送信元の集中と分散

時刻・メソッド・パス・ステータス・User-Agentを固定した4,000行で、送信元IPの割り当てだけを変更した。

| 送信元IP数 | 不審CSV行 | 関連CSV行 | 関連CSV MiB | レポート全体 MiB | 成果物数 | 経過秒 | ピークメモリ MiB | スプール MiB | 終了コード | 完全性 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 200 | 4,000 | 2.62 | 6.45 | 80 | 3.02 | 76.55 | 3.22 | 0 | true |
| 128 | 200 | 1,000 | 0.59 | 17.97 | 314 | 2.78 | 71.50 | 3.55 | 0 | true |

集中時は関連CSVが4倍の行数になった。分散時は個別の成果物数が増え、レポート全体では分散時の方が大きかった。実測のバイト数と警告は[計測値](kyoushi-cli-measurements.json)に収録した。

## 再現手順

Windows x64、Python 3.11以降と [v2.3.0 の配布バイナリ](https://github.com/mikoto2000/webaudit/releases/tag/v2.3.0) を使用する。データは Landauer ほかの [Kyoushi Log Data Set, Scenario 1](https://zenodo.org/records/5779411)。`scenario1.zip` の MD5 は `6706a0bf3f570ef5e7c56bd14e3c08d1`。生ログは配布物に含めていない。

次の Python を計測用ディレクトリで実行する。4,000行と40,000行は同じファイルの末尾で、改行を含む元のバイト列を維持する。合成入力では送信元IPの割り当てだけを変える。

```python
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zipfile import ZipFile

member = "gather/intranet_server/logs/apache2/intranet.company.cyberrange.at-access.log.4"
with ZipFile("scenario1.zip") as z:
    data = z.read(member)
Path("full.log").write_bytes(data)
lines = data.splitlines(keepends=True)
assert len(lines) == 408477
for size in (4000, 40000):
    Path(f"tail-{size}.log").write_bytes(b"".join(lines[-size:]))

start = datetime(2020, 1, 1, tzinfo=timezone.utc)
for peers in (1, 128):
    with Path(f"sources-{peers}.log").open("wb") as f:
        for i in range(4000):
            timestamp = (start + timedelta(seconds=i)).strftime("%d/Jan/%Y:%H:%M:%S +0000")
            uri = "/.env" if i % 20 == 0 else "/catalog"
            status = 404 if i % 4 == 0 else 200
            f.write(f'192.0.2.{1+i%peers} - - [{timestamp}] "GET {uri} HTTP/1.1" {status} 100 "-" "Browser"\n'.encode())
```

以下の PowerShell のパスを実際の配置に合わせる。各出力先は新しいディレクトリを指定する。

```powershell
$measure = 'C:/src/webaudit/tools/measure-report-cli.py'
$exe = './webaudit-windows-amd64.exe'
foreach ($sample in 'tail-4000','tail-40000','full') {
    foreach ($mode in 'analysis','bundle') {
        python $measure $exe "$sample.log" "measure-$sample-$mode" $mode
    }
}
foreach ($peers in 1,128) {
    python $measure $exe "sources-$peers.log" "measure-sources-$peers" bundle
}
```

各ディレクトリの `measurement.json` に実行時間・CLI終了コード・入力ハッシュ・サイズ・ピークメモリ・成果物の初回観測時刻を保存する。通常解析はコンソール要約を使用する。どちらのモードも標準出力と標準エラーを計測用ファイルに保存する。出力容量の表にはコンソール出力と計測記録を含めていない。
