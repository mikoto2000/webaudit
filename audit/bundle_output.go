package audit

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// CSVExport describes a prefix of the logical CSV records, excluding its header.
// RowsTotal counts the records offered by this export, within any input/spool limits.
type CSVExport struct {
	Path           string `json:"path"`
	RowsWritten    int64  `json:"rows_written"`
	RowsTotal      int64  `json:"rows_total"`
	Bytes          int64  `json:"bytes"`
	Truncated      bool   `json:"truncated"`
	LastSourceFile string `json:"last_source_file,omitempty"`
	LastSourceLine string `json:"last_source_line,omitempty"`
}

type csvBoundary struct {
	bytes, rows int64
	file, line  string
}

type bundleCSVFile struct {
	path  string
	total int64
	end   csvBoundary
	// Start with the header, then retain sparse complete-record boundaries.
	// This also works for quoted fields containing embedded newlines.
	boundaries []csvBoundary
}

func (f *bundleCSVFile) coverage() CSVExport {
	return CSVExport{Path: f.path, RowsWritten: f.end.rows, RowsTotal: f.total, Bytes: f.end.bytes,
		Truncated: f.end.rows < f.total, LastSourceFile: f.end.file, LastSourceLine: f.end.line}
}

func (b *bundleWriter) csv(name string, header []string, rows func(func(...string) error) error) error {
	var record bytes.Buffer
	encoder := csv.NewWriter(&record)
	encode := func(fields []string) error {
		record.Reset()
		if err := encoder.Write(fields); err != nil {
			return err
		}
		encoder.Flush()
		return encoder.Error()
	}
	if err := encode(header); err != nil {
		return err
	}
	if err := b.makeRoom(int64(record.Len())); err != nil {
		return err
	}
	capacity := b.limit - b.used
	file := &bundleCSVFile{path: name, end: csvBoundary{bytes: int64(record.Len())}}
	if b.limit > 0 {
		file.boundaries = []csvBoundary{file.end}
	}
	interval := max(1, min(int64(64<<10), b.limit/1024))
	source, line := slices.Index(header, "source_file"), slices.Index(header, "source_line")
	err := b.write(name, func(w io.Writer) error {
		out := bufio.NewWriter(w)
		if _, err := out.Write(record.Bytes()); err != nil {
			return err
		}
		safe := make([]string, len(header))
		err := rows(func(row ...string) error {
			file.total++
			if len(row) != len(header) {
				return fmt.Errorf("%s: expected %d CSV fields, got %d", name, len(header), len(row))
			}
			// Never resume after the first record that did not fit.
			if file.total-1 != file.end.rows {
				return nil
			}
			for i, v := range row {
				safe[i] = csvSafe(reportCSVValue(v, header[i], b.maskSecrets))
			}
			if err := encode(safe); err != nil {
				return err
			}
			size := int64(record.Len())
			if b.limit > 0 && size > capacity-file.end.bytes {
				return nil
			}
			if _, err := out.Write(record.Bytes()); err != nil {
				return err
			}
			file.end.bytes += size
			file.end.rows++
			if source >= 0 && line >= 0 {
				file.end.file, file.end.line = safe[source], safe[line]
			}
			if b.limit > 0 && file.end.bytes-file.boundaries[len(file.boundaries)-1].bytes >= interval {
				file.boundaries = append(file.boundaries, file.end)
			}
			return nil
		})
		if err != nil {
			return err
		}
		return out.Flush()
	})
	if err == nil && b.limit > 0 {
		b.csvFiles = append(b.csvFiles, file)
	}
	return err
}

// Make room for headers and closing documents by shortening the largest CSVs
// at record boundaries. The underlying observations and counters stay intact.
func (b *bundleWriter) makeRoom(needed int64) error {
	for b.limit > 0 && needed > b.limit-b.used {
		var largest *bundleCSVFile
		var available int64
		for _, f := range b.csvFiles {
			size := f.end.bytes - f.boundaries[0].bytes
			if size > available {
				largest, available = f, size
			}
		}
		if largest == nil {
			return fmt.Errorf("report output byte limit too small for CSV headers, HTML and manifest")
		}
		target := max(largest.boundaries[0].bytes, largest.end.bytes-(needed-(b.limit-b.used)))
		i := sort.Search(len(largest.boundaries), func(i int) bool { return largest.boundaries[i].bytes > target }) - 1
		end := largest.boundaries[i]
		if err := os.Truncate(filepath.Join(b.dir, filepath.FromSlash(largest.path)), end.bytes); err != nil {
			return err
		}
		b.used -= largest.end.bytes - end.bytes
		largest.end = end
		largest.boundaries = largest.boundaries[:i+1]
	}
	return nil
}

type byteCounter int64

func (n *byteCounter) Write(p []byte) (int, error) {
	*n += byteCounter(len(p))
	return len(p), nil
}

func sizedArtifact(name string, size int64) BundleArtifact {
	// Hash placeholders occupy exactly the same encoded space as the final SHA-256.
	return BundleArtifact{Path: name, Bytes: size, SHA256: strings.Repeat("0", 64)}
}

func (b *bundleWriter) finishReport(r *InvestigationReport, manifest BundleManifest) error {
	var headers int64
	for _, file := range b.csvFiles {
		headers += file.boundaries[0].bytes
		if file.end.rows < file.total {
			r.OutputLimited = true
		}
	}
	docs := writeBundleDocuments
	for b.limit > 0 {
		if r.OutputLimited {
			if r.Status != "failed" {
				r.Status = "partial"
			}
			r.Complete = false
			r.EvidenceComplete = false
			r.DecisionSupport.Complete = false
			r.Analysis.warn("Report output byte limit reached; inspect CSV export coverage in the HTML reports and manifest")
			r.CSVExports = nil
			for _, file := range b.csvFiles {
				r.CSVExports = append(r.CSVExports, file.coverage())
			}
		}
		manifest.Complete = r.Complete
		manifest.Warnings = r.Analysis.Warnings
		manifest.OutputLimited = r.OutputLimited
		manifest.CSVExports = r.CSVExports
		// Measure using the real serializers. HTML, prompts and inventory sizes
		// depend on the run; a fixed reservation cannot guarantee finalization.
		b.stage("Sizing report documents")
		measure := &bundleWriter{measuring: true}
		if err := docs(measure, r); err != nil {
			return err
		}
		manifest.Artifacts = nil
		for _, f := range b.csvFiles {
			manifest.Artifacts = append(manifest.Artifacts, sizedArtifact(f.path, f.end.bytes))
		}
		manifest.Artifacts = append(manifest.Artifacts, measure.measured...)
		if err := measure.json("manifest.json", manifest); err != nil {
			return err
		}
		if measure.used <= b.limit-b.used {
			break
		}
		if !r.OutputLimited {
			r.OutputLimited = true
			continue
		}
		if !manifest.CompactHTML && measure.used > b.limit-headers {
			manifest.CompactHTML = true
			docs = writeCompactDocuments
			continue
		}
		if err := b.makeRoom(measure.used); err != nil {
			return err
		}
		// Trimming changes counts, last-source references and serialized lengths.
	}
	b.stage("Generating HTML and supporting files")
	if err := docs(b, r); err != nil {
		return err
	}
	b.stage("Verifying artifacts and writing manifest")
	artifacts, err := b.artifacts()
	if err != nil {
		return err
	}
	manifest.Artifacts = artifacts
	return b.json("manifest.json", manifest)
}

// Very small configured budgets may not fit the usual HTML and its supporting
// artifacts even with empty CSVs. Keep self-contained summaries and live links.
var compactReport = template.Must(template.New("compact").Parse(`<!doctype html><html lang="{{.Lang}}"><meta charset="utf-8"><title>{{.Title}}</title><main><h1>{{.Title}}</h1><p>{{.Reason}}</p><p>{{.Reading}}</p><p>{{.Findings}}</p><p><a href="{{.Other}}">{{.OtherTitle}}</a> · <a href="manifest.json">{{.Manifest}}</a></p>{{.Coverage}}</main></html>`))

func writeCompactDocuments(w *bundleWriter, r *InvestigationReport) error {
	lang := r.Metadata.Language
	l := func(ja, en string) string { return audienceText(lang, ja, en) }
	table, err := renderCSVExportCoverage(lang, r.CSVExports)
	if err != nil {
		return err
	}
	titles := []string{l("幹部向け報告", "Executive report"), l("技術者向け報告", "Technical report")}
	names := []string{"executive-summary.html", "technical-report.html"}
	for i, name := range names {
		page := struct {
			Lang, Title, Reason, Reading, Findings, Other, OtherTitle, Manifest string
			Coverage                                                            template.HTML
		}{lang, titles[i], l("出力上限のため簡易版を表示しています。", "The output limit required a compact report."), r.ReadingSummary(),
			fmt.Sprintf(l("不審なアクセス記録 %d 件、事案 %d 件、うち優先確認 %d 件。", "Suspicious access records: %d. Cases: %d, including %d priority cases."), r.Summary.SuspiciousRequests, r.Summary.Findings, r.Summary.PriorityFindings),
			names[1-i], titles[1-i], l("マニフェスト", "Manifest"), table}
		if err := w.write(name, func(out io.Writer) error { return compactReport.Execute(out, page) }); err != nil {
			return err
		}
	}
	return w.write("index.html", func(out io.Writer) error {
		_, err := fmt.Fprintf(out, `<!doctype html><html lang="%s"><meta charset="utf-8"><title>WebAudit</title><h1>WebAudit</h1><p><a href="%s">%s</a> · <a href="%s">%s</a> · <a href="manifest.json">Manifest</a></p></html>`, lang, names[0], titles[0], names[1], titles[1])
		return err
	})
}

var csvCoverageTable = template.Must(template.New("coverage").Parse(`<section id="csv-export-coverage"><h2>{{.Title}}</h2><p>{{.Explanation}}</p><details><summary>{{.Written}} / {{.Total}}</summary><table><thead><tr><th>CSV</th><th>{{.Written}}</th><th>{{.Total}}</th><th>{{.Status}}</th><th>{{.Last}}</th></tr></thead><tbody>{{range .Files}}<tr><td><a href="{{.Path}}">{{.Path}}</a></td><td>{{.RowsWritten}}</td><td>{{.RowsTotal}}</td><td>{{if .Truncated}}{{$.Truncated}}{{else}}{{$.Complete}}{{end}}</td><td>{{if .LastSourceLine}}{{.LastSourceFile}}:{{.LastSourceLine}}{{else}}—{{end}}</td></tr>{{end}}</tbody></table></details></section>`))

// Values from the log are escaped by html/template before this fragment enters a page.
func renderCSVExportCoverage(lang string, files []CSVExport) (template.HTML, error) {
	if len(files) == 0 {
		return "", nil
	}
	l := func(ja, en string) string { return audienceText(lang, ja, en) }
	view := struct {
		Title, Explanation, Written, Total, Last, Status, Complete, Truncated string
		Files                                                                 []CSVExport
	}{
		l("出力上限とCSVの収録範囲", "Output limit and CSV coverage"),
		l("出力上限に達しました。各CSVには出力候補の先頭から収録済み件数までを保存しています。件数はヘッダーを除きます。出力候補数は入力・一時記録・各集計の収集範囲に限られます。", "The output limit was reached. Each CSV contains the first reported number of eligible records, excluding the header. Eligible totals reflect input, spool and collection limits."),
		l("収録済み", "Written"), l("出力候補", "Eligible"), l("最後に収録した原本行", "Last included source row"), l("出力状態", "Export status"), l("全候補を収録", "All eligible records"), l("出力上限で打ち切り", "Truncated by output limit"), files}
	var buf bytes.Buffer
	err := csvCoverageTable.Execute(&buf, view)
	return template.HTML(buf.String()), err
}

func (r *InvestigationReport) CSVExportCoverageHTML() (template.HTML, error) {
	return renderCSVExportCoverage(r.Metadata.Language, r.CSVExports)
}
