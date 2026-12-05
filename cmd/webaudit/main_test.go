package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"webaudit/audit"
)

const logLine = `192.0.2.1 - - [01/Nov/2026:00:00:00 +0000] "GET /.env HTTP/1.1" 200 42`

func TestOutputCreatesMissingParents(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		d := t.TempDir()
		input := filepath.Join(d, "access.log")
		if err := os.WriteFile(input, []byte(logLine+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(d, "output", "nested", "index.html")
		args := []string{"-o", output, input}
		if verbose {
			args = append(args, "--verbose")
		}
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 0 {
			t.Fatalf("verbose=%v: code %d: %s", verbose, code, stderr.String())
		}
		data, err := os.ReadFile(output)
		if err != nil || !strings.Contains(string(data), "</html>") {
			t.Fatalf("missing complete HTML: %v", err)
		}
		if code := run(args, &out, &stderr); code != 2 {
			t.Fatalf("overwrite accepted: %d", code)
		}
		after, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(data, after) {
			t.Fatal("existing report changed", err)
		}
		if code := run([]string{input, "-o", filepath.Join(input, "nested", "report.html")}, &out, &stderr); code != 2 {
			t.Fatalf("file parent accepted: %d", code)
		}
		original, err := os.ReadFile(input)
		if err != nil || string(original) != logLine+"\n" {
			t.Fatal("input changed", err)
		}
	}
}

func TestCLI(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "access.log")
	_ = os.WriteFile(p, []byte(logLine+"\n"), 0600)
	for _, args := range [][]string{{p}, {p, "--verbose"}, {p, "--format", "json"}, {"--format=csv", p}} {
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 0 {
			t.Fatalf("%v code %d %s", args, code, err.String())
		}
		if out.Len() == 0 {
			t.Fatal("empty output")
		}
	}
	entries, _ := os.ReadDir(d)
	if len(entries) != 1 {
		t.Fatal("unsolicited output file")
	}
	outPath := filepath.Join(d, "report.html")
	var out, err bytes.Buffer
	if run([]string{p, "-o", outPath}, &out, &err) != 0 {
		t.Fatal(err.String())
	}
	b, _ := os.ReadFile(outPath)
	if !strings.Contains(string(b), "<!doctype html>") {
		t.Fatal(string(b))
	}
	if run([]string{p, "-o", p}, &out, &err) != 2 {
		t.Fatal("input overwrite")
	}
	orig, _ := os.ReadFile(p)
	if string(orig) != logLine+"\n" {
		t.Fatal("changed original")
	}
	if run([]string{p, "-o", outPath}, &out, &err) != 2 {
		t.Fatal("report overwrite")
	}
	if run(nil, &out, &err) != 2 || run([]string{p, "--format", "invalid"}, &out, &err) != 2 || run([]string{p, "--max-keys", "-1"}, &out, &err) != 2 {
		t.Fatal("bad arguments accepted")
	}
	if run([]string{filepath.Join(d, "missing")}, &out, &err) != 1 {
		t.Fatal("missing input successful")
	}
}

func TestGeoIPCLI(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(p, []byte(strings.Replace(logLine, "192.0.2.1", "8.8.8.8", 1)+"\n"), 0600)
	for _, format := range []string{"json", "csv", "html", "summary"} {
		args := []string{p, "--geoip-country", "../../audit/testdata/geoip/country.mmdb", "--geoip-asn", "../../audit/testdata/geoip/asn.mmdb"}
		if format != "summary" {
			args = append(args, "--format", format)
		}
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 0 {
			t.Fatalf("%s: %d %s", format, code, err.String())
		}
		if !strings.Contains(out.String(), "64500") {
			t.Fatal("missing ASN", format)
		}
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "missing.mmdb"), p} {
		var out, err bytes.Buffer
		if run([]string{p, "--geoip-country", path}, &out, &err) != 2 || !strings.Contains(err.String(), "GeoIP country database") || out.Len() != 0 {
			t.Fatalf("explicit invalid DB: %s %s", out.String(), err.String())
		}
	}
}

func TestFailedReportFileIsRemovedAndCanBeRetried(t *testing.T) {
	for _, failure := range []string{"write", "close"} {
		t.Run(failure, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.html")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			injected := errors.New("injected write failure")
			err = writeAndCloseReport(f, func(w io.Writer) error {
				if _, err := io.WriteString(w, "partial sensitive report"); err != nil {
					return err
				}
				if failure == "close" {
					return f.Close()
				}
				return injected
			})
			if err == nil || failure == "write" && !errors.Is(err, injected) {
				t.Fatal("failure lost", err)
			}
			if _, err = os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("failed output remains", err)
			}
			log := filepath.Join(t.TempDir(), "access.log")
			if err = os.WriteFile(log, []byte(logLine+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			var out, stderr bytes.Buffer
			if code := run([]string{log, "-o", path}, &out, &stderr); code != 0 {
				t.Fatal("cannot retry", code, stderr.String())
			}
		})
	}
}

type failedSummaryWriter struct{}

func TestReportDirectoryByteLimits(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "access.log")
	if err := os.WriteFile(input, []byte(logLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		flags []string
		limit float64
		code  int
	}{
		{"default", nil, 0, 0},
		{"limited", []string{"--max-report-bytes", "131072"}, 131072, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(dir, tc.name)
			var stderr bytes.Buffer
			args := append([]string{input, "--report-dir", target}, tc.flags...)
			if code := run(args, io.Discard, &stderr); code != tc.code {
				t.Fatalf("exit %d: %s", code, stderr.String())
			}
			data, err := os.ReadFile(filepath.Join(target, "manifest.json"))
			var manifest audit.BundleManifest
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.Settings["max_output_bytes"] != tc.limit || manifest.Settings["max_spool_bytes"] != float64(1<<30) || manifest.OutputLimited != (tc.code == 1) || manifest.Complete != (tc.code == 0) {
				t.Fatalf("unexpected manifest limits or status: %v, complete=%v, limited=%v", manifest.Settings, manifest.Complete, manifest.OutputLimited)
			}
		})
	}
	for _, value := range []string{"0", "-1", "1125899906842625", "invalid"} {
		if code := run([]string{input, "--max-report-bytes", value}, io.Discard, io.Discard); code != 2 {
			t.Errorf("invalid limit %s: exit %d", value, code)
		}
	}
}

func (failedSummaryWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSuccessfulReportSurvivesSummaryFailure(t *testing.T) {
	log := filepath.Join(t.TempDir(), "access.log")
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(log, []byte(logLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := run([]string{log, "-o", path, "--format", "json"}, failedSummaryWriter{}, &stderr); code != 1 {
		t.Fatal(code, stderr.String())
	}
	data, err := os.ReadFile(path)
	var r audit.Report
	if err != nil || json.Unmarshal(data, &r) != nil || r.Parsed != 1 {
		t.Fatal("successful report removed or incomplete", err)
	}
}

func TestHTMLUpstreamRawLogsFromGzip(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "access.log.gz")
	file, err := os.Create(input)
	if err != nil {
		t.Fatal(err)
	}
	gzipWriter := gzip.NewWriter(file)
	raw := strings.Replace(logLine, "/.env", "/.env?q=<script>bad</script>", 1)
	if _, err := gzipWriter.Write([]byte(raw + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, toFile := range []bool{false, true} {
		args := []string{input}
		output := filepath.Join(dir, "report.html")
		if toFile {
			args = append(args, "-o", output)
		} else {
			args = append(args, "--format", "html")
		}
		var out, errout bytes.Buffer
		if code := run(args, &out, &errout); code != 0 {
			t.Fatalf("code %d: %s", code, errout.String())
		}
		html := out.String()
		if toFile {
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			html = string(data)
		}
		at := strings.Index(html, `<article id="DET-`)
		if at < 0 {
			t.Fatal("missing upstream detail")
		}
		details := html[at:]
		if !strings.Contains(details, "<pre>192.0.2.1") || !strings.Contains(details, "&lt;script&gt;bad&lt;/script&gt;") || strings.Contains(details, "<script>bad</script>") {
			t.Fatal("missing or unsafe raw source logs")
		}
	}
}

func TestInvestigationBundleCLI(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "a.log")
	target := filepath.Join(dir, "report")
	if err := os.WriteFile(input, []byte(logLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{input, "--report-dir", target, "--system-name", "test-system", "--investigator", "test-analyst", "--report-title", "Test report"}
	var out, errout bytes.Buffer
	if code := run(args, &out, &errout); code != 0 {
		t.Fatalf("code %d: %s", code, errout.String())
	}
	data, err := os.ReadFile(filepath.Join(target, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("test-system")) || !bytes.Contains(data, []byte("test-analyst")) {
		t.Fatal("metadata missing")
	}
	if code := run(args, &out, &errout); code != 1 {
		t.Fatal("existing bundle must be rejected", code)
	}
	if code := run([]string{input, "--report-dir", filepath.Join(dir, "invalid"), "-o", filepath.Join(dir, "old.html")}, &out, &errout); code != 2 {
		t.Fatal("ambiguous output modes accepted", code)
	}
	if _, err := os.Stat(filepath.Join(target, "INCOMPLETE")); !os.IsNotExist(err) {
		t.Fatal("completed output marked incomplete")
	}
}
