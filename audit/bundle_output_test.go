package audit

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestBundleCSVStopsAtWholeRecord(t *testing.T) {
	dir := t.TempDir()
	header := []string{"source_file", "source_line", "value"}
	first := []string{"access.log", "1", "first, \"quoted\"\nline"}
	large := []string{"access.log", "2", strings.Repeat("x", 200)}
	small := []string{"access.log", "3", "x"}
	b := &bundleWriter{dir: dir, limit: 110}
	emit := func(write func(...string) error) error {
		for _, row := range [][]string{first, large, small} {
			if err := write(row...); err != nil {
				return err
			}
		}
		return nil
	}
	if err := b.csv("evidence.csv", header, emit); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "evidence.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	records, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// Control characters in user data are made visible by the CSV exporter.
	if len(records) != 2 || records[1][0] != "access.log" || !strings.Contains(records[1][2], `"quoted"`) {
		t.Fatalf("invalid prefix %q", records)
	}
	status := b.csvFiles[0].coverage()
	if !status.Truncated || status.RowsWritten != 1 || status.RowsTotal != 3 || status.LastSourceLine != "1" {
		t.Fatal(status)
	}

	expected := errors.New("source read failed")
	err = b.csv("failed.csv", header, func(write func(...string) error) error {
		if err := write(large...); err != nil {
			return err
		}
		return expected
	})
	if !errors.Is(err, expected) {
		t.Fatalf("source error after output limit: %v", err)
	}
	if err := b.csv("evidence.csv", header, emit); !errors.Is(err, os.ErrExist) {
		t.Fatalf("file error suppressed: %v", err)
	}
}

func TestUnlimitedBundleCSVBeyondPreviousLimit(t *testing.T) {
	// Start at the old limit without allocating a GiB of test data.
	b := &bundleWriter{dir: t.TempDir(), used: 1 << 30, limit: BundleOptions{}.defaults().MaxOutputBytes}
	err := b.csv("rows.csv", []string{"value"}, func(write func(...string) error) error {
		return write("after the first GiB")
	})
	if err != nil {
		t.Fatal(err)
	}
	rows := bundleCSV(t, filepath.Join(b.dir, "rows.csv"))
	if len(rows) != 1 || rows[0]["value"] != "after the first GiB" {
		t.Fatalf("missing row beyond the previous limit: %v", rows)
	}
}

func TestUnlimitedBundleWriteFailureKeepsMarker(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.log")
	if err := os.WriteFile(input, nil, 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "report")
	// Occupy the first CSV path after the exclusive output directory exists.
	o := Options{Progress: func(p InputProgress) {
		if p.CompletedFiles == 0 {
			if err := os.Mkdir(filepath.Join(target, "suspicious-requests.csv"), 0700); err != nil {
				t.Fatal(err)
			}
		}
	}}
	if _, err := GenerateBundle([]string{input}, target, o, BundleOptions{}); err == nil {
		t.Fatal("expected a filesystem error")
	}
	if _, err := os.Stat(filepath.Join(target, "INCOMPLETE")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "manifest.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected manifest: %v", err)
	}
}

func TestBundleOutputLimitPreservesHTMLManifestAndCSVRanges(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "audit.log")
	var log strings.Builder
	for i := 0; i < 256; i++ {
		fmt.Fprintf(&log, "192.0.2.1 - - [01/Nov/2026:00:00:%02d +0000] \"GET /.env HTTP/1.1\" 404 10 \"https://example.test/%s\" \"Browser\"\n", i%60, strings.Repeat("r", 1024))
	}
	if err := os.WriteFile(input, []byte(log.String()), 0600); err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(dir, "full")
	baseline, err := GenerateBundle([]string{input}, full, Options{}, BundleOptions{Language: "en"})
	if err != nil || baseline.OutputLimited {
		t.Fatalf("unlimited baseline: %v", err)
	}
	var original BundleManifest
	if err := json.Unmarshal(audienceRead(t, full, "manifest.json"), &original); err != nil {
		t.Fatal(err)
	}
	total := int64(len(audienceRead(t, full, "manifest.json")))
	var largestCSV int64
	for _, a := range original.Artifacts {
		total += a.Bytes
		if strings.HasSuffix(a.Path, ".csv") {
			largestCSV = max(largestCSV, a.Bytes)
		}
	}
	for _, tc := range []struct {
		name    string
		budget  int64
		compact bool
		lang    string
	}{
		{"standard-html", total - largestCSV/2, false, "en"}, {"compact-html", 128 << 10, true, "ja"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(dir, tc.name)
			r, err := GenerateBundle([]string{input}, target, Options{}, BundleOptions{Language: tc.lang, MaxOutputBytes: tc.budget})
			if err != nil {
				t.Fatal(err)
			}
			if !r.OutputLimited || r.Complete || r.EvidenceComplete || r.DecisionSupport.Complete || r.Summary.SuspiciousRequests != baseline.Summary.SuspiciousRequests || r.Summary.ParsedLines != 256 {
				t.Fatal("incorrect analysis/export distinction")
			}
			if _, err := os.Stat(filepath.Join(target, "INCOMPLETE")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("marker: %v", err)
			}
			raw := audienceRead(t, target, "manifest.json")
			var m BundleManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			if !m.OutputLimited || m.CompactHTML != tc.compact || m.Complete || !reflect.DeepEqual(m.CSVExports, r.CSVExports) {
				t.Fatal("manifest status mismatch")
			}
			size := int64(len(raw))
			artifacts := map[string]BundleArtifact{}
			for _, a := range m.Artifacts {
				data := audienceRead(t, target, a.Path)
				if int64(len(data)) != a.Bytes || fmt.Sprintf("%x", sha256.Sum256(data)) != a.SHA256 {
					t.Fatal("artifact integrity", a.Path)
				}
				artifacts[a.Path] = a
				size += a.Bytes
			}
			if size > tc.budget {
				t.Fatalf("%d > %d", size, tc.budget)
			}
			truncated := 0
			for _, coverage := range m.CSVExports {
				a, ok := artifacts[coverage.Path]
				if !ok || a.Bytes != coverage.Bytes {
					t.Fatal("CSV artifact missing", coverage)
				}
				delete(artifacts, coverage.Path)
				rows := bundleCSV(t, filepath.Join(target, coverage.Path))
				orig := bundleCSV(t, filepath.Join(full, coverage.Path))
				if int64(len(rows)) != coverage.RowsWritten || int64(len(orig)) != coverage.RowsTotal || coverage.Truncated != (len(rows) < len(orig)) {
					t.Fatal("incorrect CSV counts", coverage)
				}
				if coverage.Truncated {
					truncated++
				}
				if len(rows) > 0 {
					last := rows[len(rows)-1]
					if last["source_file"] != coverage.LastSourceFile || last["source_line"] != coverage.LastSourceLine {
						t.Fatal("incorrect source cursor", coverage)
					}
				}
				if slices.Contains([]string{"suspicious-requests.csv", "related-requests.csv"}, coverage.Path) {
					for i, row := range rows {
						if row["request_id"] != orig[i]["request_id"] {
							t.Fatal("noncontiguous export", coverage.Path, i)
						}
					}
				}
			}
			for name := range artifacts {
				if strings.HasSuffix(name, ".csv") {
					t.Fatal("CSV missing from coverage", name)
				}
			}
			if truncated == 0 {
				t.Fatal("fixture did not truncate any CSV")
			}
			for _, name := range []string{"executive-summary.html", "technical-report.html"} {
				page := string(audienceRead(t, target, name))
				for _, coverage := range m.CSVExports {
					cells := `href="` + coverage.Path + `">` + coverage.Path + "</a></td><td>" + strconv.FormatInt(coverage.RowsWritten, 10) + "</td><td>" + strconv.FormatInt(coverage.RowsTotal, 10) + "</td>"
					if !strings.Contains(page, cells) {
						t.Fatal("HTML export coverage mismatch", name, coverage.Path)
					}
				}
			}
		})
	}
}
