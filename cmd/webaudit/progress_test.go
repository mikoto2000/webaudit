package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"webaudit/audit"
)

func TestBatchProgress(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(p, []byte(logLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bundle := range []bool{false, true} {
		for _, tc := range []struct {
			terminal, verbose, hide bool
		}{
			{terminal: true}, {terminal: true, verbose: true}, {terminal: true, hide: true},
			{terminal: true, verbose: true, hide: true}, {}, {verbose: true},
		} {
			t.Run(fmt.Sprintf("bundle=%t/tty=%t/verbose=%t/hide=%t", bundle, tc.terminal, tc.verbose, tc.hide), func(t *testing.T) {
				args := []string{p}
				if bundle {
					args = append(args, "--report-dir", filepath.Join(t.TempDir(), "bundle"))
				} else {
					args = append(args, "--format", "json")
				}
				if tc.verbose {
					args = append(args, "--verbose")
				}
				if tc.hide {
					args = append(args, "--no-progress")
				}
				var out, stderr bytes.Buffer
				if code := runBatch(args, &out, &stderr, tc.terminal); code != 0 {
					t.Fatal(code, stderr.String())
				}
				log := stderr.String()
				visible := tc.terminal && !tc.hide
				if strings.Contains(log, "Input files [") != visible || strings.Contains(log, "1 parsed, 0 unparsed") != tc.verbose {
					t.Fatal(log)
				}
				last := strings.Index(log, "1/1 files, 1 lines\n")
				for _, stage := range []string{"Writing CSV files", "Generating HTML and supporting files", "Verifying artifacts and writing manifest"} {
					pos := strings.Index(log, stage)
					if (pos >= 0) != (bundle && visible) || (pos >= 0 && (last < 0 || pos <= last)) {
						t.Fatalf("unexpected stage %q: %s", stage, log)
					}
					last = pos
				}
				if strings.Contains(out.String(), "Input files [") || (!bundle && !json.Valid(out.Bytes())) {
					t.Fatal("unexpected stdout", out.String())
				}
			})
		}
	}
}

func TestRedirectedStderrIsNotTerminal(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for _, f := range []*os.File{file, w, null} {
		if isTerminal(f) {
			t.Errorf("unexpected terminal: %s", f.Name())
		}
	}
}

func TestReportStageShowsElapsedTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		update, stop := reportStageProgress(&out)
		update("Writing CSV files")
		time.Sleep(2 * time.Second)
		update("Generating HTML")
		stop()
		log := out.String()
		if !strings.Contains(log, "Writing CSV files (1s elapsed)") || !strings.HasSuffix(log, "Generating HTML (0s elapsed)\n") || strings.Contains(log, "%") {
			t.Fatal(log)
		}
	})
}

func TestInputProgressUpdatesDuringSingleFileAndThrottles(t *testing.T) {
	var out bytes.Buffer
	now := time.Unix(1, 0)
	update := inputProgress(&out, func() time.Time { return now })
	update(audit.InputProgress{TotalFiles: 1})
	initial := out.Len()
	update(audit.InputProgress{TotalFiles: 1, Lines: 1})
	if out.Len() != initial {
		t.Fatal("unthrottled update")
	}
	now = now.Add(100 * time.Millisecond)
	update(audit.InputProgress{TotalFiles: 1, Lines: 2})
	if !strings.Contains(out.String(), "0/1 files, 2 lines") {
		t.Fatal("no live line update")
	}
	update(audit.InputProgress{TotalFiles: 1, CompletedFiles: 1, Lines: 2})
	if !strings.HasSuffix(out.String(), "1/1 files, 2 lines\n") {
		t.Fatal("completion throttled")
	}
}

func TestTerminalProgressPartialAndEmpty(t *testing.T) {
	for _, content := range []string{"", "invalid\n"} {
		p := filepath.Join(t.TempDir(), "access.log")
		os.WriteFile(p, []byte(content), 0600)
		var out, stderr bytes.Buffer
		code := runBatch([]string{p}, &out, &stderr, true)
		if (content == "" && code != 0) || (content != "" && code != 1) || !strings.Contains(stderr.String(), "1/1 files,") {
			t.Fatal(code, stderr.String())
		}
	}
	var out, stderr bytes.Buffer
	if runBatch([]string{t.TempDir()}, &out, &stderr, true) != 1 || !strings.Contains(stderr.String(), "0/0 files, 0 lines\n") {
		t.Fatal(stderr.String())
	}
}
