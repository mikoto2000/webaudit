package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionEvidenceUsesRecordedTimeAndIdentity(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "apache.log")
	var data strings.Builder
	add := func(ip, at, path, ua string) {
		fmt.Fprintf(&data, "%s - - [01/Nov/2026:%s +0000] \"GET %s HTTP/1.1\" 404 100 \"-\" \"%s\"\n", ip, at, path, ua)
	}
	// Out of order, 29 and exactly 30 minutes apart, then 30 minutes + 1 second.
	add("192.0.2.1", "00:59:00", "/after", "A")
	add("192.0.2.1", "00:00:00", "/before", "A")
	add("192.0.2.1", "00:29:00", "/.env", "A")
	add("192.0.2.1", "01:29:01", "/.env", "A")
	add("192.0.2.1", "00:29:00", "/.env", "B")
	add("192.0.2.2", "00:29:00", "/.env", "A")
	add("192.0.2.1", "00:29:00", "/unknown", "-")
	for i := 0; i < 9; i++ {
		add("192.0.2.1", "00:00:00", "/before", "A")
	}
	if err := os.WriteFile(input, []byte(data.String()), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "report")
	r, err := GenerateBundle([]string{input}, out, Options{}, BundleOptions{Language: "en"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sessions.Sessions) != 4 || r.Sessions.MissingIdentityOrTime != 1 {
		t.Fatalf("unexpected session coverage: %+v", r.Sessions)
	}
	totalDirect := 0
	for _, s := range r.Sessions.Sessions {
		rows := bundleCSV(t, filepath.Join(out, s.CSV))
		if len(rows) != s.Rows {
			t.Fatal("lost retained CSV observations")
		}
		totalDirect += s.Direct
		if s.Rows == 1 {
			continue
		}
		if s.Rows != 12 || s.Direct != 1 || len(s.Samples) != sessionSampleLimit {
			t.Fatalf("unexpected session: %+v", s)
		}
		if rows[0]["source_line"] != "2" || rows[10]["source_line"] != "3" || rows[10]["relation"] != "direct" || rows[11]["source_line"] != "1" || rows[11]["relation"] != "context" {
			t.Fatal("incorrect source or time order", rows)
		}
		if len(s.Targets) == 0 || rows[10]["direct_target_ids"] == "" {
			t.Fatal("direct detection is not traceable")
		}
		page := string(audienceRead(t, out, "technical-report.html"))
		if !strings.Contains(page, `href="`+s.CSV+`"`) || !strings.Contains(page, "Surrounding context") || !strings.Contains(page, "7 / 12") {
			t.Fatal("missing session table, counts or CSV")
		}
	}
	if int64(totalDirect) != r.Evidence.SuspiciousRequests {
		t.Fatal("context counted as suspicious")
	}
}

func TestSessionEvidenceReportsCollectionLimits(t *testing.T) {
	c := sessionCollector{bytes: sessionByteLimit}
	e := Event{LogType: "http_access-log", Time: time.Unix(1, 0), IP: "192.0.2.1", UA: ptr("A")}
	c.observe(RequestSnapshot{Event: e}, nil, nil)
	evidence, err := c.export(&bundleWriter{dir: t.TempDir(), limit: 1024}, true)
	if err != nil || evidence.OverRowBudget != 1 || !evidence.SpoolTruncated || len(evidence.Sessions) != 0 {
		t.Fatal(evidence, err)
	}
}
