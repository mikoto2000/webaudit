package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestStandaloneTechnicalReportIsSelfContained(t *testing.T) {
	for _, lang := range []string{"ja", "en"} {
		t.Run(lang, func(t *testing.T) {
			r, page, err := GenerateStandaloneReport([]string{"../examples/sample.log"}, Options{}, BundleOptions{Language: lang})
			if err != nil {
				t.Fatal(err)
			}
			for _, marker := range []string{`id="chapter-8"`, `id="investigation-workflow"`, `id="appendix-statistics"`, `id="secondary-prompt"`, `html lang="` + lang + `"`} {
				if !strings.Contains(page, marker) {
					t.Errorf("missing technical report feature %s", marker)
				}
			}
			for _, finding := range r.Findings {
				if !strings.Contains(page, `id="`+finding.ID+`"`) {
					t.Fatal("lost finding", finding.ID)
				}
			}
			for _, link := range standaloneLinks.FindAllStringSubmatch(page, -1) {
				if !strings.HasPrefix(link[1], "#") && !strings.Contains(link[1], ":") {
					t.Errorf("remaining relative dependency %s", link[1])
				}
			}
			if strings.Contains(page, `<script src=`) || strings.Contains(page, `script-src 'self'`) {
				t.Fatal("standalone report still depends on separate scripts")
			}
			for _, script := range regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(page, -1) {
				browserText := strings.ReplaceAll(strings.ReplaceAll(script[1], "\r\n", "\n"), "\r", "\n")
				hash := sha256.Sum256([]byte(browserText))
				if !strings.Contains(page, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
					t.Fatal("inline script is not allowed by the CSP")
				}
			}
			match := regexp.MustCompile(`download="report.json" href="data:application/octet-stream;base64,([^"]+)"`).FindStringSubmatch(page)
			if len(match) != 2 {
				t.Fatal("missing embedded structured report")
			}
			data, err := base64.StdEncoding.DecodeString(match[1])
			if err != nil {
				t.Fatal(err)
			}
			var common InvestigationReport
			if err := json.Unmarshal(data, &common); err != nil || common.Analysis.Parsed != r.Parsed || len(common.Analysis.Findings) != len(r.Findings) {
				t.Fatal("embedded annex differs from analyzed report", err)
			}
		})
	}
}

func TestStandaloneMasksHostileEvidence(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "access.log")
	raw := `192.0.2.1 - - [01/Nov/2026:00:00:00 +0000] "GET /.env?token=TOPSECRET&x=</script><script>alert(1)</script> HTTP/1.1" 200 2000 "-" "test"` + "\n"
	if err := os.WriteFile(input, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	_, page, err := GenerateStandaloneReport([]string{input}, Options{}, BundleOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page, "TOPSECRET") || strings.Contains(page, "<script>alert(1)</script>") || !strings.Contains(page, "&lt;script&gt;") {
		t.Fatal("sensitive or executable evidence in standalone HTML")
	}
	// Also inspect decoded attachments, where base64 must not hide a leak.
	for _, m := range regexp.MustCompile(`href="data:application/octet-stream;base64,([^"]+)"`).FindAllStringSubmatch(page, -1) {
		data, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || strings.Contains(string(data), "TOPSECRET") {
			t.Fatal("unmasked embedded annex", err)
		}
	}
	if _, _, err := GenerateStandaloneReport([]string{input}, Options{}, BundleOptions{MaxOutputBytes: 32}); err == nil {
		t.Fatal("report output limit ignored")
	}
}
