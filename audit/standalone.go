package audit

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// GenerateStandaloneReport uses the same analysis and technical presentation as
// GenerateBundle. Scripts and downloadable annexes travel inside the HTML file.
// Temporary artifacts are private and removed when generation finishes.
func GenerateStandaloneReport(paths []string, o Options, b BundleOptions) (Report, string, error) {
	if b.MaxOutputBytes <= 0 {
		b.MaxOutputBytes = 1 << 30
	}
	b = b.defaults()
	dir, err := os.MkdirTemp("", "webaudit-standalone-")
	if err != nil {
		return Report{}, "", err
	}
	defer os.RemoveAll(dir)
	target := filepath.Join(dir, "report")
	r, err := GenerateBundle(paths, target, o, b)
	if err != nil {
		return Report{}, "", err
	}
	if r.OutputLimited {
		return r.Analysis, "", fmt.Errorf("standalone report byte limit exceeded; use --report-dir for a partial report")
	}
	page, err := os.ReadFile(filepath.Join(target, "technical-report.html"))
	if err != nil {
		return r.Analysis, "", err
	}
	value, err := standaloneHTML(string(page), target, b.MaxOutputBytes, b.Language)
	return r.Analysis, value, err
}

var standaloneLinks = regexp.MustCompile(`href="([^"]+)"`)
var executiveLinks = regexp.MustCompile(`<a href="executive-summary\.html[^"]*">(.*?)</a>`)

func standaloneHTML(page, dir string, limit int64, language string) (string, error) {
	// The executive report is a separate audience. Single-file readers use the
	// technical report; the directory output remains the executive entry point.
	page = executiveLinks.ReplaceAllString(page, "$1")
	note := audienceText(language,
		"単一ファイルの技術者向けレポートです。CSV等のリンクから内蔵資料を保存できます。幹部向け報告とフォルダーで引き継ぐ資料一式は --report-dir で出力してください。",
		"This is a standalone technical report. Links save embedded annexes. Use --report-dir for the executive report and a directory of handoff materials.")
	page = strings.Replace(page, "<main>", "<main><p class=\"standalone-notice\">"+html.EscapeString(note)+"</p>", 1)
	var hashes []string
	for _, name := range []string{"secondary-plan.js", "secondary-investigation.js"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		// HTML parsing normalizes CRLF/CR before CSP checks. Hash the exact
		// normalized script text that the browser will execute on every OS.
		data = []byte(strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n"))
		// The runtime is generator-owned; plan JSON already escapes HTML tags.
		if strings.Contains(strings.ToLower(string(data)), "</script") {
			return "", fmt.Errorf("unsafe inline script: %s", name)
		}
		hash := sha256.Sum256(data)
		hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'")
		page = strings.Replace(page, `<script src="`+name+`"></script>`, "<script>"+string(data)+"</script>", 1)
	}
	page = strings.Replace(page, "script-src 'self'", "script-src "+strings.Join(hashes, " "), 1)
	// Only rewrite renderer-owned attributes, never strings in scripts or evidence.
	end := strings.Index(page, "<script>")
	if end < 0 {
		return "", fmt.Errorf("technical report runtime missing")
	}
	body, scripts := page[:end], page[end:]
	var result strings.Builder
	last := 0
	for _, match := range standaloneLinks.FindAllStringSubmatchIndex(body, -1) {
		result.WriteString(body[last:match[0]])
		ref := html.UnescapeString(body[match[2]:match[3]])
		if strings.HasPrefix(ref, "technical-report.html#") {
			result.WriteString(`href="` + html.EscapeString(strings.TrimPrefix(ref, "technical-report.html")) + `"`)
		} else if strings.HasPrefix(ref, "#") || strings.Contains(ref, ":") {
			result.WriteString(body[match[0]:match[1]])
		} else {
			if !filepath.IsLocal(filepath.FromSlash(ref)) {
				return "", fmt.Errorf("invalid annex reference: %s", ref)
			}
			data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ref)))
			if err != nil {
				return "", fmt.Errorf("embed annex %s: %w", ref, err)
			}
			encodedLen := int64(base64.StdEncoding.EncodedLen(len(data)))
			if int64(result.Len()+len(body)-match[1]+len(scripts))+encodedLen+512 > limit {
				return "", fmt.Errorf("standalone report byte limit exceeded")
			}
			result.WriteString(`download="` + html.EscapeString(filepath.Base(ref)) + `" href="data:application/octet-stream;base64,`)
			encoder := base64.NewEncoder(base64.StdEncoding, &result)
			if _, err := encoder.Write(data); err != nil {
				return "", err
			}
			if err := encoder.Close(); err != nil {
				return "", err
			}
			result.WriteString(`"`)
		}
		last = match[1]
	}
	result.WriteString(body[last:])
	result.WriteString(scripts)
	if int64(result.Len()) > limit {
		return "", fmt.Errorf("standalone report byte limit exceeded")
	}
	return result.String(), nil
}
