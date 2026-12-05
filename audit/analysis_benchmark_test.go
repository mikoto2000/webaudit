package audit

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

var benchmarkLog = flag.String("bench-log", "", "Absolute input log path for BenchmarkLogFile")

func BenchmarkLogFile(b *testing.B) {
	if *benchmarkLog == "" {
		b.Skip("supply -bench-log to profile an input file")
	}
	if _, err := os.Stat(*benchmarkLog); err != nil {
		b.Fatal(err)
	}
	paths := []string{*benchmarkLog}
	b.Run("analysis", func(b *testing.B) {
		for b.Loop() {
			r := Analyze(paths, Options{})
			if r.Parsed == 0 {
				b.Fatalf("no parsed requests: %v", r.Warnings)
			}
		}
	})
	b.Run("bundle", func(b *testing.B) {
		target := filepath.Join(b.TempDir(), "report")
		for b.Loop() {
			r, err := GenerateBundle(paths, target, Options{}, BundleOptions{})
			if err != nil {
				b.Fatal(err)
			}
			if r.Analysis.Parsed == 0 {
				b.Fatalf("no parsed requests: %v", r.Analysis.Warnings)
			}
			b.StopTimer()
			if err := os.RemoveAll(target); err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
		}
	})
}

// Isolate final aggregation from per-request parsing and online baselines.
func BenchmarkAnalysisFinishPeers(b *testing.B) {
	for _, n := range []int{128, 1024, 4096} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a := NewAnalysis(Options{})
			for i := 0; i < n; i++ {
				a.ips[fmt.Sprint(i)] = &peer{n: 25, statusN: 25, bytesN: 25, bytes: float64(2500 + i%31), errors: int64(i % 5)}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				a.Finish()
			}
		})
	}
}
