package main

import (
	"fmt"
	"io"
	"strings"
	"time"
	"webaudit/audit"
)

func newInputProgress(out io.Writer) func(audit.InputProgress) {
	return inputProgress(out, time.Now)
}

// Long report stages such as HTML rendering and hashing may produce no new
// records for a while. Keep elapsed time visible until the stage finishes.
func reportStageProgress(out io.Writer) (update func(string), stop func()) {
	stages := make(chan string)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var stage string
		var started time.Time
		var displayed time.Duration
		render := func() {
			elapsed := time.Since(started).Truncate(time.Second)
			if stage != "" && elapsed != displayed {
				fmt.Fprintf(out, "\r%s (%s elapsed)", stage, elapsed)
				displayed = elapsed
			}
		}
		for {
			select {
			case next, ok := <-stages:
				if ok && stage == next {
					continue
				}
				if stage != "" {
					render()
					fmt.Fprintln(out)
				}
				if !ok {
					return
				}
				stage, started, displayed = next, time.Now(), -1
				render()
			case <-ticker.C:
				render()
			}
		}
	}()
	return func(name string) { stages <- name }, func() { close(stages); <-done }
}

func inputProgress(out io.Writer, now func() time.Time) func(audit.InputProgress) {
	var last time.Time
	lastFiles := -1
	return func(p audit.InputProgress) {
		t := now()
		if p.CompletedFiles == lastFiles && t.Sub(last) < 100*time.Millisecond {
			return
		}
		last, lastFiles = t, p.CompletedFiles
		filled := 20
		if p.TotalFiles > 0 {
			filled = 20 * p.CompletedFiles / p.TotalFiles
		}
		fmt.Fprintf(out, "\rInput files [%s%s] %d/%d files, %d lines", strings.Repeat("=", filled), strings.Repeat(" ", 20-filled), p.CompletedFiles, p.TotalFiles, p.Lines)
		if p.CompletedFiles == p.TotalFiles {
			fmt.Fprintln(out)
		}
	}
}
