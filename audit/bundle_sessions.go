package audit

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// Session excerpts are ancillary evidence. Bound their collection independently
// of detection, and report omissions separately from representative display.
const (
	sessionRowLimit    = 65536
	sessionByteLimit   = 32 << 20
	sessionFileLimit   = 1024
	sessionSampleLimit = 7
)

type SessionEvidence struct {
	MissingIdentityOrTime int              `json:"missing_identity_or_time"`
	OverRowBudget         int              `json:"omitted_rows_over_budget"`
	OmittedSessions       int              `json:"omitted_sessions_over_file_limit"`
	SpoolTruncated        bool             `json:"source_spool_truncated"`
	Sessions              []TrafficSession `json:"sessions,omitempty"`
}

type TrafficSession struct {
	ID      string               `json:"id"`
	CSV     string               `json:"csv"`
	Targets []string             `json:"target_ids"`
	Rows    int                  `json:"rows"`
	Direct  int                  `json:"direct"`
	Samples []SessionObservation `json:"representative_rows"`
}

type SessionObservation struct {
	Time   time.Time `json:"timestamp"`
	Method string    `json:"method"`
	Target string    `json:"request_uri"`
	Status *int      `json:"status_code"`
	File   string    `json:"source_file"`
	Line   int64     `json:"source_line"`
	Direct bool      `json:"direct"`
}

type sessionRow struct {
	SessionObservation
	ip, ua, requestID             string
	directTargets, relatedTargets []string
}

type sessionCollector struct {
	evidence SessionEvidence
	rows     []sessionRow
	bytes    int
}

func sessionTargets(matches []*BundleDetection) []string {
	var ids []string
	for _, match := range matches {
		if match.Engine == "webaudit" {
			for _, id := range match.FindingIDs {
				uniqueAppend(&ids, id)
			}
		} else if match.Engine != "geoip" {
			uniqueAppend(&ids, match.ID)
		}
	}
	return ids
}

func (c *sessionCollector) observe(s RequestSnapshot, direct, related []*BundleDetection) {
	e := s.Event
	if e.LogType != "http_access-log" {
		return
	}
	ua := sourceUA(e)
	if e.IP == "" || ua == "" || ua == "-" || e.TimezoneUnknown || e.Time.IsZero() {
		c.evidence.MissingIdentityOrTime++
		return
	}
	if c.evidence.OverRowBudget > 0 || len(c.rows) >= sessionRowLimit {
		c.evidence.OverRowBudget++
		return
	}
	row := sessionRow{ip: e.IP, ua: ua, requestID: s.ID, directTargets: sessionTargets(direct), relatedTargets: sessionTargets(related),
		SessionObservation: SessionObservation{Time: e.Time, Method: val(e.Method), Target: e.Target, Status: e.Status, File: e.File, Line: e.Line, Direct: len(direct) > 0}}
	size := 256 + len(row.ip) + len(row.ua) + len(row.requestID) + len(row.Method) + len(row.Target) + len(row.File)
	for _, ids := range [][]string{row.directTargets, row.relatedTargets} {
		for _, id := range ids {
			size += 16 + len(id)
		}
	}
	if size > sessionByteLimit-c.bytes {
		c.evidence.OverRowBudget++
		return
	}
	c.bytes += size
	c.rows = append(c.rows, row)
}

func (c *sessionCollector) export(b *bundleWriter, spoolTruncated bool) (SessionEvidence, error) {
	c.evidence.SpoolTruncated = spoolTruncated
	rows := c.rows
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.ip != b.ip {
			return a.ip < b.ip
		}
		if a.ua != b.ua {
			return a.ua < b.ua
		}
		if !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	for len(rows) > 0 {
		end := 1
		for end < len(rows) && rows[end].ip == rows[0].ip && rows[end].ua == rows[0].ua && rows[end].Time.Sub(rows[end-1].Time) <= 30*time.Minute {
			end++
		}
		if err := c.exportSession(b, rows[:end]); err != nil {
			return c.evidence, err
		}
		rows = rows[end:]
	}
	err := b.csv("sessions/index.csv", []string{"session_id", "session_csv", "target_id", "retained_requests", "direct_requests"}, func(write func(...string) error) error {
		for _, s := range c.evidence.Sessions {
			ids := s.Targets
			if len(ids) == 0 {
				// A row can be directly detected after the finding limit is reached.
				ids = []string{""}
			}
			for _, target := range ids {
				if err := write(s.ID, s.CSV, target, strconv.Itoa(s.Rows), strconv.Itoa(s.Direct)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return c.evidence, err
}

func (c *sessionCollector) exportSession(b *bundleWriter, rows []sessionRow) error {
	firstDirect := -1
	session := TrafficSession{Rows: len(rows)}
	targets := map[string]bool{}
	for i, row := range rows {
		if row.Direct {
			session.Direct++
			if firstDirect < 0 {
				firstDirect = i
			}
		}
		for _, ids := range [][]string{row.directTargets, row.relatedTargets} {
			for _, id := range ids {
				targets[id] = true
			}
		}
	}
	if firstDirect < 0 {
		return nil
	}
	if len(c.evidence.Sessions) >= sessionFileLimit {
		c.evidence.OmittedSessions++
		return nil
	}
	for target := range targets {
		session.Targets = append(session.Targets, target)
	}
	sort.Strings(session.Targets)
	session.ID = bundleID("SESSION-", rows[0].requestID)
	session.CSV = "sessions/" + session.ID + ".csv"
	start := max(0, min(firstDirect-sessionSampleLimit/2, len(rows)-sessionSampleLimit))
	for _, row := range rows[start:min(len(rows), start+sessionSampleLimit)] {
		session.Samples = append(session.Samples, row.SessionObservation)
	}
	err := b.csv(session.CSV, []string{"timestamp", "relation", "method", "request_uri", "status_code", "source_file", "source_line", "request_id", "source_ip", "user_agent", "direct_target_ids", "related_target_ids"}, func(write func(...string) error) error {
		for _, row := range rows {
			relation := "context"
			if row.Direct {
				relation = "direct"
			}
			status := ""
			if row.Status != nil {
				status = strconv.Itoa(*row.Status)
			}
			if err := write(row.Time.Format(time.RFC3339Nano), relation, row.Method, row.Target, status, row.File, strconv.FormatInt(row.Line, 10), row.requestID, row.ip, row.ua, strings.Join(row.directTargets, ";"), strings.Join(row.relatedTargets, ";")); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		c.evidence.Sessions = append(c.evidence.Sessions, session)
	}
	return err
}
