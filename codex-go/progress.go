package main

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// Desktop has no durable MCP task store. Keep only bounded receipt metadata
// in this server process. Status reads use the sender's existing signing key.
type requestProgress struct {
	mu   sync.Mutex
	rows []*requestRow
}

type requestRow struct {
	thread, from, id, to string
	stage                requestStage
	updated, polled      time.Time
}

type requestStage struct{ status, label string }

var requestStages = map[string]requestStage{
	"available":   {"working", "In recipient inbox"},
	"claimed":     {"working", "Claimed"},
	"quarantined": {"input_required", "Awaiting approval"},
	"acked":       {"completed", "Acknowledged"},
	"replied":     {"completed", "Replied"},
	"declined":    {"completed", "Declined"},
	"blocked":     {"completed", "Blocked"},
	"expired":     {"cancelled", "Expired"},
	"cancelled":   {"cancelled", "Cancelled"},
}

func (s requestStage) pending() bool {
	return s.status == "working" || s.status == "input_required"
}

func (p *requestProgress) record(thread, from string, receipt object) {
	from = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(from)), "a-")
	id, _ := receipt["message_id"].(string)
	if !threadID.MatchString(thread) || !peerAddress.MatchString("a-"+from) || !messageID.MatchString(id) {
		return
	}
	to, _ := receipt["to"].(string)
	if !peerAddress.MatchString(to) {
		to = "peer"
	}
	delivery, _ := receipt["status"].(string)
	stage, ok := requestStages[delivery]
	if !ok {
		stage = requestStage{"working", "Sent"}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, row := range p.rows {
		if row.id == id {
			return
		}
	}
	p.rows = append([]*requestRow{{thread: thread, from: from, id: id, to: to, stage: stage, updated: time.Now().UTC()}}, p.rows[:min(99, len(p.rows))]...)
}

func (b *inbox) requestRows(ctx context.Context, code string, refresh bool) []object {
	thread := currentThread(ctx)
	code = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(code)), "a-")
	out := []object{}
	if !threadID.MatchString(thread) || !peerAddress.MatchString("a-"+code) {
		return out
	}

	p := &b.progress
	p.mu.Lock()
	var matches, due []*requestRow
	for _, row := range p.rows {
		if row.thread == thread && row.from == code {
			matches = append(matches, row)
		}
	}
	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].stage.pending() && !matches[j].stage.pending()
	})
	matches = matches[:min(12, len(matches))]
	now := time.Now()
	if refresh {
		for _, row := range matches {
			if row.stage.pending() && now.Sub(row.polled) >= 5*time.Second {
				due = append(due, row)
			}
		}
		sort.SliceStable(due, func(i, j int) bool { return due[i].polled.Before(due[j].polled) })
		due = due[:min(3, len(due))]
		for _, row := range due {
			row.polled = now
		}
	}
	p.mu.Unlock()

	if len(due) != 0 {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if mb, err := b.client.GetLocalMailbox(code); err == nil && mb.Code == code {
			for _, row := range due {
				var res struct {
					MessageID string `json:"message_id"`
					Status    string `json:"status"`
				}
				if err := b.signedGet(ctx, mb, "/v1/messages/"+row.id+"/status", &res); err != nil || res.MessageID != row.id {
					continue
				}
				stage, ok := requestStages[res.Status]
				p.mu.Lock()
				if ok && row.polled == now && row.stage.pending() && row.stage != stage {
					row.stage, row.updated = stage, time.Now().UTC()
				}
				p.mu.Unlock()
			}
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, row := range matches {
		out = append(out, object{"taskId": row.id, "status": row.stage.status, "statusMessage": row.stage.label,
			"lastUpdatedAt": row.updated, "can_cancel": false,
			"_meta": object{"from_code": code, "to_code": row.to, "message_id": row.id}})
	}
	return out
}
