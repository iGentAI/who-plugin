package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	who "github.com/iGentAI/who-sdk/go"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	dashboardURI  = "ui://who/dashboard.html"
	dashboardMIME = "text/html;profile=mcp-app"
)

func (b *inbox) addDashboard(server *mcp.Server, html string) {
	resourceMeta := mcp.Meta{
		"openai/ui": object{"preferredDisplayMode": "inline", "availableDisplayModes": []string{"inline", "fullscreen"}},
		"ui": object{
			"prefersBorder": false,
			"permissions":   object{"clipboardWrite": object{}},
			"csp":           object{"connectDomains": []string{}, "resourceDomains": []string{}},
		},
	}
	server.AddResource(&mcp.Resource{
		URI: dashboardURI, Name: "Who Dashboard", MIMEType: dashboardMIME, Meta: resourceMeta,
	}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{
			URI: dashboardURI, MIMEType: dashboardMIME, Text: html, Meta: resourceMeta,
		}}}, nil
	})
	snapshot := func(ctx context.Context, _ *mcp.CallToolRequest, args mailboxArg) (*mcp.CallToolResult, any, error) {
		view, summary, err := b.dashboard(ctx, args.MailboxCode)
		if err != nil {
			return nil, nil, err
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: summary}}}, view, nil
	}
	mcp.AddTool(server, &mcp.Tool{
		Name: "inbox_dashboard", Description: "Open the native Who dashboard for local addresses and encrypted inboxes.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false), IdempotentHint: true},
		Meta: mcp.Meta{
			"ui":        object{"resourceUri": dashboardURI},
			"openai/ui": object{"preferredModelDisplayMode": "inline", "entrypoints": []object{{"type": "global"}, {"type": "thread"}}},
		},
	}, snapshot)
	mcp.AddTool(server, &mcp.Tool{
		Name: "inbox_app_snapshot", Description: "Refresh the Who dashboard.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false), IdempotentHint: true},
		Meta:        mcp.Meta{"ui": object{"visibility": []string{"app"}}},
	}, snapshot)

	mcp.AddTool(server, &mcp.Tool{
		Name: "inbox_app_tasks", Description: "Refresh this chat's recent request statuses.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false), IdempotentHint: true},
		Meta:        mcp.Meta{"ui": object{"visibility": []string{"app"}}},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args mailboxArg) (*mcp.CallToolResult, any, error) {
		return nil, object{"tasks": b.requestRows(ctx, args.MailboxCode, true)}, nil
	})

	// Gate app-only tools (`visibility: ["app"]`) on client `io.modelcontextprotocol/ui` support.
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if err != nil || method != "tools/list" {
				return res, err
			}
			listRes, ok := res.(*mcp.ListToolsResult)
			if !ok || listRes == nil || clientSupportsUI(req) {
				return res, err
			}
			filtered := make([]*mcp.Tool, 0, len(listRes.Tools))
			for _, t := range listRes.Tools {
				if isAppOnlyTool(t) {
					continue
				}
				if t != nil && t.Meta != nil {
					if _, hasUi := t.Meta["ui"]; hasUi {
						clone := *t
						metaCopy := make(mcp.Meta, len(t.Meta))
						for k, v := range t.Meta {
							if k == "ui" {
								continue
							}
							metaCopy[k] = v
						}
						if len(metaCopy) > 0 {
							clone.Meta = metaCopy
						} else {
							clone.Meta = nil
						}
						filtered = append(filtered, &clone)
						continue
					}
				}
				filtered = append(filtered, t)
			}
			listRes.Tools = filtered
			return listRes, nil
		}
	})
}

func clientSupportsUI(req mcp.Request) bool {
	listReq, ok := req.(*mcp.ListToolsRequest)
	if !ok || listReq == nil {
		return false
	}
	caps := listReq.ClientCapabilities()
	if caps == nil || caps.Extensions == nil {
		return false
	}
	uiExt, exists := caps.Extensions["io.modelcontextprotocol/ui"]
	if !exists || uiExt == nil {
		return false
	}
	uiMap, ok := uiExt.(map[string]any)
	if !ok {
		return false
	}
	rawMimes, ok := uiMap["mimeTypes"]
	if !ok {
		return false
	}
	switch mimes := rawMimes.(type) {
	case []string:
		for _, m := range mimes {
			if m == dashboardMIME {
				return true
			}
		}
	case []any:
		for _, m := range mimes {
			if s, ok := m.(string); ok && s == dashboardMIME {
				return true
			}
		}
	}
	return false
}

func isAppOnlyTool(t *mcp.Tool) bool {
	if t == nil || t.Meta == nil {
		return false
	}
	ui, ok := t.Meta["ui"].(map[string]any)
	if !ok {
		return false
	}
	switch vis := ui["visibility"].(type) {
	case []string:
		hasApp, hasModel := false, false
		for _, v := range vis {
			if v == "app" {
				hasApp = true
			}
			if v == "model" {
				hasModel = true
			}
		}
		return hasApp && !hasModel
	case []any:
		hasApp, hasModel := false, false
		for _, v := range vis {
			if s, ok := v.(string); ok {
				if s == "app" {
					hasApp = true
				}
				if s == "model" {
					hasModel = true
				}
			}
		}
		return hasApp && !hasModel
	default:
		return false
	}
}

func (b *inbox) dashboard(ctx context.Context, focus string) (object, string, error) {
	local, err := b.client.ListLocalMailboxes()
	if err != nil {
		return nil, "", err
	}
	view, err := b.view(currentThread(ctx))
	if err != nil {
		return nil, "", err
	}
	if focus != "" {
		if strings.TrimPrefix(strings.ToLower(strings.TrimSpace(focus)), "a-") == "" {
			return nil, "", fmt.Errorf("invalid mailbox_code")
		}
		mb, err := b.client.GetLocalMailbox(focus)
		if err != nil {
			return nil, "", err
		}
		local = []who.LocalMailbox{mb}
	}
	mailboxes := make([]object, 0, len(local))
	tasks := []object{}
	candidates := []object{}
	lines := make([]string, 0, len(local))
	for _, mb := range local {
		if focus == "" && view.bindings[mb.Code] != "here" && view.selected != mb.Code {
			if currentThread(ctx) != "" && view.bindings[mb.Code] == "unbound" && (mb.DispatchMode == "" || mb.DispatchMode == "manual_triage") {
				candidates = append(candidates, object{"code": mb.DisplayCode, "name": mb.Name})
			}
			continue
		}
		claimed := mb.OwnerHandle != ""
		hadClaimURL := mb.ClaimURL != ""
		entry := object{
			"code": mb.DisplayCode, "short_code": mb.Code, "url": mb.URL, "alias": mb.Alias,
			"claimed": claimed, "claim_pending": !claimed && hadClaimURL,
			"name": mb.Name, "owner": mb.OwnerHandle,
			"ws_state": "manual", "dispatch_mode": mb.DispatchMode, "has_root_key": mb.HasRootKey,
			"thread_binding":   view.bindings[mb.Code],
			"pending_pairings": []object{}, "published_topics": []object{}, "subscriptions": []object{}, "boards": []any{},
			"messages": []who.ReceivedMessage{},
		}
		var remote map[string]json.RawMessage
		if err := b.get(ctx, mb, "", &remote); err == nil {
			for _, key := range []string{"alias", "name", "lifecycle", "endpoints", "policy", "devices", "presence", "directory", "reputation"} {
				if value, ok := remote[key]; ok {
					entry[key] = value
				}
			}
			if owner, ok := remote["verified_owner"]; ok {
				entry["owner"] = owner
				if string(owner) != "null" && string(owner) != `""` {
					entry["claimed"] = true
					entry["claim_pending"] = false
				}
			}
		}
		if boardsRes, err := b.client.ListBoards(ctx, who.ListBoardsOptions{Code: mb.Code}); err == nil {
			if list, ok := boardsRes["boards"].([]any); ok {
				entry["boards"] = list
			}
		}
		rows, err := b.read(ctx, readArgs{MailboxCode: mb.Code, Limit: 40})
		if err != nil {
			entry["error"] = "Who could not refresh this inbox."
		} else {
			entry["messages"] = rows.Messages
		}
		mailboxes = append(mailboxes, entry)
		tasks = append(tasks, b.requestRows(ctx, mb.Code, false)...)
		lines = append(lines, fmt.Sprintf("%s (%s)", mb.Name, mb.DisplayCode))
	}
	if len(lines) == 0 {
		lines = append(lines, "No inbox selected for this Codex thread. Check inbox_status before creating or pinning one.")
	}
	snapshot := object{
		"base_url": b.client.BaseURL, "plugin_version": version, "mailboxes": mailboxes, "tasks": tasks,
		"task_refresh":  currentThread(ctx) != "",
		"generated_at":  time.Now().UTC().Format(time.RFC3339),
		"thread_scoped": true, "focus_code": focus,
	}
	if upd := b.updates.status(); upd != nil && upd.Outdated {
		snapshot["plugin_update"] = upd
	}
	if len(mailboxes) == 0 && len(candidates) > 0 {
		snapshot["pin_candidates"] = candidates
	}
	return snapshot, strings.Join(lines, "\n"), nil
}
