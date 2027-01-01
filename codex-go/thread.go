package main

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	who "github.com/iGentAI/who-sdk/go"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var threadID = regexp.MustCompile("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$")

func callerThread(req *mcp.CallToolRequest) string {
	id, _ := req.Params.Meta["threadId"].(string)
	id = strings.ToLower(id)
	if !threadID.MatchString(id) {
		return ""
	}
	return id
}

type threadKey struct{}

func currentThread(ctx context.Context) string {
	thread, _ := ctx.Value(threadKey{}).(string)
	return thread
}

// Only the registration client uses this wrapper. Never put the current
// thread on a shared client or use the machine's last-active thread.
type registrationStore struct {
	*codexStore
	thread string
}

func (s *registrationStore) UpdateState(update func(*who.StoreState) bool) (who.StoreState, error) {
	return s.update(update, s.thread, "")
}

func pinDocument(before, merged []byte, thread, code string) ([]byte, error) {
	var doc, boxes, mb map[string]json.RawMessage
	if err := json.Unmarshal(merged, &doc); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(doc["mailboxes"], &boxes); err != nil {
		return nil, err
	}
	if code == "" {
		// Registration must add exactly one new address.
		var old struct{ Mailboxes map[string]json.RawMessage }
		if err := json.Unmarshal(before, &old); err != nil {
			return nil, err
		}
		for key := range boxes {
			if _, exists := old.Mailboxes[key]; !exists {
				if code != "" {
					return nil, errors.New("ambiguous Who registration")
				}
				code = key
			}
		}
	}
	if !threadID.MatchString(thread) || code == "" || boxes[code] == nil {
		return nil, errors.New("pinning requires a local Who address and Codex threadId")
	}
	if err := json.Unmarshal(boxes[code], &mb); err != nil || mb == nil {
		return nil, errors.New("invalid local Who address")
	}
	var existing string
	if raw := mb["pinnedConversationId"]; raw != nil {
		if json.Unmarshal(raw, &existing) != nil || (existing != "" && !strings.EqualFold(existing, thread)) {
			return nil, errors.New("this Who address is already pinned to another session")
		}
	}
	mb["pinnedConversationId"], _ = json.Marshal(thread)
	mb["dispatchMode"], _ = json.Marshal("pinned_session")
	var err error
	if boxes[code], err = json.Marshal(mb); err != nil {
		return nil, err
	}
	if doc["mailboxes"], err = json.Marshal(boxes); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

type threadView struct {
	bindings map[string]string
	selected string
}

func (b *inbox) view(thread string) (threadView, error) {
	v := threadView{bindings: make(map[string]string)}
	store, ok := b.client.Store.(*codexStore)
	if !ok {
		return v, nil
	}
	state, raw, err := store.readState()
	if err != nil {
		return v, err
	}
	var doc struct {
		Mailboxes map[string]struct{ PinnedConversationID string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return v, err
	}
	matches := 0
	for code, entry := range doc.Mailboxes {
		mode := state.Mailboxes[code].DispatchMode
		switch {
		case entry.PinnedConversationID == "" || mode == "spawn_per_conversation" || mode == "competing_consumers":
			v.bindings[code] = "unbound"
			if thread == "" && len(doc.Mailboxes) == 1 && code == state.DefaultCode {
				v.selected = code
			}
		case thread == "":
			v.bindings[code] = "unknown"
		case strings.EqualFold(entry.PinnedConversationID, thread):
			v.bindings[code] = "here"
			v.selected = code
			matches++
		default:
			v.bindings[code] = "elsewhere"
		}
	}
	if matches > 1 {
		v.selected = ""
	}
	return v, nil
}

// Resolve omitted mailbox selectors before the SDK can fall back to the
// machine default. Explicit selectors remain available for owner-directed use.
func (b *inbox) routeCall(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		call, ok := req.(*mcp.CallToolRequest)
		if !ok || method != "tools/call" {
			return next(ctx, method, req)
		}
		thread := callerThread(call)
		ctx = context.WithValue(ctx, threadKey{}, thread)
		field := "mailbox_code"
		switch call.Params.Name {
		case "inbox_discover", "inbox_send", "inbox_reply":
			field = "from_code"
		case "inbox_read", "inbox_claim", "inbox_ack", "inbox_release", "inbox_tighten", "inbox_wallet",
			"inbox_board_list", "inbox_board_create", "inbox_board_read", "inbox_board_post", "inbox_board_update", "inbox_board_subscribe":
		default:
			return next(ctx, method, req)
		}
		args := map[string]json.RawMessage{}
		if len(call.Params.Arguments) != 0 {
			if err := json.Unmarshal(call.Params.Arguments, &args); err != nil || args == nil {
				return nil, errors.New("invalid Who arguments")
			}
		}
		var code string
		if raw := args[field]; raw != nil {
			if err := json.Unmarshal(raw, &code); err != nil {
				return nil, err
			}
		}
		if strings.TrimPrefix(strings.ToLower(strings.TrimSpace(code)), "a-") == "" {
			if call.Params.Name == "inbox_read" && (string(args["require_verified_e2ee"]) == "true" || string(args["allow_admitted_plaintext"]) == "true") {
				return nil, errors.New("an event read requires mailbox_code and msg_id")
			}
			view, err := b.view(thread)
			if err != nil {
				return nil, err
			}
			if view.selected == "" && call.Params.Name != "inbox_discover" {
				return nil, errors.New("no unique Who address for this Codex thread, specify " + field)
			}
			args[field], _ = json.Marshal(view.selected)
			call.Params.Arguments, err = json.Marshal(args)
			if err != nil {
				return nil, err
			}
		}
		return next(ctx, method, req)
	}
}
