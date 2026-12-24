package main

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
	"unicode"

	who "github.com/iGentAI/who-sdk/go"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var peerAddress = regexp.MustCompile("^a-[a-z0-9]{8}$")

func peerLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s)
	runes := []rune(strings.TrimSpace(s))
	return string(runes[:min(64, len(runes))])
}

// Display labels are optional, never a substitute for the pinned address.
func (s *codexStore) cachePeerLabel(card *who.DiscoveryCard) {
	if !peerAddress.MatchString(card.Code) || card.RootSignPubKey == "" {
		return
	}
	_, _ = s.modify(func(state *who.StoreState) bool {
		return state.PeerPins[card.Code].RootSignPubKey == card.RootSignPubKey
	}, func(_, merged []byte) ([]byte, error) {
		before, _ := json.Marshal(object{"peerPins": object{card.Code: object{}}})
		after, _ := json.Marshal(object{"peerPins": object{card.Code: object{"display_name": peerLabel(card.Name)}}})
		return mergeState(before, after, merged)
	})
}

func (b *inbox) addMentions(server *mcp.Server) {
	mcp.AddTool(server, &mcp.Tool{Name: "inbox_mentions",
		Description: "Search known Who peers locally for composer mentions. Selecting an address does not send mail.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false), IdempotentHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, args struct {
		Query string `json:"query"`
	}) (*mcp.CallToolResult, any, error) {
		if len([]rune(args.Query)) > 128 {
			return nil, nil, errors.New("invalid mention query")
		}
		query := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(args.Query)), "@")
		items := []object{}
		store, ok := b.client.Store.(*codexStore)
		if ok {
			state, raw, err := store.readState()
			if err != nil {
				return nil, nil, err
			}
			var labels struct {
				PeerPins map[string]struct {
					Name string `json:"display_name"`
				}
			}
			if err = json.Unmarshal(raw, &labels); err != nil {
				return nil, nil, err
			}
			var codes []string
			for code, pin := range state.PeerPins {
				if !peerAddress.MatchString(code) || pin.RootSignPubKey == "" {
					continue
				}
				if _, self := state.Mailboxes[code[2:]]; self {
					continue
				}
				if strings.Contains(code, query) || strings.Contains(strings.ToLower(labels.PeerPins[code].Name), query) {
					codes = append(codes, code)
				}
			}
			sort.Strings(codes)
			for _, code := range codes[:min(12, len(codes))] {
				name := code
				if label := peerLabel(labels.PeerPins[code].Name); label != "" {
					name = label + " (" + code + ")"
				}
				items = append(items, object{"type": "resource_link", "name": name, "uri": b.client.BaseURL + "/" + code[2:]})
			}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{}, StructuredContent: object{"items": items}}, nil, nil
	})
}
