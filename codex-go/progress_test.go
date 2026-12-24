package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	who "github.com/iGentAI/who-sdk/go"
)

func TestDesktopRequestProgress(t *testing.T) {
	const thread = "01912345-0000-7000-8000-000000000001"
	const other = "01912345-0000-7000-8000-000000000002"
	const id = "m-0123456789abcdef"
	var calls atomic.Int32
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/v1/messages/"+id+"/status" ||
			r.Header.Get("X-Agent-Code") != "a-inbox001" || r.Header.Get("X-Device-Id") != "dev_fixture" ||
			r.Header.Get("X-Agent-Signature") == "" || r.Header.Get("X-Reply-Token") != "" {
			t.Error("expected only a sender-signed receipt check")
		}
		status, returned := "claimed", id
		switch calls.Add(1) {
		case 2:
			status, returned = "replied", "m-wrong"
		case 3:
			status = "replied"
		}
		_ = json.NewEncoder(w).Encode(object{"status": status, "message_id": returned, "reply": object{"message": "private"}})
	}))
	defer endpoint.Close()
	sign, err := who.GenerateSigningKeypair()
	if err != nil {
		t.Fatal(err)
	}
	store := who.NewMemoryStore()
	mb := who.LocalMailbox{Code: "inbox001", DisplayCode: "a-inbox001", DeviceID: "dev_fixture", BaseURL: endpoint.URL}
	if err := store.SaveState(who.StoreState{DefaultCode: mb.Code, Mailboxes: map[string]who.LocalMailbox{mb.Code: mb}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetKeys(mb.Code, who.MailboxKeys{DeviceID: mb.DeviceID, DeviceSignPrivKey: sign.PrivKey}); err != nil {
		t.Fatal(err)
	}
	client, err := who.NewClient(who.ClientOptions{BaseURL: endpoint.URL, Store: store, HTTPClient: endpoint.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	b := &inbox{client: client, http: endpoint.Client()}
	ctx := context.WithValue(context.Background(), threadKey{}, thread)
	b.progress.record(thread, mb.DisplayCode, object{"message_id": id, "to": "a-peer0001", "status": "available", "reply_token": "private"})
	b.progress.record(thread, mb.Code, object{"message_id": "../bad"})
	if len(b.requestRows(context.Background(), mb.Code, true)) != 0 ||
		len(b.requestRows(context.WithValue(ctx, threadKey{}, other), mb.Code, true)) != 0 ||
		len(b.requestRows(ctx, "inbox002", true)) != 0 || len(b.requestRows(ctx, "", true)) != 0 ||
		len(b.requestRows(ctx, mb.Code, false)) != 1 || calls.Load() != 0 {
		t.Fatal("unexpected cross-thread or snapshot poll")
	}
	for i, want := range []string{"Claimed", "Claimed", "Claimed", "Replied", "Replied"} {
		if i >= 2 {
			b.progress.rows[0].polled = time.Time{}
		}
		rows := b.requestRows(ctx, mb.DisplayCode, true)
		encoded, err := json.Marshal(rows)
		if err != nil || len(rows) != 1 || rows[0]["statusMessage"] != want || rows[0]["can_cancel"] != false || strings.Contains(string(encoded), "private") {
			t.Fatalf("step %d: unexpected progress %s", i, encoded)
		}
	}
	if calls.Load() != 3 {
		t.Fatal("refresh was not throttled or continued after reply")
	}
}

func TestPeerLabelRequiresMatchingPin(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const code = "a-peer0001"
	if _, err := store.UpdateState(func(state *who.StoreState) bool {
		state.PeerPins[code] = who.PeerPin{RootSignPubKey: "expected"}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	store.cachePeerLabel(&who.DiscoveryCard{Code: code, RootSignPubKey: "expected", Name: "<Example>\n"})
	store.cachePeerLabel(&who.DiscoveryCard{Code: code, RootSignPubKey: "different", Name: "Wrong"})
	state, raw, err := store.readState()
	if err != nil || state.PeerPins[code].RootSignPubKey != "expected" || !strings.Contains(string(raw), `"Example"`) || strings.Contains(string(raw), "Wrong") {
		t.Fatal("display label must preserve and match the pinned key", err)
	}
}
