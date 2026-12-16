package main

import (
	"encoding/json"
	"os"
	"testing"

	who "github.com/iGentAI/who-sdk/go"
)

func TestStoreRetainsManualRoutingWhenAddingGoPeerPin(t *testing.T) {
	store, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	legacy := `{
	  "defaultCode": "inbox001",
	  "mailboxes": {"inbox001": {
	    "code":"inbox001", "displayCode":"a-inbox001", "deviceId":"dev_fixture",
	    "routeRules":{"review":"existing-chat"}, "pinnedConversationId":"existing-chat",
	    "storageBackend":"vault_file"
	  }},
	  "peerPins":{"a-old":{"root_sign_pub_key":"old-key"}},
	  "extensionField":{"keep":true}
	}`
	if err := os.WriteFile(store.StatePath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateState(func(state *who.StoreState) bool {
		state.PeerPins["a-new"] = who.PeerPin{RootSignPubKey: "new-key"}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	actual, err := os.ReadFile(store.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	var got, before object
	if err := json.Unmarshal(actual, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(legacy), &before); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"mailboxes", "defaultCode", "extensionField"} {
		want, _ := json.Marshal(before[key])
		actual, _ := json.Marshal(got[key])
		if string(want) != string(actual) {
			t.Fatalf("%s changed when writing a Go sender pin", key)
		}
	}
	state, err := store.LoadState()
	if err != nil || state.PeerPins["a-old"].RootSignPubKey != "old-key" || state.PeerPins["a-new"].RootSignPubKey != "new-key" {
		t.Fatal("the Go store did not retain both sender pins")
	}
}
