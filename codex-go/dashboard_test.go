package main

import (
	"context"
	"net/http"
	"testing"

	who "github.com/iGentAI/who-sdk/go"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDashboardCapabilitiesAndToolGating(t *testing.T) {
	store := who.NewMemoryStore()
	client, err := who.NewClient(who.ClientOptions{
		BaseURL:    "http://127.0.0.1:9",
		Store:      store,
		HTTPClient: &http.Client{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	makeServer := func() *mcp.Server {
		b := &inbox{client: client, http: &http.Client{}}
		s := mcp.NewServer(&mcp.Implementation{Name: "who", Version: version}, &mcp.ServerOptions{
			Capabilities: &mcp.ServerCapabilities{
				Tools:     &mcp.ToolCapabilities{ListChanged: false},
				Resources: &mcp.ResourceCapabilities{ListChanged: false},
			},
		})
		b.addTools(s)
		b.addDashboard(s, "<!doctype html><html><body>dashboard</body></html>")
		return s
	}

	// 1. Non-UI client: must NOT see app-only inbox_app_snapshot, and server must NOT advertise client UI capability
	t.Run("non-ui-client", func(t *testing.T) {
		ctx := context.Background()
		t1, t2 := mcp.NewInMemoryTransports()
		srv := makeServer()
		ss, err := srv.Connect(ctx, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer ss.Close()

		c := mcp.NewClient(&mcp.Implementation{Name: "plain-client", Version: "1.0.0"}, nil)
		cs, err := c.Connect(ctx, t2, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()

		if initRes := cs.InitializeResult(); initRes != nil && initRes.Capabilities != nil {
			if initRes.Capabilities.Extensions != nil {
				if _, hasUI := initRes.Capabilities.Extensions["io.modelcontextprotocol/ui"]; hasUI {
					t.Fatal("server must not advertise client-only io.modelcontextprotocol/ui capability")
				}
			}
		}

		listed, err := cs.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range listed.Tools {
			if tool.Name == "inbox_app_snapshot" {
				t.Fatal("non-UI client should not receive app-only tool inbox_app_snapshot")
			}
		}
		toolNames := map[string]bool{}
		for _, tool := range listed.Tools {
			toolNames[tool.Name] = true
		}
		for _, reqTool := range []string{
			"inbox_board_list", "inbox_board_create", "inbox_board_read",
			"inbox_board_post", "inbox_board_update", "inbox_board_subscribe",
		} {
			if !toolNames[reqTool] {
				t.Fatalf("expected board tool %s to be registered on codex-go server", reqTool)
			}
		}

		res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: dashboardURI})
		if err != nil {
			t.Fatal(err)
		}
		uiMeta, _ := res.Contents[0].Meta["ui"].(map[string]any)
		perms, _ := uiMeta["permissions"].(map[string]any)
		if _, ok := perms["clipboardWrite"]; !ok {
			t.Fatalf("expected permissions.clipboardWrite in dashboard UI resource meta, got %#v", uiMeta)
		}
	})

	// 2. UI-capable client: DOES see inbox_app_snapshot
	t.Run("ui-client", func(t *testing.T) {
		ctx := context.Background()
		t1, t2 := mcp.NewInMemoryTransports()
		srv := makeServer()
		ss, err := srv.Connect(ctx, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer ss.Close()

		caps := &mcp.ClientCapabilities{}
		caps.AddExtension("io.modelcontextprotocol/ui", map[string]any{
			"mimeTypes": []string{"text/html;profile=mcp-app"},
		})
		c := mcp.NewClient(&mcp.Implementation{Name: "ui-host", Version: "1.0.0"}, &mcp.ClientOptions{
			Capabilities: caps,
		})
		cs, err := c.Connect(ctx, t2, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()

		listed, err := cs.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range listed.Tools {
			if tool.Name == "inbox_app_snapshot" {
				found = true
			}
		}
		if !found {
			t.Fatal("UI-capable client should see app-only tool inbox_app_snapshot")
		}
	})
}
