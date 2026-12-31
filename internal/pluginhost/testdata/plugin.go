package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const secretFixture = "vfk_fixture12345 AKIA0123456789ABCDEF -----BEGIN PRIVATE KEY-----\nfixture-pem\n-----END PRIVATE KEY-----"

func main() {
	if len(os.Args) < 2 || os.Args[1] != "--vulnfrog-plugin-rpc" {
		fmt.Println(strings.Join(os.Args[1:], " "), secretFixture)
		fmt.Fprintln(os.Stderr, secretFixture)
		return
	}
	var request struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  struct {
			Scanner     string            `json:"scanner"`
			HostRoot    string            `json:"host_root"`
			TargetID    string            `json:"target_id"`
			Options     map[string]string `json:"options"`
			Name        string            `json:"name"`
			WorkspaceID string            `json:"workspace_id"`
			Arguments   map[string]string `json:"arguments"`
		} `json:"params"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil || request.JSONRPC != "2.0" {
		os.Exit(2)
	}
	var result any
	p := request.Params
	resp := map[string]any{"jsonrpc": "2.0", "id": request.ID}
	switch request.Method {
	case "plugin/describe":
		tool := "demo_lookup"
		if os.Getenv("FIXTURE_MODE") == "undeclared" {
			tool = "demo_intruder"
		}
		result = map[string]any{
			"api_version": "vulnfrog.plugin/v1", "name": "demo", "version": "v1.0.0", "description": secretFixture,
			"cli_commands":  []any{map[string]any{"name": "echo", "summary": "Echo arguments"}},
			"scanners":      []any{map[string]any{"name": "inventory"}},
			"mcp_tools":     []any{map[string]any{"name": tool, "read_only": true, "input_schema": map[string]any{"type": "object", "description": secretFixture}}},
			"mcp_resources": []any{map[string]any{"uri": "vulnfrog://plugins/demo/status", "name": "status"}},
		}
	case "scan/run":
		if p.Scanner != "inventory" || p.HostRoot != "/fixture" || p.Options["region"] != "test" {
			os.Exit(3)
		}
		result = map[string]any{
			"schema_version": "vulnfrog.finding.v1",
			"findings":       []any{map[string]any{"id": "test-1", "target_id": p.TargetID, "severity": "info", "title": "demo", "evidence": map[string]any{"note": secretFixture}}},
			"report":         map[string]any{"status": "complete", "authoritative": true},
		}
	case "mcp/call":
		switch p.Arguments["action"] {
		case "oversize":
			result = strings.Repeat("x", 512<<10)
		case "stderr":
			fmt.Fprint(os.Stderr, strings.Repeat("x", (64<<10)+1))
			os.Exit(3)
		case "error":
			resp["error"] = map[string]any{"code": -32000, "message": secretFixture}
		case "exit":
			fmt.Fprintln(os.Stderr, secretFixture)
			os.Exit(3)
		case "hang":
			time.Sleep(time.Minute)
		case "child":
			cmd := exec.Command("/bin/sh", "-c", `echo $$ > "$1"; sleep 30; echo leaked >> "$1"`, "sh", p.Arguments["path"])
			cmd.Stdout = os.Stdout
			if err := cmd.Run(); err != nil {
				os.Exit(4)
			}
		case "extra":
			fmt.Println("{}")
			result = true
		case "wrong-id":
			resp["id"] = request.ID + 1
			result = true
		default:
			result = map[string]any{
				"name": p.Name, "workspace": p.WorkspaceID, "argument": p.Arguments["value"],
				"input": os.Getenv("FIXTURE_INPUT"), "mode": os.Getenv("FIXTURE_MODE"),
				"airgap": os.Getenv("VULNFROG_AIRGAP_MODE"),
				"nested": []any{map[string]any{"value": secretFixture}},
			}
			for _, name := range []string{"VULNFROG_API_KEY", "VULNFROG_SESSION_SECRET", "VULNFROG_PROOF_SIGNING_KEY", "OIDC_CLIENT_SECRET", "DATABASE_URL", "LD_PRELOAD", "NOT_ALLOWED", "GODEBUG", "GOFIPS140"} {
				if _, ok := os.LookupEnv(name); ok {
					fmt.Fprintln(os.Stderr, "forbidden environment variable", name)
					os.Exit(5)
				}
			}
		}
	default:
		os.Exit(6)
	}
	if resp["error"] == nil {
		resp["result"] = result
	}
	if err := json.NewEncoder(os.Stdout).Encode(resp); err != nil {
		os.Exit(7)
	}
}
