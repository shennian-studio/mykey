package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"mykey/internal/crypto"
	"mykey/internal/mykey"
)

// MCP（Model Context Protocol）7561 只读服务：stdio 传输，JSON-RPC 2.0。
// 只暴露两个工具：get_secret / list_secrets。不需要主密码，用只读 token 鉴权
// （命令行 --token 或环境变量 VAULT_TOKEN / MYKEY_TOKEN）。
func cmdMCP(args []string) {
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()

	tok := flagVal(args, "--token")
	if tok == "" {
		tok = os.Getenv("VAULT_TOKEN")
	}
	if tok == "" {
		tok = os.Getenv("MYKEY_TOKEN")
	}
	if tok != "" {
		if _, err := svc.AuthToken(tok); err != nil {
			fmt.Fprintf(os.Stderr, "mcp: token 无效: %v\n", err)
			os.Exit(1)
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	send := func(v any) { _ = enc.Encode(v) }
	reply := func(id json.RawMessage, result any) {
		send(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	replyErr := func(id json.RawMessage, code int, msg string) {
		send(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
	}

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		isNotification := len(req.ID) == 0 || string(req.ID) == "null"
		switch req.Method {
		case "initialize":
			reply(req.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "mykey", "version": "1.0.0"},
			})
		case "notifications/initialized", "notifications/cancelled":
			// 无需回复
		case "ping":
			if !isNotification {
				reply(req.ID, map[string]any{})
			}
		case "tools/list":
			reply(req.ID, map[string]any{"tools": []any{
				map[string]any{
					"name":        "get_secret",
					"description": "按全名读取一个密钥的值（只读）。name 必须用 list_secrets 返回的 full_name。",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name": map[string]any{"type": "string", "description": "密钥全名，如 github/token 或 github/主账号/token"},
						},
						"required": []string{"name"},
					},
				},
				map[string]any{
					"name":        "list_secrets",
					"description": "列出全部密钥的元信息（站点/账号/条目/类型/版本），不含密码值。",
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
				},
			}})
		case "tools/call":
			toolName, toolArgs, aerr := parseToolCall(req.Params)
			if aerr != nil {
				if !isNotification {
					replyErr(req.ID, -32602, aerr.Error())
				}
				continue
			}
			text, isErr := callTool(svc, tok, toolName, toolArgs)
			if isNotification {
				continue
			}
			res := map[string]any{
				"content": []any{map[string]any{"type": "text", "text": text}},
			}
			if isErr {
				res["isError"] = true
			}
			reply(req.ID, res)
		default:
			if !isNotification {
				replyErr(req.ID, -32601, "method not found: "+req.Method)
			}
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "mcp: read: %v\n", err)
		os.Exit(1)
	}
}

func parseToolCall(raw json.RawMessage) (string, map[string]any, error) {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", nil, err
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}
	return p.Name, p.Arguments, nil
}

func callTool(svc *mykey.Service, token, name string, args map[string]any) (string, bool) {
	// 每次调用都校验 token（支持启动时校验 + 运行中吊销后立即失效）
	if token != "" {
		t, err := svc.AuthToken(token)
		if err != nil {
			return "token 无效: " + err.Error(), true
		}
		_ = t
	}
	switch name {
	case "list_secrets":
		secs, err := svc.ListSecretsAsFlat(false)
		if err != nil {
			return "list failed: " + err.Error(), true
		}
		if token != "" {
			if t, terr := svc.AuthToken(token); terr == nil {
				_ = svc.DB.Audit("token:"+t.Name, "list", "", crypto.NowUnix())
			}
		}
		items := make([]map[string]any, 0, len(secs))
		for _, s := range secs {
			ver := s.Version
			if ver <= 0 {
				ver = 1
			}
			items = append(items, map[string]any{
				"name": s.Name, "group": s.Site, "full_name": s.FullName(),
				"kind": s.Kind, "site": s.Site, "account_label": s.AccountLabel, "account": s.AccountDisplay(), "email": s.Email, "username": s.Username, "note": s.Note, "version": ver, "pinned": s.Pinned,
			})
		}
		b, _ := json.Marshal(items)
		return string(b), false
	case "get_secret":
		n, _ := args["name"].(string)
		n = strings.TrimSpace(n)
		if n == "" {
			return "name 不能为空", true
		}
		v, err := svc.GetWithSvc(n)
		if err != nil {
			return "get failed: " + err.Error(), true
		}
		actor := "mcp"
		if token != "" {
			if t, terr := svc.AuthToken(token); terr == nil {
				actor = "token:" + t.Name
			}
		}
		_ = svc.DB.Audit(actor, "get", n, crypto.NowUnix())
		b, _ := json.Marshal(map[string]any{"name": n, "value": v})
		return string(b), false
	default:
		return "unknown tool: " + name, true
	}
}
