package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"mykey/internal/crypto"
	"mykey/internal/mykey"

	"golang.org/x/term"
)

// ---------- 密码输入（终端不回显）----------

// stdinReader 全局复用：管道喂入时多次读行不能各建一个 bufio.Reader（会吞掉后续行）。
var stdinReader = bufio.NewReader(os.Stdin)

func readPasswordPrompt(prompt string) string {
	if !isTTY() {
		// 管道/非终端：读一行
		fmt.Fprint(os.Stderr, prompt)
		s, _ := stdinReader.ReadString('\n')
		return strings.TrimSpace(s)
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return ""
	}
	return string(b)
}

func readLinePrompt(prompt string) string {
	fmt.Fprint(os.Stderr, prompt)
	s, _ := stdinReader.ReadString('\n')
	return strings.TrimSpace(s)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "错误:", err)
	os.Exit(1)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}

// itValueAccount 返回账号文档的登录标识（邮箱优先，否则用户名）。
func itValueAccount(doc *mykey.AccountDoc) string {
	if doc.Email != "" {
		return doc.Email
	}
	return doc.Username
}

// ---------- TUI（轻量交互：无需额外 TUI 库，手写行菜单）----------

func runTUI() {
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()

	// 未初始化则先 init
	ini, _ := svc.DB.Initialized()
	if !ini {
		fmt.Println("mykey 尚未初始化，先设置主密码。")
		pw := readPasswordPrompt("设置主密码: ")
		if pw == "" {
			fmt.Fprintln(os.Stderr, "密码不能为空")
			os.Exit(1)
		}
		confirm := readPasswordPrompt("再输一次确认: ")
		if confirm != pw {
			fmt.Fprintln(os.Stderr, "两次密码不一致")
			os.Exit(1)
		}
		if err := svc.Init(pw); err != nil {
			fatal(err)
		}
		fmt.Println("✅ 已初始化。")
	} else {
		if err := unlockWithPassword(svc); err != nil {
			fatal(err)
		}
	}

	r := stdinReader
	for {
		secs, err := svc.ListSecretsAsFlat(true)
		if err != nil {
			fatal(err)
		}
		fmt.Println()
		fmt.Printf("┌ MyKey (%d keys) ──────────────────────────────┐\n", len(secs))
		curGroup := "\x00unset"
		for i, s := range secs {
			if s.Site != curGroup {
				curGroup = s.Site
				label := s.Site
				if label == "" {
					label = "（未分组）"
				}
				if s.AccountLabel != "" {
					label += "/" + s.AccountLabel
				}
				fmt.Printf("│ [%s]\n", label)
			}
			_ = i
			fmt.Printf("│   %-22s %-10s v%-4d %s\n", s.Name, s.Kind, s.Version, crypto.FormatTime(s.UpdatedAt))
		}
		fmt.Println("│  操作: [n]新增 [v]查看 [e]编辑 [c]复制 [h]历史 [r]回滚 [d]删除 [s]搜索 [q]退出")
		fmt.Println("└──────────────────────────────────────────────┘")
		fmt.Fprint(os.Stderr, "选择> ")
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		switch line {
		case "q", "":
			fmt.Println("再见。")
			return
		case "n":
			name := readLinePrompt("名称(可写 group/name，如 cloudflare/prod): ")
			if name == "" {
				continue
			}
			group := readLinePrompt("分组(回车=从名称拆/不分组，也可填如 cloudflare/prod): ")
			kind := readLinePrompt("类型(api_key/password/token等，回车=secret): ")
			if kind == "" {
				kind = "secret"
			}
			note := readLinePrompt("备注(可空): ")
			val := readPasswordPrompt("值(输入不回显): ")
			if val == "" {
				fmt.Println("值不能为空")
				continue
			}
			if err := svc.SetSecretGrouped("you(tui)", group, name, kind, "", note, val); err != nil {
				fmt.Println("错误:", err)
			} else {
				fmt.Printf("✅ 已保存 %s\n", name)
			}
		case "v", "e":
			name := readLinePrompt("名称: ")
			v, err := svc.GetWithYou(name)
			if err != nil {
				fmt.Println("错误:", err)
				continue
			}
			if line == "v" {
				fmt.Printf("%s = %s\n", name, v)
				_ = svc.DB.Audit("you(tui)", "get", name, crypto.NowUnix())
			} else {
				newVal := readPasswordPrompt("新值(留空=不改): ")
				if newVal == "" {
					continue
				}
				// 编辑保留原站点/账号/类型/备注；文档条目按结构化字段写回。
				if _, doc, _, derr := svc.GetDocItemValue(name, true); derr == nil {
					it := doc.FindItem(name[strings.LastIndex(name, "/")+1:])
					if it == nil {
						fmt.Println("错误: 未找到条目")
						continue
					}
					acct := itValueAccount(doc)
					if err := svc.SetSecretFields("you(tui)", doc.Site, doc.Label, acct, it.Name, it.Kind, it.Note, newVal); err != nil {
						fmt.Println("错误:", err)
					} else {
						fmt.Printf("✅ 已更新 %s\n", name)
					}
					continue
				}
				fmt.Println("错误: 未找到条目")
			}
		case "h":
			name := readLinePrompt("名称: ")
			vers, err := svc.History(name)
			if err != nil {
				fmt.Println("错误:", err)
				continue
			}
			if len(vers) == 0 {
				fmt.Println("（暂无历史版本）")
				continue
			}
			for _, v := range vers {
				fmt.Printf("  v%-4d %-10s %s\n", v.Version, v.Action, crypto.FormatTime(v.CreatedAt))
			}
		case "r":
			name := readLinePrompt("名称: ")
			toStr := readLinePrompt("回滚到版本 N: ")
			var to int
			if _, err := fmt.Sscanf(toStr, "%d", &to); err != nil || to <= 0 {
				fmt.Println("版本号不对")
				continue
			}
			newVer, err := svc.Rollback("you(tui)", name, to)
			if err != nil {
				fmt.Println("错误:", err)
				continue
			}
			fmt.Printf("✅ 已回滚 %s 到 v%d，当前版本 v%d\n", name, to, newVer)
		case "c":
			name := readLinePrompt("名称: ")
			v, err := svc.GetWithYou(name)
			if err != nil {
				fmt.Println("错误:", err)
				continue
			}
			copyToClipboard(v)
			fmt.Println("✅ 已复制到剪贴板（明文不留其他地方）")
			_ = svc.DB.Audit("you(tui)", "copy", name, crypto.NowUnix())
		case "d":
			name := readLinePrompt("要删除的名称(确认请输入全名): ")
			if derr := svc.DeleteDocItem("you(tui)", name); derr == nil {
				fmt.Printf("✅ 已删除 %s\n", name)
				continue
			}
			ok, err := svc.DB.DeleteSecret(name)
			if err != nil || !ok {
				fmt.Println("未找到:", name)
				continue
			}
			_ = svc.DB.Audit("you(tui)", "delete", name, crypto.NowUnix())
			fmt.Printf("✅ 已删除 %s\n", name)
		case "s":
			q := readLinePrompt("搜索: ")
			low := strings.ToLower(q)
			found := 0
			for _, s := range secs {
				if strings.Contains(strings.ToLower(s.FullName()), low) || strings.Contains(strings.ToLower(s.Note), low) || strings.Contains(strings.ToLower(s.AccountLabel), low) || strings.Contains(strings.ToLower(s.Email), low) || strings.Contains(strings.ToLower(s.Username), low) {
					fmt.Printf("  %-28s %-10s %s\n", s.FullName(), s.Kind, crypto.FormatTime(s.UpdatedAt))
					found++
				}
			}
			if found == 0 {
				fmt.Println("（无匹配）")
			}
		default:
			// 直接输入名称 = 查看
			v, err := svc.GetWithYou(line)
			if err == nil {
				fmt.Printf("%s = %s\n", line, v)
				_ = svc.DB.Audit("you(tui)", "get", line, crypto.NowUnix())
			} else {
				fmt.Println("未知操作，输入 h 查看帮助，或 q 退出。")
			}
		}
	}
}

// 剪贴板：尽力而为（xclip/wl-copy/pbcopy/clip.exe），失败静默。
func copyToClipboard(s string) {
	// 尝试几种常见工具，第一个可用的就用
	tools := []struct {
		name string
		args []string
	}{
		{"wl-copy", nil},
		{"xclip", []string{"-selection", "clipboard"}},
		{"pbcopy", nil},
		{"clip.exe", nil},
	}
	for _, t := range tools {
		p, err := lookPath(t.name)
		if err != nil {
			continue
		}
		_ = runWithInput(p, t.args, s)
		return
	}
}
