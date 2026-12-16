package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"mykey/internal/crypto"
	"mykey/internal/mykey"
	"mykey/internal/store"
)

//go:embed web/index.html
var webIndexHTML []byte

//go:embed web/vendor/alpine.min.js
var webAlpineJS []byte

//go:embed web/vendor/htmx.min.js
var webHtmxJS []byte

func defaultPaths() (dbPath, rootPath string) {
	home, _ := os.UserHomeDir()
	base := filepath.Join(home, ".mykey")
	db := os.Getenv("VAULT_DB")
	if db == "" {
		db = filepath.Join(base, "mykey.db")
	}
	rk := os.Getenv("VAULT_ROOT_KEY")
	if rk == "" {
		rk = filepath.Join(base, "root.key")
	}
	return db, rk
}

// hueFor 按站点名做 FNV-1a 哈希，返回 0-359 的稳定色相（同一站点永远同色）
func hueFor(s string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h = (h ^ uint32(s[i])) * 16777619
	}
	return int(h % 360)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		if isTTY() {
			runTUI()
			return
		}
		fmt.Fprintln(os.Stderr, "用法: mykey [init|tui|web|get|set|list|del|history|rollback|token|audit|backup|mcp] ...")
		os.Exit(2)
	}
	switch args[0] {
	case "init":
		cmdInit(args[1:])
	case "tui":
		runTUI()
	case "web":
		cmdWeb(args[1:])
	case "get":
		cmdGet(args[1:])
	case "list":
		cmdList(args[1:])
	case "set":
		cmdSet(args[1:])
	case "del", "delete":
		cmdDel(args[1:])
	case "history":
		cmdHistory(args[1:])
	case "rollback":
		cmdRollback(args[1:])
	case "token":
		cmdToken(args[1:])
	case "audit":
		cmdAudit(args[1:])
	case "backup":
		cmdBackup(args[1:])
	case "mcp":
		cmdMCP(args[1:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n", args[0])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`mykey — 本地密钥管理器（信封加密 + 只读 token）

你自己（要主密码）:
  mykey init                  首次设置主密码
  mykey tui                   交互界面（列表/搜索/查看/复制/编辑）
  mykey web                   打开 Web 界面 http://localhost:52015
  mykey get NAME              取一个值（需主密码或 VAULT_TOKEN）
  mykey set NAME VALUE        新增/更新（需主密码；NAME=条目名，--group=站点）
  mykey list                  列出全部条目（需主密码或只读 token）
  mykey del NAME              删除（需主密码）
  mykey history NAME          看版本历史（需主密码）
  mykey rollback NAME --to N  回滚到指定版本（需主密码，生成新版本）

给 AI（不需要主密码，用只读 token）:
  mykey get NAME --token vlt_xxx
  mykey list --json --token vlt_xxx
  mykey mcp --token vlt_xxx         MCP 只读服务（stdio: get_secret/list_secrets）

令牌（需要主密码）:
  mykey token create --name ai --ttl 7d
  mykey token list
  mykey token revoke ID

备份（需要主密码；总开关/保留/目录在 Web 设置页或下面命令改）:
  mykey backup                看备份设置（自动开/周期/保留/目录）
  mykey backup create         立即打一份备份包（库+root.key 成对）
  mykey backup list           列出备份（时间/大小/类型）
  mykey backup restore FILE   从备份恢复（覆盖当前库，旧库留 .pre-restore）
  mykey backup on|off         开/关自动备份
  mykey backup set --hours 24 --keep 10 [--dir DIR] [--no-root]

其他:
  mykey audit                 看审计日志
  环境变量 VAULT_DB / VAULT_ROOT_KEY 可改路径（默认 ~/.mykey/）`)
}

// ---------- 工具 ----------

func openService() (*mykey.Service, error) {
	dbPath, rootPath := defaultPaths()
	return mykey.New(dbPath, rootPath)
}

func isTTY() bool {
	fi, _ := os.Stdin.Stat()
	return fi != nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func flagVal(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"=")
		}
	}
	return ""
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func positional(args []string) []string {
	var out []string
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "--") {
			if !strings.Contains(a, "=") {
				skipNext = true // 粗略：--flag value 形式跳过值（get/set/list 够用）
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// 解析 --ttl 7d / 24h / 3600
func parseTTL(s string) (int64, error) {
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		var n int64
		_, err := fmt.Sscanf(s[:len(s)-1], "%d", &n)
		return n * 86400, err
	}
	if strings.HasSuffix(s, "h") {
		var n int64
		_, err := fmt.Sscanf(s[:len(s)-1], "%d", &n)
		return n * 3600, err
	}
	var n int64
	_, err := fmt.Sscanf(s, "%d", &n)
	return n, err
}

// ---------- 命令 ----------

func cmdInit(args []string) {
	pw := flagVal(args, "--password")
	if pw == "" {
		pw = readPasswordPrompt("设置主密码: ")
		if pw == "" {
			fmt.Fprintln(os.Stderr, "密码不能为空")
			os.Exit(1)
		}
		confirm := readPasswordPrompt("再输一次确认: ")
		if confirm != pw {
			fmt.Fprintln(os.Stderr, "两次密码不一致")
			os.Exit(1)
		}
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	if err := svc.Init(pw); err != nil {
		fatal(err)
	}
	fmt.Println("✅ mykey 已初始化（主密码已设置）。")
	fmt.Println("   运行 `mykey tui` 开始管理，或 `mykey web` 打开界面。")
}

func resolveActorAndAuth(svc *mykey.Service, args []string) (string, bool, error) {
	// 返回 (actor, isTokenAuth, err)。AI 路径：--token 或 VAULT_TOKEN 环境变量。
	tok := flagVal(args, "--token")
	if tok == "" {
		tok = os.Getenv("VAULT_TOKEN")
	}
	if tok != "" {
		t, err := svc.AuthToken(tok)
		if err != nil {
			return "", false, err
		}
		return "token:" + t.Name, true, nil
	}
	return "", false, nil
}

func unlockWithPassword(svc *mykey.Service) error {
	pw := readPasswordPrompt("主密码: ")
	if pw == "" {
		return fmt.Errorf("密码不能为空")
	}
	return svc.Unlock(pw)
}

func cmdGet(args []string) {
	pos := positional(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "用法: mykey get NAME [--token vlt_xxx] [--json]")
		os.Exit(2)
	}
	name := pos[0]
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()

	actor, isTok, tokErr := resolveActorAndAuth(svc, args)
	var val string
	if isTok {
		v, err := svc.GetWithSvc(name)
		if err != nil {
			fatal(err)
		}
		val = v
		_ = svc.DB.Audit(actor, "get", name, crypto.NowUnix())
	} else if tokErr != nil {
		// 明确给了 token 但无效 → 直接报错，不回落到主密码提示，避免误导。
		fatal(tokErr)
	} else {
		if err := unlockWithPassword(svc); err != nil {
			fatal(err)
		}
		v, err := svc.GetWithYou(name)
		if err != nil {
			fatal(err)
		}
		val = v
		_ = svc.DB.Audit("you", "get", name, crypto.NowUnix())
	}
	if hasFlag(args, "--json") {
		fmt.Printf("{\"name\":%q,\"value\":%q}\n", name, val)
	} else {
		fmt.Println(val)
	}
}

func cmdSet(args []string) {
	pos := positional(args)
	if len(pos) < 2 {
		fmt.Fprintln(os.Stderr, "用法: mykey set NAME VALUE [--group SITE] [--kind apikey] [--account-label 账号标签] [--account 邮箱/用户名] [--note 说明]  （NAME 也可写 SITE/NAME）")
		os.Exit(2)
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	if err := unlockWithPassword(svc); err != nil {
		fatal(err)
	}
	kind := flagVal(args, "--kind")
	if kind == "" {
		kind = "secret"
	}
	note := flagVal(args, "--note")
	group := flagVal(args, "--group")
	account := flagVal(args, "--account")
	accountLabel := flagVal(args, "--account-label")
	name := pos[0]
	if group == "" && strings.Contains(name, "/") {
		group, name = store.SplitFullName(name)
	}
	if group != "" && strings.Contains(pos[0], "/") {
		prefix := strings.TrimSuffix(group, "/") + "/"
		name = strings.TrimPrefix(pos[0], prefix)
		if name == pos[0] {
			name = strings.TrimPrefix(pos[0], group+"/")
		}
	}
	setErr := svc.SetSecretFields("you", group, accountLabel, account, name, kind, note, pos[1])
	if setErr != nil {
		fatal(setErr)
	}
	fmt.Printf("✅ 已保存 %s\n", name)
}

func cmdList(args []string) {
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	// 文档条目位于加密 JSON 内：本人路径用主密码展开，token 路径用 root key 展开。
	actor, isTok, authErr := resolveActorAndAuth(svc, args)
	if authErr != nil {
		fatal(authErr)
	}
	var secs []mykey.FlatItem
	if isTok {
		// token 只读路径使用 root key；不能要求主密码 KEK。
		secs, err = svc.ListSecretsAsFlat(false)
	} else {
		// 本人路径主动解锁，展开加密 JSON 中的真实条目。
		if err := unlockWithPassword(svc); err != nil {
			fatal(err)
		}
		secs, err = svc.ListSecretsAsFlat(true)
	}
	if err == nil && len(secs) == 0 {
		// 兼容尚未迁移的旧库：只列元信息，不读取值。
		oldSecs, oerr := svc.DB.ListSecrets()
		if oerr != nil {
			fatal(oerr)
		}
		for _, r := range oldSecs {
			secs = append(secs, mykey.FlatItem{Site: r.Site, AccountLabel: r.AccountLabel, Name: r.Name, Kind: r.Kind, Note: r.Note, Version: r.Version, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt})
		}
	}
	if err != nil {
		fatal(err)
	}
	_ = actor
	if isTok {
		_ = svc.DB.Audit(actor, "list", "", crypto.NowUnix())
	}
	if hasFlag(args, "--json") {
		fmt.Print("[")
		for i, s := range secs {
			if i > 0 {
				fmt.Print(",")
			}
			b, _ := json.Marshal(map[string]any{"name": s.Name, "group": s.Site, "full_name": s.FullName(), "kind": s.Kind, "site": s.Site, "account_label": s.AccountLabel, "account": s.AccountDisplay(), "email": s.Email, "username": s.Username, "note": s.Note, "version": s.Version, "pinned": s.Pinned, "created_at": s.CreatedAt, "updated_at": s.UpdatedAt})
			fmt.Print(string(b))
		}
		fmt.Println("]")
		return
	}
	// 按站点显示：空站点显示为 （未分组）
	curGroup := "\x00unset"
	for _, s := range secs {
		g := s.Site
		if g == "" {
			g = s.AccountLabel
		}
		if g != curGroup {
			curGroup = g
			label := g
			if label == "" {
				label = "（未分组）"
			}
			fmt.Printf("[%s]\n", label)
		}
		fmt.Printf("  %-24s %-10s v%-4d %s\n", s.Name, s.Kind, s.Version, crypto.FormatTime(s.UpdatedAt))
	}
}

func cmdDel(args []string) {
	pos := positional(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "用法: mykey del NAME")
		os.Exit(2)
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	if err := unlockWithPassword(svc); err != nil {
		fatal(err)
	}
	if derr := svc.DeleteDocItem("you", pos[0]); derr == nil {
		fmt.Printf("✅ 已删除 %s\n", pos[0])
		return
	}
	ok, err := svc.DB.DeleteSecret(pos[0])
	if err != nil {
		fatal(err)
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "未找到: %s\n", pos[0])
		os.Exit(1)
	}
	_ = svc.DB.Audit("you", "delete", pos[0], crypto.NowUnix())
	fmt.Printf("✅ 已删除 %s\n", pos[0])
}

func cmdHistory(args []string) {
	pos := positional(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "用法: mykey history NAME [--json]")
		os.Exit(2)
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	// history 需要主密码（token 只读当前值，不给历史）。
	if flagVal(args, "--token") != "" || os.Getenv("VAULT_TOKEN") != "" {
		fmt.Fprintln(os.Stderr, "错误: history 需要主密码（只读 token 只能取当前值）")
		os.Exit(1)
	}
	if err := unlockWithPassword(svc); err != nil {
		fatal(err)
	}
	vers, err := svc.History(pos[0])
	if err != nil {
		fatal(err)
	}
	if hasFlag(args, "--json") {
		fmt.Print("[")
		for i, v := range vers {
			if i > 0 {
				fmt.Print(",")
			}
			fmt.Printf("{\"version\":%d,\"action\":%q,\"created_at\":%d}", v.Version, v.Action, v.CreatedAt)
		}
		fmt.Println("]")
		return
	}
	if len(vers) == 0 {
		fmt.Println("（暂无历史版本）")
		return
	}
	for _, v := range vers {
		fmt.Printf("v%-4d %-10s %s\n", v.Version, v.Action, crypto.FormatTime(v.CreatedAt))
	}
}

func cmdRollback(args []string) {
	pos := positional(args)
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "用法: mykey rollback NAME --to N")
		os.Exit(2)
	}
	toStr := flagVal(args, "--to")
	var to int
	if _, err := fmt.Sscanf(toStr, "%d", &to); err != nil || to <= 0 {
		fmt.Fprintln(os.Stderr, "用法: mykey rollback NAME --to N（N 为历史版本号）")
		os.Exit(2)
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	if err := unlockWithPassword(svc); err != nil {
		fatal(err)
	}
	newVer, err := svc.Rollback("you", pos[0], to)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("✅ 已回滚 %s 到 v%d 的值，当前版本为 v%d\n", pos[0], to, newVer)
}

func cmdToken(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "用法: mykey token create|list|revoke ...")
		os.Exit(2)
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	switch args[0] {
	case "create":
		if err := unlockWithPassword(svc); err != nil {
			fatal(err)
		}
		name := flagVal(args, "--name")
		if name == "" {
			name = "ai"
		}
		ttl, _ := parseTTL(flagVal(args, "--ttl"))
		plain, err := svc.CreateReadonlyToken(name, ttl)
		if err != nil {
			fatal(err)
		}
		fmt.Println("只读 token（请保存，明文只显示一次）:")
		fmt.Println(plain)
		fmt.Println("给 AI 用: mykey get NAME --token " + plain)
	case "list":
		toks, err := svc.DB.ListTokens()
		if err != nil {
			fatal(err)
		}
		if hasFlag(args, "--json") {
			fmt.Print("[")
			for i, t := range toks {
				if i > 0 {
					fmt.Print(",")
				}
				fmt.Printf("{\"id\":%d,\"name\":%q,\"revoked\":%v,\"expires_at\":%d}", t.ID, t.Name, t.Revoked, t.ExpiresAt)
			}
			fmt.Println("]")
			return
		}
		for _, t := range toks {
			st := "启用"
			if t.Revoked {
				st = "已撤销"
			}
			exp := "永久"
			if t.ExpiresAt > 0 {
				exp = crypto.FormatTime(t.ExpiresAt)
			}
			fmt.Printf("id=%-4d %-16s %s 过期:%s\n", t.ID, t.Name, st, exp)
		}
	case "revoke":
		if err := unlockWithPassword(svc); err != nil {
			fatal(err)
		}
		pos := positional(args[1:])
		if len(pos) < 1 {
			fmt.Fprintln(os.Stderr, "用法: mykey token revoke ID")
			os.Exit(2)
		}
		var id int64
		fmt.Sscanf(pos[0], "%d", &id)
		if err := svc.RevokeToken(id); err != nil {
			fatal(err)
		}
		fmt.Printf("✅ 已撤销 token id=%d\n", id)
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", args[0])
		os.Exit(2)
	}
}

func cmdAudit(args []string) {
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()
	entries, err := svc.DB.ListAudit(50)
	if err != nil {
		fatal(err)
	}
	if hasFlag(args, "--json") {
		fmt.Print("[")
		for i, a := range entries {
			if i > 0 {
				fmt.Print(",")
			}
			fmt.Printf("{\"actor\":%q,\"action\":%q,\"target\":%q,\"created_at\":%d}", a.Actor, a.Action, a.Target, a.CreatedAt)
		}
		fmt.Println("]")
		return
	}
	for _, a := range entries {
		fmt.Printf("%s  %-14s %-10s %s\n", crypto.FormatTime(a.CreatedAt), a.Actor, a.Action, a.Target)
	}
}

// ---------- backup ----------

func cmdBackup(args []string) {
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "", "show", "settings":
		st, err := svc.GetBackupSettings()
		if err != nil {
			fatal(err)
		}
		fmt.Printf("自动备份: %s  间隔: %dh  保留: %d 份  含root.key: %v  目录: %s\n",
			map[bool]string{true: "开", false: "关"}[st.Enabled], st.IntervalHours, st.Keep, st.IncludeRoot, st.Dir)
		svc.Close()
	case "create":
		if err := unlockWithPassword(svc); err != nil {
			svc.Close()
			fatal(err)
		}
		info, err := svc.CreateBackup("you", "manual")
		svc.Close()
		if err != nil {
			fatal(err)
		}
		fmt.Printf("✅ 已备份 %s (%s, %d 字节)\n", info.Name, info.Path, info.Size)
	case "list":
		list, err := svc.ListBackups()
		svc.Close()
		if err != nil {
			fatal(err)
		}
		if hasFlag(args, "--json") {
			b, _ := json.Marshal(list)
			fmt.Println(string(b))
			return
		}
		for _, b := range list {
			fmt.Printf("%s  %-8s %8d  %s\n", crypto.FormatTime(b.CreatedAt), b.Kind, b.Size, b.Name)
		}
		if len(list) == 0 {
			fmt.Println("暂无备份")
		}
	case "restore":
		pos := positional(args[1:])
		if len(pos) < 1 {
			fmt.Fprintln(os.Stderr, "用法: mykey backup restore FILE.zip")
			svc.Close()
			os.Exit(2)
		}
		if err := unlockWithPassword(svc); err != nil {
			svc.Close()
			fatal(err)
		}
		target := pos[0]
		if !filepath.IsAbs(target) {
			if abs, err := filepath.Abs(target); err == nil {
				target = abs
			}
		}
		if err := svc.RestoreBackup(target); err != nil {
			svc.Close()
			fatal(err)
		}
		svc.Close()
		fmt.Printf("✅ 已恢复 %s；旧库已留 .pre-restore，请重启 mykey web 后用主密码解锁验证\n", filepath.Base(target))
	case "on", "off":
		if err := unlockWithPassword(svc); err != nil {
			svc.Close()
			fatal(err)
		}
		st, _ := svc.GetBackupSettings()
		st.Enabled = sub == "on"
		if _, err := svc.SetBackupSettings(st); err != nil {
			svc.Close()
			fatal(err)
		}
		_ = svc.DB.Audit("you", "backup.settings", "enabled="+fmt.Sprint(st.Enabled), crypto.NowUnix())
		svc.Close()
		fmt.Printf("✅ 自动备份已%s\n", map[bool]string{true: "开启", false: "关闭"}[st.Enabled])
	case "set":
		if err := unlockWithPassword(svc); err != nil {
			svc.Close()
			fatal(err)
		}
		st, _ := svc.GetBackupSettings()
		if v := flagVal(args, "--hours"); v != "" {
			var n int
			fmt.Sscanf(v, "%d", &n)
			st.IntervalHours = n
		}
		if v := flagVal(args, "--keep"); v != "" {
			var n int
			fmt.Sscanf(v, "%d", &n)
			st.Keep = n
		}
		if v := flagVal(args, "--dir"); v != "" {
			st.Dir = v
		}
		if hasFlag(args, "--no-root") {
			st.IncludeRoot = false
		}
		if hasFlag(args, "--root") {
			st.IncludeRoot = true
		}
		if hasFlag(args, "--on") {
			st.Enabled = true
		}
		if hasFlag(args, "--off") {
			st.Enabled = false
		}
		out, err := svc.SetBackupSettings(st)
		if err != nil {
			svc.Close()
			fatal(err)
		}
		_ = svc.DB.Audit("you", "backup.settings", fmt.Sprintf("interval=%dh keep=%d dir=%s", out.IntervalHours, out.Keep, out.Dir), crypto.NowUnix())
		svc.Close()
		fmt.Printf("✅ 备份设置已保存: %s 间隔%dh 保留%d份 含root=%v 目录=%s\n",
			map[bool]string{true: "开", false: "关"}[out.Enabled], out.IntervalHours, out.Keep, out.IncludeRoot, out.Dir)
	default:
		fmt.Fprintf(os.Stderr, "未知 backup 子命令: %s（create|list|restore|on|off|set|show）\n", sub)
		svc.Close()
		os.Exit(2)
	}
}

// ---------- Web ----------

func cmdWeb(args []string) {
	addr := flagVal(args, "--addr")
	if addr == "" {
		addr = "127.0.0.1:52015"
	}
	svc, err := openService()
	if err != nil {
		fatal(err)
	}
	defer svc.Close()

	mux := http.NewServeMux()
	// 静态 UI（内嵌单文件 + vendored 的 Alpine/HTMX）
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(webIndexHTML)
	})
	mux.HandleFunc("/vendor/alpine.min.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(webAlpineJS)
	})
	mux.HandleFunc("/vendor/htmx.min.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(webHtmxJS)
	})

	// HTMX 片段：服务端渲染密钥列表（分组折叠 + 版本徽标）。
	// Alpine 在状态变化时 dispatch "refreshSecrets" 事件触发重新拉取（morph 合并）。
	mux.HandleFunc("/partials/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		q := r.URL.Query().Get("q")
		sortBy := r.URL.Query().Get("sort")
		groupF := r.URL.Query().Get("group")
		accountF := r.URL.Query().Get("account")
		pinnedOnly := r.URL.Query().Get("pinned") == "1"
		page, perPage, offset := parsePaging(r.URL.Query())
		secs, total, counts, err := svc.ListPageDocs(q, sortBy, groupF, accountF, pinnedOnly, perPage, offset, true)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// 分页状态供 Alpine 读取（按钮 disabled / 页码条用）
		w.Header().Set("X-Total", strconv.Itoa(total))
		w.Header().Set("X-Page", strconv.Itoa(page))
		w.Header().Set("X-Per-Page", strconv.Itoa(perPage))
		if len(secs) == 0 {
			if strings.TrimSpace(q) != "" {
				_, _ = w.Write([]byte(`<div class="empty-state"><p>没有匹配的密钥</p><p class="dim">换个关键词试试。</p></div>`))
			} else if total == 0 {
				_, _ = w.Write([]byte(`<div class="empty-state"><div class="empty-icon">🔐</div><p>暂无密钥</p><p class="dim">用上方表单新增第一个。</p></div>`))
			} else {
				_, _ = w.Write([]byte(`<div class="empty-state"><p>这一页没有数据，点「加载更多」或回到第一页。</p></div>`))
			}
			fmt.Fprintf(w, `<template id="pg-meta" data-total="%d" data-page="%d" data-per-page="%d"></template>`, total, page, perPage)
			fmt.Fprintf(w, `<div id="tree-meta" hidden>%s</div>`, groupCountsJSON(counts))
			fmt.Fprintf(w, `<div id="tree-order" hidden>%s</div>`, html.EscapeString(treeOrderJSON(svc.SiteOrder())))
			return
		}
	// 表头行：与数据行共用同一网格列，吸顶并逐列对齐
		_, _ = w.Write([]byte(`<div class="list-head"><span></span><span>条目</span><span>类型</span><span>更新时间</span><span>备注</span><span>操作</span></div>`))
		siteTotal := func(site string) int {
			n := 0
			for _, c := range counts[site] {
				n += c
			}
			return n
		}
		lastG := "\x00unset"
		for _, s := range secs {
			ver := s.Version
			if ver <= 0 {
				ver = 1
			}
			siteKey := s.Site
			if siteKey != lastG {
				lastG = siteKey
				label := siteKey
				if label == "" {
					label = "未分组"
				}
				head := siteTotal(siteKey)
				if accountF != "" {
					head = total
				}
				fmt.Fprintf(w, `<div class="group-head" data-group="%s"><span class="group-name">%s</span><span class="group-count">%d</span></div>`,
					html.EscapeString(siteKey), html.EscapeString(label), head)
			}
			pinMark := ""
			if s.Pinned {
				pinMark = `<span class="chip chip-pin" title="已收藏">已收藏</span>`
			}
			// 类型小片单元格始终渲染（固定列宽保证列对齐）；名字与类型相同只隐藏小片内容，不移位
			kindText := html.EscapeString(s.Kind)
			if strings.EqualFold(strings.TrimSpace(s.Kind), s.Name) {
				kindText = ""
			}
			kindChip := `<div class="secret-kind">`
			if kindText != "" {
				kindChip += `<span class="chip">` + kindText + `</span>`
			}
			kindChip += `</div>`
			// 账号标签并入行内小标签（仅未按账号过滤时显示，过滤时整页都是同一账号）
			acctTag := ""
			if accountF == "" && s.AccountLabel != "" {
				acctTag = `<span class="tag-acct" title="账号标签">` + html.EscapeString(s.AccountLabel) + `</span>`
			}
			// 行首站点徽标（favicons 感）：站点名首字母，圆角小方片
			ico := ""
			if siteKey != "" {
				ico = strings.ToUpper(string([]rune(siteKey)[0]))
			}
			icoCell := `<div class="secret-ico" style="--ico-h:` + strconv.Itoa(hueFor(siteKey)) + `" title="` + html.EscapeString(siteKey) + `">` + html.EscapeString(ico) + `</div>`
			fmt.Fprintf(w, `<div class="secret-row" data-full="%s" data-search="%s" data-ver="%d" data-site="%s" data-acct="%s" data-account="%s" data-kind="%s" tabindex="0">
				<span class="grip" title="拖动排序">⠿</span>
				%s
				<div class="secret-main" title="%s">
					<span class="secret-name">%s</span>
					%s
					%s
				</div>
				%s
				<div class="secret-date">%s</div>
				<div class="secret-note-cell"><span class="secret-note" title="%s">%s</span></div>
				<div class="secret-actions">
					<button type="button" class="hist-link" data-act="hist" data-full="%s" title="版本历史">历史</button>
					<button type="button" class="hist-link" data-act="edit" data-full="%s" title="编辑">编辑</button>
					<button type="button" class="row-menu-btn" data-act="menu" data-full="%s" aria-label="更多操作" title="更多">⋯</button>
				</div>
			</div>`,
				html.EscapeString(s.FullName()),
				html.EscapeString(strings.ToLower(s.FullName()+" "+s.Note+" "+s.Site+" "+s.AccountLabel+" "+s.Email+" "+s.Username)),
				ver,
				html.EscapeString(siteKey),
				html.EscapeString(s.AccountLabel),
				html.EscapeString(s.AccountDisplay()),
				html.EscapeString(s.Kind),
				icoCell,
				html.EscapeString(s.Name),
				html.EscapeString(s.Name),
				pinMark,
				acctTag,
				kindChip,
				html.EscapeString(crypto.FormatTime(s.UpdatedAt)),
				html.EscapeString(s.Note),
				html.EscapeString(s.Note),
				html.EscapeString(s.FullName()), html.EscapeString(s.FullName()), html.EscapeString(s.FullName()))
		}
		// 追加式分页的终页标记交给前端；这里同时输出总数供 header 以外读取
		fmt.Fprintf(w, `<template id="pg-meta" data-total="%d" data-page="%d" data-per-page="%d"></template>`, total, page, perPage)
		fmt.Fprintf(w, `<div id="tree-meta" hidden>%s</div>`, groupCountsJSON(counts))
		fmt.Fprintf(w, `<div id="tree-order" hidden>%s</div>`, html.EscapeString(treeOrderJSON(svc.SiteOrder())))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		ok, _ := svc.DB.Initialized()
		writeJSON(w, map[string]any{"initialized": ok, "unlocked": svc.Unlocked()})
	})
	mux.HandleFunc("/api/unlock", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, 400, "请求格式错误")
			return
		}
		if err := svc.Unlock(req.Password); err != nil {
			writeErr(w, 401, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/secrets", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		switch r.Method {
		case "GET":
			// 兼容旧调用：无 q/page 参数时仍返回全量裸数组；
			// 只要带 q 或 page（或 paged=1）就返回分页信封。
			qv := r.URL.Query()
			if !qv.Has("q") && !qv.Has("page") && !qv.Has("paged") {
				secs, err := svc.ListSecretsAsFlat(true)
				if err != nil {
					writeErr(w, 500, err.Error())
					return
				}
				out := make([]map[string]any, 0)
				for _, s := range secs {
					ver := s.Version
					if ver <= 0 {
						ver = 1
					}
					out = append(out, map[string]any{"name": s.Name, "group": s.Site, "full_name": s.FullName(), "kind": s.Kind, "site": s.Site, "account_label": s.AccountLabel, "account": s.AccountDisplay(), "note": s.Note, "version": ver, "pinned": s.Pinned, "email": s.Email, "username": s.Username, "created_at": s.CreatedAt, "updated_at": s.UpdatedAt})
				}
				writeJSON(w, out)
				return
			}
			q := qv.Get("q")
			page, perPage, offset := parsePaging(qv)
			secs, total, _, err := svc.ListPageDocs(q, qv.Get("sort"), "", "", false, perPage, offset, true)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			out := make([]map[string]any, 0)
			for _, s := range secs {
				ver := s.Version
				if ver <= 0 {
					ver = 1
				}
				out = append(out, map[string]any{"name": s.Name, "group": s.Site, "full_name": s.FullName(), "kind": s.Kind, "site": s.Site, "account_label": s.AccountLabel, "account": s.Username, "note": s.Note, "version": ver, "pinned": s.Pinned, "email": s.Email, "username": s.Username, "created_at": s.CreatedAt, "updated_at": s.UpdatedAt})
			}
			writeJSON(w, map[string]any{"items": out, "total": total, "page": page, "per_page": perPage})
		case "POST":
			var req struct {
				Name         string `json:"name"`
				Group        string `json:"group"`
				Kind         string `json:"kind"`
				AccountLabel string `json:"account_label"`
				Account      string `json:"account"`
				Note         string `json:"note"`
				Value        string `json:"value"`
			}
			if err := decodeJSON(r, &req); err != nil || req.Name == "" {
				writeErr(w, 400, "name 不能为空")
				return
			}
			var setErr error
			if req.AccountLabel != "" {
				setErr = svc.SetSecretFields("you(web)", req.Group, req.AccountLabel, req.Account, req.Name, req.Kind, req.Note, req.Value)
			} else {
				setErr = svc.SetSecretGrouped("you(web)", req.Group, req.Name, req.Kind, req.Account, req.Note, req.Value)
			}
			if setErr != nil {
				writeErr(w, 500, setErr.Error())
				return
			}
			writeJSON(w, map[string]any{"ok": true})
		default:
			writeErr(w, 405, "method not allowed")
		}
	})
	// 拖拽移动：把条目移到另一站点/账号分组（值/类型/备注不动）
	mux.HandleFunc("/api/secrets/move", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Full         string `json:"full"`
			Site         string `json:"site"`
			AccountLabel string `json:"account_label"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Full == "" {
			writeErr(w, 400, "full 不能为空")
			return
		}
		if err := svc.MoveDocItem("you(web)", req.Full, req.Site, req.AccountLabel); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// 行内编辑：只改条目名（保留历史，不新建条目）
	mux.HandleFunc("/api/secrets/rename", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Old string `json:"old"`
			New string `json:"new"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Old == "" || req.New == "" {
			writeErr(w, 400, "old/new 不能为空")
			return
		}
		if err := svc.RenameDocItem("you(web)", req.Old, req.New); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// 站点（分组）整体改名：old -> new，该站点所有账号一并改
	mux.HandleFunc("/api/sites/rename", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Old string `json:"old"`
			New string `json:"new"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Old == "" || req.New == "" {
			writeErr(w, 400, "old/new 不能为空")
			return
		}
		if err := svc.RenameSite("you(web)", req.Old, req.New); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// 条目手动排序：order 为当前视图 full 名顺序
	mux.HandleFunc("/api/secrets/order", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Order []string `json:"order"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Order == nil {
			writeErr(w, 400, "order 不能为空")
			return
		}
		if err := svc.SetManualOrder("you(web)", req.Order); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// 站点（分组）手动排序
	mux.HandleFunc("/api/sites/order", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Order []string `json:"order"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Order == nil {
			writeErr(w, 400, "order 不能为空")
			return
		}
		if err := svc.SetSiteOrder("you(web)", req.Order); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	// 行内编辑：只改备注，值不动
	mux.HandleFunc("/api/secrets/note", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Full string `json:"full"`
			Note string `json:"note"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Full == "" {
			writeErr(w, 400, "full 不能为空")
			return
		}
		if err := svc.SetDocItemNote("you(web)", req.Full, req.Note); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/secrets/", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/api/secrets/")
		switch r.Method {
		case "GET":
			// ?history=1 看版本列表（元信息）；默认返回当前值。
			if r.URL.Query().Get("history") == "1" {
				vers, err := svc.History(name)
				if err != nil {
					writeErr(w, 404, err.Error())
					return
				}
				out := make([]map[string]any, 0)
				for _, v := range vers {
					out = append(out, map[string]any{"version": v.Version, "action": v.Action, "created_at": v.CreatedAt})
				}
				writeJSON(w, out)
				return
			}
			v, err := svc.GetWithYou(name)
			if err != nil {
				writeErr(w, 404, err.Error())
				return
			}
			_ = svc.DB.Audit("you(web)", "get", name, crypto.NowUnix())
			writeJSON(w, map[string]any{"name": name, "value": v})
		case "POST":
			// 两种动作：回滚 {"rollback_to": N}；收藏切换 {"pin": true|false}
			var req struct {
				RollbackTo int   `json:"rollback_to"`
				Pin        *bool `json:"pin"`
			}
			if err := decodeJSON(r, &req); err != nil {
				writeErr(w, 400, "请求格式错误")
				return
			}
			if req.Pin != nil {
				if err := svc.SetDocPinned(name, *req.Pin); err != nil {
					writeErr(w, 500, err.Error())
					return
				}
				writeJSON(w, map[string]any{"ok": true, "pinned": *req.Pin})
				return
			}
			if req.RollbackTo <= 0 {
				writeErr(w, 400, "rollback_to 不能为空")
				return
			}
			newVer, err := svc.Rollback("you(web)", name, req.RollbackTo)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			writeJSON(w, map[string]any{"ok": true, "version": newVer})
		case "DELETE":
			if derr := svc.DeleteDocItem("you(web)", name); derr == nil {
				writeJSON(w, map[string]any{"ok": true})
				return
			}
			ok, err := svc.DB.DeleteSecret(name)
			if err != nil || !ok {
				writeErr(w, 404, "未找到")
				return
			}
			_ = svc.DB.Audit("you(web)", "delete", name, crypto.NowUnix())
			writeJSON(w, map[string]any{"ok": true})
		default:
			writeErr(w, 405, "method not allowed")
		}
	})

	// 审计日志：谁、何时、做了什么（读，需解锁）
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "GET" {
			writeErr(w, 405, "method not allowed")
			return
		}
		q := r.URL.Query()
		limit := 100
		if v := q.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
				limit = n
			}
		}
		offset := 0
		if v := q.Get("offset"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				offset = n
			}
		}
		entries, total, err := svc.DB.ListAuditFiltered(q.Get("actor"), q.Get("action"), q.Get("q"), limit, offset)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]any{"items": entries, "total": total, "max": svc.DB.AuditMax()})
	})

	// 供 AI 路径的 API（带 token 头）
	mux.HandleFunc("/api/ai/get", func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("Authorization")
		tok = strings.TrimPrefix(tok, "Bearer ")
		t, err := svc.AuthToken(tok)
		if err != nil {
			writeErr(w, 401, err.Error())
			return
		}
		name := r.URL.Query().Get("name")
		v, err := svc.GetWithSvc(name)
		if err != nil {
			writeErr(w, 404, err.Error())
			return
		}
		_ = svc.DB.Audit("token:"+t.Name, "get", name, crypto.NowUnix())
		writeJSON(w, map[string]any{"name": name, "value": v})
	})

	// 备份设置与操作（需解锁；下载走独立 GET 带文件名）
	mux.HandleFunc("/api/backup/settings", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		switch r.Method {
		case "GET":
			st, err := svc.GetBackupSettings()
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			writeJSON(w, st)
		case "POST":
			var req mykey.BackupSettings
			if err := decodeJSON(r, &req); err != nil {
				writeErr(w, 400, "请求格式错误")
				return
			}
			out, err := svc.SetBackupSettings(req)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			_ = svc.DB.Audit("you(web)", "backup.settings", fmt.Sprintf("enabled=%v interval=%dh keep=%d dir=%s", out.Enabled, out.IntervalHours, out.Keep, out.Dir), crypto.NowUnix())
			writeJSON(w, out)
		default:
			writeErr(w, 405, "method not allowed")
		}
	})
	mux.HandleFunc("/api/backup/list", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "GET" {
			writeErr(w, 405, "method not allowed")
			return
		}
		list, err := svc.ListBackups()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	})
	mux.HandleFunc("/api/backup/create", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		info, err := svc.CreateBackup("you(web)", "manual")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, info)
	})
	mux.HandleFunc("/api/backup/download", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		name := r.URL.Query().Get("name")
		if name == "" {
			writeErr(w, 400, "name 不能为空")
			return
		}
		b, _, err := svc.ReadBackup(name)
		if err != nil {
			writeErr(w, 404, "未找到备份")
			return
		}
		clean := filepath.Base(name)
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+strings.ReplaceAll(clean, "\"", "")+"\"")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/api/backup/delete", func(w http.ResponseWriter, r *http.Request) {
		if !svc.Unlocked() {
			writeErr(w, 401, "未解锁")
			return
		}
		if r.Method != "POST" {
			writeErr(w, 405, "method not allowed")
			return
		}
		var req struct {
			Name string `json:"name"`
		}
		if err := decodeJSON(r, &req); err != nil || req.Name == "" {
			writeErr(w, 400, "name 不能为空")
			return
		}
		if err := svc.DeleteBackup("you(web)", req.Name); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})

	fmt.Printf("🔐 mykey Web: http://%s  (Ctrl+C 停止)\n", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		fatal(err)
	}
}

// countGroup 统计某分组的条目数（片段渲染时显示计数徽标）。
func countGroup(secs []store.Secret, g string) int {
	n := 0
	for _, s := range secs {
		if s.Group == g {
			n++
		}
	}
	return n
}

// parsePaging 解析分页参数（page 从 1 起，per_page 默认 50，上限 500）。
func parsePaging(q url.Values) (page, perPage, offset int) {
	page = 1
	if v := q.Get("page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	perPage = 50
	if v := q.Get("per_page"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			perPage = n
		}
	}
	if perPage > 500 {
		perPage = 500
	}
	return page, perPage, (page - 1) * perPage
}

// groupCountsJSON 把分组计数编码为 JSON 文本（供前端建树；空组键保留）。
// 用标准 JSON 编码：前端 textContent 取出后可直接 JSON.parse（切勿再 html.EscapeString，
// 否则引号会变成 &#34; 导致解析失败）。
func groupCountsJSON(counts map[string]map[string]int) string {
	if counts == nil {
		counts = map[string]map[string]int{}
	}
	b, err := json.Marshal(counts)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// treeOrderJSON 输出站点手动排序（前端据此排序侧栏；空则回退字母序）
func treeOrderJSON(order []string) string {
	if len(order) == 0 {
		return "[]"
	}
	b, err := json.Marshal(order)
	if err != nil {
		return "[]"
	}
	return string(b)
}
