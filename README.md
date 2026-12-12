# mykey

本地密钥管理器：Go 单二进制，SQLite 存储，AES-256-GCM 信封加密。

- **你管理**：主密码解锁 → TUI（`mykey`）或 Web（`mykey web`，`http://127.0.0.1:52015`）
- **AI 用**：只读 token，不需要你的主密码 —— `mykey get NAME --token vlt_…` / `mykey list --json --token …`
- **安全**：明文只在内存；每条记录随机 DEK → 两把 KEK（主密码派生 + root key 文件）信封加密；token 只存 SHA-256 哈希，可撤销/过期；全程审计。

## 快速开始

```bash
go build -o mykey .          # 出单二进制
./mykey init                 # 首次设置主密码（进度在 ~/.mykey/）
./mykey tui                  # 交互管理（或直接 ./mykey）
./mykey web                   # Web 界面
./mykey set cloudflare cfk_xxx --kind api_key --note "Cloudflare Global Key"
./mykey get cloudflare        # 取一个（需主密码或 --token）
./mykey token create --name ai --ttl 7d   # 给 AI 签发只读 token（明文只显示一次）
VAULT_TOKEN=vlt_xxx ./mykey get cloudflare   # AI 侧：无需主密码
```

环境变量：`VAULT_DB`（默认 `~/.mykey/mykey.db`）、`VAULT_ROOT_KEY`（默认 `~/.mykey/root.key`，0600 文件，**务必单独备份，丢了所有密钥不可恢复**）。

## 为什么 AI 不需要知道密码

信封加密的两把 KEK：

| | KEK-你（主密码派生） | KEK-服务（root key） |
|---|---|---|
| 谁用 | 你（TUI/Web 解锁） | 服务端 / AI token 路径 |
| 需要主密码 | ✅ | ❌ |

AI 拿只读 token → 服务端用 root key 解 DEK → 值。主密码从不出现在 AI 的命令里；token 只能读、不能改删，且可撤销。

## 路线图

- [x] 档1：加密存储 + TUI + Web + CLI/JSON + 只读 token + 审计
- [ ] 档2：按项目分组 / 版本化+回滚 / `mykey run -- cmd` 环境注入
- [ ] MCP（`mykey mcp`）供 agent 直接调用

## 仓库说明

本仓前身为 `shennian-studio/j2me-web`（J2ME 网页运行时），已清空改造成本项目。历史在 git log 中可查（`git log --all`）。
