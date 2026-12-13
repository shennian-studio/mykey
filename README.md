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
- [x] 档2：按项目分组 / 版本化+回滚 / 分页搜索（`mykey run -- cmd` 环境注入未做）
- [ ] MCP（`mykey mcp`）供 agent 直接调用

## 仓库说明

本仓前身为 `shennian-studio/j2me-web`（J2ME 网页运行时），已清空改造成本项目。历史在 git log 中可查（`git log --all`）。


## CLI 参考（已实测）

所有命令均支持 `VAULT_DB` / `VAULT_ROOT_KEY` 环境变量改路径。`NAME` 统一用**清单全名**：
名称含分组时写完整 `分组/名称`（分组可多级末段即名称，如 `cloudflare/prod/api-key`），
只给纯名称只找未分组条目，不做模糊匹配。

| 命令 | 说明 | 需要 |
|---|---|---|
| `mykey init` | 首次设置主密码（输两次确认） | — |
| `mykey set NAME VALUE [--group G] [--kind K] [--note N]` | 新增/更新；NAME 也可直接写 `G/NAME` | 主密码 |
| `mykey get NAME [--json]` | 取值；`--json` 输出 `{"name","value"}` | 主密码或只读 token |
| `mykey list [--json]` | 列全部元信息（明文）；`--json` 输出数组 | 不解锁即可（带 token 记审计） |
| `mykey del NAME` / `delete` | 删除（连历史版本） | 主密码 |
| `mykey history NAME` | 看版本列表（新→旧，动作+时间） | 主密码 |
| `mykey rollback NAME --to N` | 回滚到 N，生成新版本 | 主密码 |
| `mykey token create --name X --ttl 7d` | 签发只读 token（TTL 如 `30m`/`1h`/`7d`，省略为永久；明文仅一次） | 主密码 |
| `mykey token list [--json]` | 列 token（状态/过期，不含明文） | — |
| `mykey token revoke ID` | 吊销 token | 主密码 |
| `mykey audit` | 审计日志（谁/何时/对哪个键做了何事） | — |
| `mykey web` | Web 界面 http://127.0.0.1:52015 | 主密码（界面解锁） |
| `mykey tui` | 终端交互界面 | 主密码 |

> 注意：`token` 的**写路径没有给 AI**——`set/del/token create/revoke` 都要求主密码，
> AI 拿 token 去写会在密码提示失败（无密码环境直接退出），不会误写。

### 给 agent 的取数法（无需 MCP，先用这一套）

```bash
# 1) 先列清单（不需要密码，能看到全名与版本）
mykey list --json --token "$VAULT_TOKEN"

# 2) 按全名精确取单个值
mykey get "cloudflare/prod/api-key" --token "$VAULT_TOKEN"

# 3) 程序里解析 JSON 更稳
mykey get "cloudflare/prod/api-key" --token "$VAULT_TOKEN" --json \
  | python3 -c "import json,sys; print(json.load(sys.stdin)['value'])"
```

规则：

- 名字必须用 `--json` 列表里返回的 `full_name`，不要猜（分组多级时少一段就 not found）。
- 退出码：0 成功；1 业务失败（未找到/密码错/token 无效）；2 用法错误。
- 值含秘密，输出别回显给用户、别写日志；用完即丢。

### MCP 接入（给支持 MCP 的 agent）

mykey 当前二进制暂未内置 MCP server。已能做的接入只有上面那套 CLI/HTTP。
给 agent 配 MCP 时直接套一层壳即可（工具参数固定三项）：

- `get_secret{name}` → 调用 `--token` 的 `mykey get <name> --json`，只回 `value`
- `list_secrets{}` → 调用 `mykey list --json --token …`
- 写工具**不要提供**；改删签名一律不暴露

若要做常驻 `mykey mcp`，最小面就是只读两口 + header/token 鉴权 + 审计，
不要为了“方便”加写口——只读正是它的安全设计。


### MCP：`mykey mcp`（stdio 只读）

二进制内置极小 MCP（JSON-RPC over stdio），工具面只有两口：

- `list_secrets{}` — 列元信息（不含值）
- `get_secret{name}` — 按全名取值（只读）

```bash
mykey token create --name agent --ttl 30d   # 拿到 vlt_… 后保存好
mykey mcp --token vlt_…                     # 或 VAULT_TOKEN / MYKEY_TOKEN 环境变量
```

agent 侧配 MCP 时 command=`mykey`、args=`["mcp","--token","vlt_…"]` 即可；
连上后先 `initialize` → `tools/list` → `tools/call`。
每次调用都会重验 token（吊销立刻失效），读写都进审计（actor=`token:<名>`）。
无 token 启动只适合本机自用；对外请务必带 token。

### 备份

- 设置页（`04 设置`）或 CLI：`mykey backup on|off|set --hours 24 --keep 10 [--dir DIR] [--no-root]`
- 手动：`mykey backup create`；列表：`mykey backup list`
- 恢复：`mykey backup restore <包.zip>`（覆盖当前库，旧库留 `.pre-restore`，后重启 Web 解锁验证）
- 包内含库 + root.key（可关），自动备份在解锁使用时顺带触发（Web 列表动作处）

