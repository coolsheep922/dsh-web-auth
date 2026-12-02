# dsh-web-auth

给 `dsh web` 加一个**用户名 + 密码**登录页，替换掉启动时打印 `?token=` 的浏览器鉴权。
登录成功后签发 HttpOnly 会话 Cookie，之后浏览器、`/api` 请求和 `/api/remote.mux`
WebSocket 升级都用同一个会话放行，全程不需要 token。

> 当前只针对 **dsh 0.2.2-rc.5** 这一代的 `@deepseek-ai/dsh-client-connection` 实现。
> 0.2.3 起官方把鉴权改成了 `connection.authentication` 插件注册表，本插件会检测到接缝不存在，
> **记录错误并保持原生 token 鉴权**，不会把任何人锁在门外。

## 它接在哪

rc.5 里所有鉴权判断都收敛在 `HostConnectionService.browserAuth` 这一个对象上：

| 调用点 | 走的方法 |
|---|---|
| `connection.admit()`（`/api`） | `browserAuth.isAuthenticated()` / `authenticateApi()` |
| `connection.admitConnection()`（WS 升级） | 内部就是 `admit()` |
| `connection.authorizeIndex()`（首页） | `browserAuth.authorizeIndex()` |
| `connection.authorizeConnect()`（`/connect`） | `browserAuth.authorizeConnect()` |
| `connection.authenticatedUrl()`（启动打印） | `browserAuth.authenticatedUrl()` |

插件在 `connection` 和 `webServer` 就绪后替换这个对象，Host/Origin 信任栅栏、Peer 模型、
RPC 注册表和 fetch handler 全部保持 dsh 原样；插件卸载时恢复原对象。

## 配置

`passwordHash` 用 Node 内置 scrypt 生成（无运行时依赖）：

```bash
node tools/hash-password.js
# 或非交互：
printf '%s' '你的密码' | node tools/hash-password.js --stdin
```

把输出的 `scrypt$...` 整行填进 profile 的 `~/.dsh/profiles/web/cordis.patch.yml`。

| 字段 | 默认 | 说明 |
|---|---|---|
| `username` | 必填 | 登录用户名 |
| `passwordHash` | 必填 | `scrypt$...`，用上面的工具生成 |
| `sessionDays` | `7` | 会话绝对有效期（天） |
| `cookieName` | `dsh_web_auth` | Cookie 名 |
| `maxFailures` | `5` | 同一 IP 连续失败多少次后锁定 |
| `lockMinutes` | `10` | 锁定时长（分钟） |
| `theme` | `auto` | 登录页配色：`auto` 跟随浏览器 `prefers-color-scheme`，或固定 `light` / `dark` |
| `trustedProxies` | `[]` | 允许代表客户端说话的代理地址（见下） |

会话签名密钥由两部分合成：`$DSH_HOME/dsh-web-auth/session-secret` 里随机生成的 32 字节
（首次启动自动创建，权限 `0600`）和 `passwordHash`。所以只泄漏配置文件也伪造不了 Cookie，
而**改密码仍然会踢掉所有会话**。想强制轮换会话，删掉这个文件重启即可。

登录页的文案跟随浏览器 `Accept-Language`（中文/英文），配色使用 dsh 官方
`design-platform.css` 里的 token 值（白底/`#151517` 深底、`#0f1115` 黑按钮/`#f9fafb` 白按钮、
`border-l4` 描边、12px 圆角），不加载任何客户端资源。

## 安装

### 方式 A：按 bundle 安装（需要 pnpm）

```bash
dsh plugin --profile web add link:$HOME/dsh-web-auth
```

安装后 bundle 自带的 patch 会插入 `dsh-web-auth` 这一行，再在
`~/.dsh/profiles/web/cordis.patch.yml` 追加**配置覆盖**（`config` 是整块替换，字段要写全）：

```yaml
- id: dsh-web-auth
  config:
    username: admin
    passwordHash: 'scrypt$16384$8$1$...$...'
    sessionDays: 7
```

### 方式 B：手工放置（没有 pnpm 时）

```bash
cp -r /path/to/dsh-web-auth ~/.dsh/profiles/web/node_modules/dsh-web-auth
```

然后在 `~/.dsh/profiles/web/cordis.patch.yml` **插入整行**（含配置）：

```yaml
- insert:
    - id: dsh-web-auth
      name: dsh-web-auth
      config:
        username: admin
        passwordHash: 'scrypt$16384$8$1$...$...'
        sessionDays: 7
```

> 同一个 profile 只用一种方式：方式 A 的 bundle patch 已经插入过这一行，
> 不要再写一条 `insert`，否则 row id 重复会加载失败。

首次启动会在 `$DSH_HOME/dsh-web-auth/` 下生成 `session-secret`（32 字节，`0600`）。
`$DSH_HOME` 必须可写，否则插件会记录错误并保持禁用（原生 token 登录仍然可用）。

### 重启与观察

```bash
sudo systemctl restart dsh
journalctl -u dsh -n 50 --no-pager
```

日志出现 `dsh-web-auth: password login active for user "admin"` 表示已接管。
如果出现 `... DISABLED ...` 或 `config.passwordHash is missing or malformed`，
说明配置没生效，此时原生 token 鉴权仍然可用（见下面的兜底）。

## 验证

下面的 `localhost:3080` 是占位地址，换成你自己的监听地址；HTTPS 自签证书时保留 `-k`。

```bash
# 未登录打开首页：303 到 /login
curl -k -s -o /dev/null -w '%{http_code} %{redirect_url}\n' https://localhost:3080/

# 登录页：200
curl -k -s -o /dev/null -w '%{http_code}\n' https://localhost:3080/login

# 错误密码：401
curl -k -s -o /dev/null -w '%{http_code}\n' -X POST \
  -d 'username=admin&password=wrong' https://localhost:3080/login

# 正确密码：303 + Set-Cookie
curl -k -s -i -X POST \
  -d 'username=admin&password=你的密码' https://localhost:3080/login | head -5

# 没有 Cookie 的 API：401（Host 必须是 --trusted-host 里的地址）
curl -k -s -o /dev/null -w '%{http_code}\n' https://localhost:3080/api/session/list

# 没有 Cookie 的 WebSocket：401
curl -k -s -i --http1.1 --max-time 5 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  https://localhost:3080/api/remote.mux | head -3
```

浏览器验证：打开 `https://localhost:3080/` → 登录页 → 登录 → 进入 Web UI；
刷新、重启 dsh 后应保持登录（密码不变时签名密钥不变）。

## 停用与兜底

- **停用插件**：在 `cordis.patch.yml` 里给这一行加 `disabled: true`，重启 dsh。
  原生 token 鉴权立即恢复，token URL 会重新打印在 journal 里。
- **删除**：方式 A 用 `dsh plugin --profile web remove dsh-web-auth`；方式 B 删目录并去掉 patch 行。
- 插件不改 dsh 源码，不写任何全局状态，所有注册都在 `ctx.effect` 里，卸载即回滚。

## 安全说明与边界

- 密码只以 scrypt 哈希存在 profile 的 patch 里；会话 Cookie 用 `HMAC(安装密钥, passwordHash)` 做签名，
  缺任一部分都伪造不出来，**改密码 = 所有旧会话立即失效**。
- Cookie：`HttpOnly`、`SameSite=Strict`、`Path=/`，HTTPS 监听时带 `Secure`；签名绑定 `Host`（含端口）。
- 登录失败按 IP 限速，默认 5 次锁 10 分钟（内存状态，重启清零）。
- **反向代理**：默认只认 `socket.remoteAddress`。前面加 Caddy/Nginx 后所有请求都会来自 `127.0.0.1`，
  限流会退化成全体共享 —— 必须配 `trustedProxies: ['127.0.0.1']`（或 `::1`），插件才会读
  `X-Forwarded-For` 的最右一项（代理自己追加的那个，左边的值客户端可以随便写）。
- **子路径部署**：表单 `action="login"`、登录/登出跳转都是相对地址（`./login`、`./`），
  所以挂在 `/tools/dsh/` 这类前缀下的代理能正常工作；代理需要在转发前剥掉前缀。
- `/connect` 与 API token 通道被**主动关闭**：外部 SDK/脚本客户端会收到 401。
  浏览器 Web UI 不使用它。
- 静态资源与 `/plugins/*` 客户端 bundle 仍和 dsh 原生一样是公开的；本插件保护的是
  首页、`/api` 和 WebSocket，不额外加密静态文件。
- 单用户，没有用户管理、2FA、Passkey、登出按钮（`GET /logout` 可清 Cookie）。
- 登录路由固定为 `/login`，但页面里的表单与跳转都用相对地址，可挂在路径前缀下（见上）。
- 依赖 rc.5 的 `connection.browserAuth` 内部形状；升级 dsh 后先看 journal 里是
  `active` 还是 `DISABLED`，不要假设升级后仍然生效。

## 测试

```bash
npm test
```

覆盖：scrypt 哈希往返、会话签名/篡改/过期/Host 绑定、Cookie 序列化、
替换与恢复、首页 303、登录成功/失败/锁定、`/logout`、API token 拒绝、无效配置不接管、
安装密钥与密码双重派生、`trustedProxies` 的 `X-Forwarded-For` 处理、相对跳转。
