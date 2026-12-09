# WebAuthn 手机身份认证最小 Demo 需求文档

**项目名称：** Hotel Guest WebAuthn Demo  
**项目目标：** 验证酒店客人通过手机浏览器，使用 WebAuthn 完成设备注册和身份验证，实现无须安装 App 的手机身份认证。

## 一、项目背景

酒店希望提供 Guest Web 手机开门能力，客人不需要下载或安装 App，通过酒店提供的网页即可使用手机进行身份认证。

本 Demo 暂时不接入酒店 PMS、tcservice 和 ZigBee 门锁，只验证 WebAuthn 核心技术的可行性。

重点测试：

1. iPhone Safari 是否支持 WebAuthn 注册和认证。
2. Android Chrome 是否支持 WebAuthn 注册和认证。
3. 是否能够调用手机系统认证器，例如 Face ID、Touch ID、指纹或设备 PIN。
4. 服务端能否保存公钥，并使用公钥验证手机返回的签名。
5. 每次认证是否使用一次性 Challenge，防止重放攻击。
6. 用户关闭网页、重新打开浏览器后，是否仍然可以使用已经注册的凭证。

**核心原则：不开发原生 App，全部通过 HTTPS 网页完成。**

## 二、技术方案

采用标准 WebAuthn（Web Authentication）技术。

建议技术栈：

- 前端：HTML + CSS + JavaScript。
- 后端：Node.js + TypeScript。
- WebAuthn 库：`@simplewebauthn/server` 和 `@simplewebauthn/browser`。
- 数据库：SQLite。
- HTTP 服务：Express。
- 前端适配：响应式页面，支持手机和桌面浏览器。

不要自行实现 WebAuthn 底层密码学算法，使用成熟的 WebAuthn 库完成注册和签名验证。

## 三、整体架构

```text
                  iPhone Safari
                       |
                  Android Chrome
                       |
                       v
                Guest Web 页面
                       |
                WebAuthn API
                       |
             手机系统安全认证器
             Face ID / Touch ID
             Fingerprint / PIN
                       |
                       v
                 HTTPS Backend
                       |
                 WebAuthn Server
                       |
              Challenge 生成与验证
                       |
              Credential 公钥管理
                       |
                       v
                    SQLite
```

注意：

1. 私钥由手机平台认证器管理。
2. 私钥不上传服务器。
3. 服务端只保存 Credential ID、公钥及相关认证信息。
4. 服务端通过公钥验证手机返回的签名。
5. 不采集、不保存、不上传用户人脸和指纹数据。

## 四、功能需求

### 4.1 首页

制作一个简洁的手机适配页面。

页面标题：

Hotel WebAuthn Demo

显示以下信息：

- 当前浏览器和设备信息（仅用于测试展示）。
- 是否支持 WebAuthn。
- 当前注册状态。
- 当前 Credential ID（可以只展示部分字符）。
- 当前认证状态。

提供三个主要按钮：

1. Register Device（注册设备）
2. Authenticate（身份验证）
3. Revoke Device（撤销设备）

同时显示操作日志，方便调试。

### 4.2 设备注册

用户第一次访问网页时，点击 Register Device。

注册流程：

**第一步：请求注册参数**

前端调用：

`POST /api/webauthn/register/options`

服务端：

1. 创建测试用户 ID。
2. 生成随机 Challenge。
3. 将 Challenge 保存到服务端。
4. 设置 Challenge 有效期，例如 120 秒。
5. 返回 WebAuthn 注册参数。

**第二步：调用手机认证器**

前端使用：

`navigator.credentials.create()`

建议注册参数：

- RP Name：Hotel Guest Demo
- RP ID：当前测试域名
- User Verification：required
- Authenticator Attachment：platform
- Resident Key：discouraged
- Attestation：none
- Public Key Algorithm：ES256（-7）

其中 platform 表示优先使用手机或电脑内置的平台认证器，而不是外接 USB 安全密钥。

用户根据手机系统提示完成认证。

iPhone 可能调用 Face ID 或设备密码；Android 可能调用指纹、人脸或设备 PIN，具体取决于设备支持情况。

**第三步：服务端验证注册结果**

前端调用：

`POST /api/webauthn/register/verify`

服务端验证：

- Challenge 是否正确。
- Challenge 是否过期。
- Challenge 是否已经使用。
- Origin 是否匹配。
- RP ID Hash 是否匹配。
- 是否满足 User Presence。
- 是否满足 User Verification。
- 注册凭证及公钥是否合法。

验证成功后，将以下信息保存到 SQLite：

- user_id
- credential_id
- public_key
- counter
- transports
- created_at
- status

注册成功后，前端显示：

Registration Successful

### 4.3 手机身份认证

用户点击 Authenticate。

认证流程：

**第一步：获取认证 Challenge**

前端调用：

`POST /api/webauthn/authenticate/options`

服务端：

1. 生成新的随机 Challenge。
2. 设置有效期，例如 120 秒。
3. 绑定当前用户和认证用途。
4. 返回认证参数。

认证参数要求：

- User Verification：required
- Timeout：60000 ms
- RP ID：当前测试域名
- Allow Credentials：当前用户已注册的 Credential ID。

**第二步：调用手机认证器**

前端使用：

`navigator.credentials.get()`

手机系统弹出认证界面。

用户完成 Face ID、指纹或设备 PIN 验证。

**第三步：服务端验证签名**

前端调用：

`POST /api/webauthn/authenticate/verify`

服务端根据数据库中保存的公钥验证认证结果。

必须检查：

- Challenge 是否匹配。
- Challenge 是否过期。
- Challenge 是否已使用。
- Origin 是否正确。
- RP ID Hash 是否正确。
- User Presence 是否满足。
- User Verification 是否满足。
- Credential ID 是否属于当前用户。
- 签名是否正确。

注意：Authenticator Sign Count 在部分平台可能一直为 0，不能简单要求每次都必须递增，否则可能误拒绝合法设备。

验证成功后，页面显示：

Authentication Successful

同时显示认证时间、Credential ID 和认证结果。

### 4.4 撤销设备

点击 Revoke Device。

服务端将当前 Credential 标记为 REVOKED。

之后即使手机仍然保留原来的认证凭证，也不能通过本 Demo 的服务端认证。

注意：撤销的是服务器端授权，不一定会删除手机系统中的 Passkey。

### 4.5 操作日志

页面实时显示：

- 注册开始。
- 手机认证器调用成功。
- 用户验证成功。
- 注册成功。
- Challenge 创建。
- 签名验证成功。
- 签名验证失败。
- Credential 撤销。
- Challenge 过期。
- 重放请求被拒绝。

不要在日志中输出私钥、完整敏感认证数据或可用于重放的有效 Challenge。

## 五、数据库设计

创建两张表。

### 5.1 users

| 字段 | 类型 | 说明 |
|---|---|---|
| id | TEXT | 用户 ID |
| username | TEXT | 测试用户名 |
| created_at | DATETIME | 创建时间 |

### 5.2 credentials

| 字段 | 类型 | 说明 |
|---|---|---|
| id | INTEGER | 主键 |
| user_id | TEXT | 用户 ID |
| credential_id | TEXT | WebAuthn Credential ID |
| public_key | BLOB/TEXT | 公钥 |
| counter | INTEGER | Sign Count |
| transports | TEXT | 认证器传输信息 |
| status | TEXT | ACTIVE / REVOKED |
| created_at | DATETIME | 注册时间 |
| revoked_at | DATETIME | 撤销时间 |

另外，需要一张服务端 Challenge 临时表或等效的安全存储结构：

- challenge_id
- challenge
- user_id
- purpose
- expires_at
- used_at

Challenge 必须由服务端生成，短期有效，使用后一次性消费。消费操作必须具备原子性，防止并发重放。

## 六、API 接口

| 接口 | 方法 | 功能 |
|---|---|---|
| `/api/webauthn/register/options` | POST | 获取注册参数 |
| `/api/webauthn/register/verify` | POST | 验证注册结果 |
| `/api/webauthn/authenticate/options` | POST | 获取认证参数 |
| `/api/webauthn/authenticate/verify` | POST | 验证认证签名 |
| `/api/webauthn/credentials` | GET | 查询注册凭证 |
| `/api/webauthn/revoke` | POST | 撤销凭证 |
| `/api/health` | GET | 服务健康检查 |

Demo 可以使用自动创建的测试用户，但注册和认证必须绑定同一个服务端用户身份，不能只根据客户端传入的 Credential ID 信任用户身份。

## 七、HTTPS 和域名要求

WebAuthn 必须在 Secure Context 中运行。

测试环境建议：

- 使用一个真实测试域名。
- 配置 HTTPS 证书。
- RP ID 设置为测试域名，例如 `demo.example.com`。
- Origin 必须与实际网页 Origin 完全匹配。

本机开发可以使用 localhost 的浏览器安全上下文例外，但手机通过局域网 IP 访问普通 HTTP 地址不能作为正式测试环境。

注意：RP ID 和 Origin 必须正确配置，不能随意混用不同域名或端口。

## 八、测试计划

至少准备：

1. 一台支持 Face ID 的 iPhone。
2. 一台支持指纹或其他生物识别的 Android 手机。
3. iPhone Safari。
4. Android Chrome。
5. 一台桌面 Chrome 或 Edge，作为辅助测试设备。

测试用例：

| 编号 | 测试项目 | 预期结果 |
|---|---|---|
| T01 | iPhone Safari 注册 | 成功 |
| T02 | iPhone Face ID 认证 | 成功 |
| T03 | Android Chrome 注册 | 成功 |
| T04 | Android 指纹认证 | 成功 |
| T05 | 注册后关闭网页再打开 | 可以重新使用凭证 |
| T06 | 错误 Challenge | 拒绝 |
| T07 | 过期 Challenge | 拒绝 |
| T08 | 重复使用 Challenge | 拒绝 |
| T09 | 撤销 Credential 后认证 | 拒绝 |
| T10 | 使用其他用户的 Credential | 拒绝 |
| T11 | 修改 Origin | 拒绝 |
| T12 | 不满足 User Verification | 拒绝 |

特别测试：iPhone 和 Android 在关闭浏览器、重新打开浏览器之后，是否还能正常使用之前注册的 Credential。

## 九、重要安全要求

1. 不能把私钥上传服务器。
2. 不能使用 LocalStorage 保存私钥。
3. 不自行生成或管理 WebAuthn 私钥。
4. 每次认证都使用服务端新生成的 Challenge。
5. Challenge 必须一次性使用。
6. 必须设置 `userVerification: required`。
7. 服务端必须验证签名，不能相信前端返回的认证成功标志。
8. 服务端必须检查 Origin 和 RP ID。
9. 注册凭证必须绑定用户身份。
10. 撤销凭证后，服务端必须立即拒绝该凭证。
11. 对注册、认证接口增加基本的请求频率限制。
12. 认证失败时不能泄露公钥、凭证或内部验证细节。

## 十、交付要求

Buddy 需要交付：

1. 完整前端源码。
2. 完整后端源码。
3. SQLite 数据库初始化脚本。
4. package.json 和依赖配置。
5. README.md。
6. HTTPS 测试部署说明。
7. API 接口说明。
8. iPhone Safari 和 Android Chrome 测试结果。

项目应当可以通过简单命令启动，并提供清晰的运行步骤。

建议项目目录：

```text
hotel-webauthn-demo/
├── frontend/
│   ├── index.html
│   ├── css/
│   └── js/
├── backend/
│   ├── src/
│   │   ├── routes/
│   │   ├── services/
│   │   ├── database/
│   │   └── server.ts
│   └── package.json
├── data/
├── README.md
└── .env.example
```

## 十一、第一阶段验收标准

最重要的不是页面有多漂亮，而是以下流程必须真正跑通：

**iPhone Safari：**

打开 HTTPS 网页 → 注册 WebAuthn → 手机调用 Face ID → 服务端保存公钥 → 关闭网页 → 重新打开 → 点击认证 → Face ID 验证 → 服务端公钥验签成功。

**Android Chrome：**

打开 HTTPS 网页 → 注册 WebAuthn → 调用手机认证器 → 服务端保存公钥 → 重新打开网页 → 再次认证 → 服务端公钥验签成功。

如果这两个流程都跑通，就证明我们可以在不开发原生 App 的情况下，利用 WebAuthn 为酒店 Guest Web 建立手机设备身份认证机制。

**注意：这是技术验证 Demo，不是可直接上线的生产系统。** 后续接入酒店业务时，还需要加入 Guest Session、Reservation 权限、设备撤销、退房处理和开门审计。