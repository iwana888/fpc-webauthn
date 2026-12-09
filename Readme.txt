### 架构调整：必须实现 HTTP Framework Independent Core

本项目不是一个 WebAuthn HTTP Server，而是一个通用的 Free Pascal WebAuthn RP 核心库。

必须遵循以下设计原则：

1. 核心库不得依赖 mORMot2、fphttpserver、Horse、Brook 等任何 HTTP Server 框架。
2. 核心库不得直接处理 HTTP Request、HTTP Response、HTTP Header、HTTP Route。
3. 核心库不得直接依赖具体数据库。
4. 核心库只负责 WebAuthn 标准规定的参数生成、数据解析和安全验证。
5. 所有外部存储通过抽象接口实现。
6. HTTP Server 适配器作为独立模块开发，不得反向污染核心库。
7. 核心库必须能够在普通 FPC Console 程序中独立调用和测试。

### 存储抽象

定义 IWebAuthnStore 接口，负责：

- Challenge 保存
- Challenge 原子消费
- Credential 保存
- Credential 查询
- Credential 更新
- Credential 撤销

核心库只依赖接口，不知道底层使用 MySQL、SQLite、Redis 还是其他存储。

### 核心 API

核心库对外提供：

- GenerateRegistrationOptions
- VerifyRegistration
- GenerateAuthenticationOptions
- VerifyAuthentication

所有输入输出均采用明确的数据类型或 JSON 字符串，不允许依赖 HTTP Request 对象。

### HTTP 适配器

后续可以独立提供：

- mORMot2 Adapter
- fphttpserver Adapter
- Horse Adapter

每种适配器只负责接收 HTTP 请求、调用 WebAuthn Core、返回 HTTP JSON 响应。

### 交付验收

必须首先交付独立的 WebAuthn Core。

要求能够在不启动任何 HTTP Server 的情况下，通过 Console 测试程序完成：

1. 生成注册参数。
2. 验证注册数据。
3. 生成认证参数。
4. 验证认证数据。
5. 测试 Challenge 重放。
6. 测试错误 Origin。
7. 测试错误签名。

核心库通过测试后，再开发 HTTP Adapter 示例。

最终目标是形成一个可被任何 FPC HTTP Server 或业务程序复用的独立 WebAuthn 库。

# FPC WebAuthn 服务端核心库开发需求

## 一、项目目标

使用 Free Pascal（FPC）实现一个原生 WebAuthn Relying Party（RP）服务端验证库。

项目目标是实现一个独立、可复用的 Pascal 单元，不依赖 Go、Node.js 或商业 WebAuthn 组件。

后续需要集成到现有的 Lazarus + FPC + mORMot2 项目中。

第一版重点实现 WebAuthn Passkey 的注册、认证和凭证撤销，优先保证安全性、标准兼容性和代码可维护性。

## 二、技术要求

- 开发语言：Free Pascal
- 开发环境：Lazarus / FPC
- 目标平台：Windows、Linux
- 密码学：优先使用 OpenSSL
- JSON：优先考虑 mORMot2 的 JSON 处理能力，但核心库尽量降低对 mORMot2 的依赖
- CBOR：自行实现轻量级 CBOR 解码器
- 不依赖 Go、Node.js 或其他外部 WebAuthn 服务
- 核心代码必须能够独立编译和测试

## 三、第一版实现范围

### 1. 支持的认证方式

第一版只支持：

- WebAuthn Passkey
- ES256 算法
- P-256 曲线
- SHA-256
- Attestation Format：none
- User Verification：required

暂不实现：

- RSA
- EdDSA
- RS256
- TPM Attestation
- Android Key Attestation
- Apple Anonymous Attestation
- FIDO Metadata Service
- 复杂的 WebAuthn Extensions

注意：Attestation 为 none，不代表可以跳过注册数据验证。仍然必须完整验证 Challenge、Origin、RP ID、Authenticator Data 和 Credential Public Key。

### 2. 注册流程

实现以下功能：

1. 服务端生成 Registration Options。
2. 生成安全随机 Challenge。
3. 支持指定 RP ID、RP Name、User ID、User Name。
4. 设置 `attestation: none`。
5. 设置 `userVerification: required`。
6. 设置允许的算法为 ES256（-7）。
7. 浏览器调用 `navigator.credentials.create()`。
8. 前端将注册结果提交给后端。
9. 后端解析并验证注册结果。
10. 验证成功后提取 Credential ID 和公钥。
11. 将 Credential 信息返回给业务层，由业务层持久化。

注册验证必须包括：

- 验证 Challenge 是否匹配。
- 验证 Challenge 是否过期。
- 验证 Challenge 是否已经使用。
- 验证 Origin 是否属于配置的可信 Origin。
- 验证 RP ID Hash。
- 验证 UP（User Present）标志。
- 验证 UV（User Verified）标志。
- 验证 Attested Credential Data。
- 解析 Credential ID。
- 解析 COSE 公钥。
- 验证公钥类型、算法和曲线。
- 确保注册数据结构完整、合法。

### 3. 认证流程

实现以下功能：

1. 服务端生成 Authentication Options。
2. 生成随机 Challenge。
3. 根据用户信息查询允许使用的 Credential ID。
4. 支持指定 RP ID。
5. 设置 `userVerification: required`。
6. 浏览器调用 `navigator.credentials.get()`。
7. 前端将认证结果提交给后端。
8. 后端验证认证结果。
9. 验证成功后返回 Credential ID 和认证信息。

认证验证必须包括：

- Challenge 匹配。
- Challenge 未过期。
- Challenge 未使用。
- Origin 验证。
- RP ID Hash 验证。
- UP 标志验证。
- UV 标志验证。
- Credential ID 验证。
- 用户与 Credential 的绑定关系验证。
- ECDSA ES256 签名验证。
- Sign Count 检查和更新。

签名验证的数据必须严格按照 WebAuthn 标准：

`AuthenticatorData || SHA256(ClientDataJSON)`

注意：

WebAuthn ECDSA 签名通常使用 IEEE P1363 格式（r || s），而 OpenSSL 的部分接口使用 ASN.1 DER 格式，需要实现格式转换，不能直接假设两者相同。

### 4. Credential 管理

提供以下能力：

- 注册 Credential。
- 查询用户 Credential。
- 删除或撤销 Credential。
- 根据 Credential ID 查找公钥。
- 更新 Sign Count。
- 查询 Credential 的创建时间和最后使用时间。

Credential 至少需要保存：

- Credential ID
- User ID
- COSE Public Key 或转换后的公钥
- Algorithm
- Sign Count
- AAGUID
- Created At
- Last Used At
- Status（Active / Revoked）

第一版不需要实现数据库访问层，数据持久化交由业务层负责。

## 四、核心模块设计

建议拆分成以下 Pascal 单元：

### U_WebAuthn.pas

核心入口。

负责：

- Registration Options 生成
- Authentication Options 生成
- 注册验证
- 认证验证
- Credential 数据结构定义

### U_WebAuthn_Cbor.pas

CBOR 解码模块。

负责：

- CBOR 基础数据类型解析
- Map / Array 解析
- Integer / ByteString / TextString 解析
- 嵌套数据结构解析
- 输入长度和嵌套深度限制
- 非法 CBOR 数据检测

第一版只实现 WebAuthn 必需的 CBOR 数据类型，不需要实现完整 CBOR 标准。

### U_WebAuthn_Cose.pas

COSE 公钥解析模块。

第一版只支持：

- kty = 2（EC2）
- alg = -7（ES256）
- crv = 1（P-256）
- x
- y

解析后提取 EC 公钥坐标。

### U_WebAuthn_AuthData.pas

Authenticator Data 解析模块。

负责解析：

- rpIdHash
- flags
- signCount
- AAGUID
- credentialIdLength
- credentialId
- credentialPublicKey

注意 flags 中的 UP、UV、AT、ED 等标志位必须正确处理。

### U_WebAuthn_Crypto.pas

密码学基础模块。

负责：

- SHA-256
- ECDSA P-256 验签
- 安全随机数生成
- Base64URL 编码和解码
- P1363 与 ASN.1 DER 签名格式转换
- 常量时间比较（适用于 Challenge 等敏感数据比较）

### U_WebAuthn_Challenge.pas

Challenge 生命周期管理。

负责：

- Challenge 生成
- Challenge 保存
- Challenge 过期检查
- Challenge 一次性消费
- Challenge 与用户、操作类型绑定

Challenge 必须具备一次性消费能力，并且消费操作必须是原子的，防止并发重放。

第一版可以提供接口，由业务层实现存储和原子消费。

## 五、建议 API

设计一个简洁的核心类：

```pascal
type
  TWebAuthnConfig = record
    RPId: RawUtf8;
    RPName: RawUtf8;
    AllowedOrigins: array of RawUtf8;
    ChallengeTimeout: Integer;
    RequireUserVerification: Boolean;
  end;

  TWebAuthnCredential = record
    CredentialId: TBytes;
    UserId: RawUtf8;
    PublicKey: TBytes;
    Algorithm: Integer;
    SignCount: Cardinal;
    AAGUID: TBytes;
    CreatedAt: TDateTime;
    LastUsedAt: TDateTime;
    Revoked: Boolean;
  end;

  TWebAuthn = class
  public
    function GenerateRegistrationOptions(
      const UserId, UserName: RawUtf8): RawUtf8;

    function VerifyRegistration(
      const ResponseJson: RawUtf8;
      out Credential: TWebAuthnCredential): Boolean;

    function GenerateAuthenticationOptions(
      const UserId: RawUtf8): RawUtf8;

    function VerifyAuthentication(
      const ResponseJson: RawUtf8;
      const Credential: TWebAuthnCredential): Boolean;
  end;
```

以上是接口设计参考。Codex 应根据实际安全验证流程补充必要的 Challenge 上下文、验证结果、错误信息和存储回调接口，不得为了简化 API 而省略安全检查。

不要把 Challenge 状态只保存在客户端传回的数据中。

## 六、数据结构和安全要求

必须遵循以下原则：

1. Challenge 使用操作系统安全随机数生成器。
2. Challenge 至少 32 字节随机数据。
3. Challenge 必须绑定具体用户和操作类型。
4. Challenge 有效期建议 5 分钟。
5. Challenge 只能使用一次。
6. Origin 必须精确匹配可信 Origin，不能使用简单字符串包含判断。
7. RP ID 必须与部署配置一致。
8. 不允许客户端自行指定待验证的公钥。
9. Credential ID 必须与服务端保存的 Credential 对应。
10. 已撤销 Credential 不允许认证。
11. 注册和认证失败时返回明确错误，不得静默放行。
12. 对 CBOR、JSON、Base64URL 输入设置长度限制。
13. 对解析深度和数组长度设置限制，防止恶意输入导致内存耗尽。
14. 所有解析过程必须检查边界，避免越界访问。
15. Sign Count 需要按照 WebAuthn 规范处理，不能简单地认为所有认证器都会递增计数器。
16. 不记录私钥或任何不存在于服务端的认证器私钥数据。
17. 不采集或保存用户指纹、人脸等生物识别数据。

注意：Sign Count 为 0 的情况是允许的；当认证器不提供有效计数器时，不应错误地拒绝所有认证。

## 七、测试要求

必须提供独立测试程序和测试数据。

### 1. 基础测试

- Base64URL 编解码
- SHA-256
- CBOR 解码
- COSE 公钥解析
- P1363 / DER 签名转换
- ECDSA 签名验证

### 2. 注册测试

- 正常注册
- Challenge 错误
- Challenge 过期
- Challenge 重复使用
- Origin 错误
- RP ID 错误
- UV 缺失
- UP 缺失
- 非法 CBOR
- 非法 Credential Public Key
- 不支持的算法

### 3. 认证测试

- 正常认证
- 签名错误
- Credential ID 不匹配
- Challenge 错误
- Origin 错误
- RP ID 错误
- UV 缺失
- UP 缺失
- Credential 已撤销
- Challenge 重放
- Sign Count 异常

### 4. 浏览器兼容测试

使用真实浏览器完成端到端测试：

- Windows Edge / Chrome + Windows Hello
- Android Chrome
- iPhone Safari

至少保证 Windows 和 Android 注册、认证通过。

测试时使用 HTTPS。localhost 可作为浏览器安全上下文的本地开发例外。

## 八、项目交付

Codex 最终需要交付：

1. 完整 Pascal 源码。
2. 所有模块的接口和实现。
3. 独立测试程序。
4. 单元测试。
5. 测试数据和测试说明。
6. 编译说明。
7. WebAuthn 注册和认证流程说明。
8. 与浏览器 JavaScript 对接的 API 示例。
9. 错误码定义。
10. 安全检查清单。

要求代码能够在 Lazarus / FPC 环境下实际编译运行，不能只提供伪代码或接口声明。

## 九、开发顺序

请分阶段开发，不要一次性生成全部代码。

第一阶段：实现 Base64URL、CBOR、SHA-256、ECDSA 基础模块，并提供测试。

第二阶段：实现 COSE 公钥解析和 AuthenticatorData 解析。

第三阶段：实现注册验证。

第四阶段：实现认证验证。

第五阶段：实现 Challenge 管理、Credential 撤销和安全测试。

第六阶段：使用真实浏览器完成端到端测试。

每个阶段完成后，先编译、运行测试，再进入下一阶段。

如果遇到标准理解不确定的地方，优先查阅 W3C WebAuthn 标准，不允许凭猜测实现。

## 十、特别要求

本项目的核心目标是安全、标准兼容和可集成，而不是单纯让 Demo 显示注册成功。

请特别关注以下容易出错的地方：

- CBOR 的嵌套解析和边界检查。
- COSE 公钥格式。
- AuthenticatorData 的字节偏移。
- ClientDataJSON 的原始字节参与 SHA-256，不能先解析再重新序列化。
- ECDSA 签名格式转换。
- Challenge 一次性消费的并发安全。
- Origin 和 RP ID 的严格校验。
- 注册验证与认证验证的完整性。

任何安全验证步骤都不能因为 Demo 能够运行而省略。