[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — 本地隐私网关（试点）

**状态：已测试的 API 和界面原型，不适合生产环境。**

NextShield 提供：
1. 浏览器界面，用于遮蔽文本、手动添加敏感词、检查可安全复制的版本，以及从粘贴的 AI 回复中恢复令牌对应的内容。
2. 供 NextAI 使用的可信服务间 API：在发往外部提供商之前遮蔽**完整的外发提示**，将恢复映射保存于有过期时间的本地内存，并在本地恢复回复。

现有的 Angular 应用 [PII-Shield](https://github.com/human-centered-computing/pii-shield) 是 OCR、DOCX/PDF/UDF 和浏览器端 NER 等完整客户端功能的权威参考。此实现只是**功能有限的 FastAPI 文本试点**，不是副本或替代品。

## 运行
```bash
cp .env.example .env
# Edit .env with a random secret of at least 32 characters
docker network inspect nextlife-ingress >/dev/null 2>&1 || docker network create nextlife-ingress
docker compose up --build -d
# http://127.0.0.1:8188/
```
在原型界面中使用本地服务令牌。应用不会将其保存在浏览器存储中。**生产环境中切勿向普通浏览器提供共享服务令牌。** 应部署由 NextID/OIDC 认证的 BFF，并配置范围受限的 NextRole 权限。

## 服务 API
受保护的 API 操作需要可信服务令牌或带相应权限范围的 NextID 用户令牌（见下文的 NextLife 集成）。

- `POST /api/v1/encode` JSON `{"text":"Contact ada@example.com","manual_terms":["Ada Example"]}` → `masked_text,session_id,restore_key,counts,review_required,expires_in_seconds`.
- `POST /api/v1/decode` JSON `{"text":"Hello [NS_PII_…]","session_id":"…","restore_key":"…"}` → `text,restored_count,unresolved_tokens`.
- `DELETE /api/v1/sessions/{session_id}`, additionally `X-NextShield-Session-Key: <restore_key>`.
- 在遮蔽请求中提供 `session_id` 和 `restore_key` 可重用会话。内存映射 15 分钟后过期，仅限一个工作进程，不做复制。

旧别名 `/api/v1/mask` 和 `/api/v1/restore` 仍可使用。只向外部 AI 发送 `masked_text`，不得发送会话 ID、密钥、原始数据或完整 API 响应。界面包含明确的复核复选框和往返示例。

测试：执行 `pip install -r requirements.txt httpx==0.28.1` 后运行 `python -m unittest discover -s tests -v`。

## API 往返示例

```sh
# Set NEXTSHIELD_SERVICE_TOKEN locally; never commit or send it to the external AI.
curl -sS http://127.0.0.1:8188/api/v1/encode \
  -H "Authorization: Bearer $NEXTSHIELD_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"Contact example@example.invalid","manual_terms":[]}'
# Send only masked_text to the AI. Keep session_id and restore_key locally.
# Replace the three example values below with the encoded response and credentials.
curl -sS http://127.0.0.1:8188/api/v1/decode \
  -H "Authorization: Bearer $NEXTSHIELD_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"<AI response>","session_id":"<session_id>","restore_key":"<restore_key>"}'
```

## 安全边界
正则表达式遮蔽**不是完整的个人身份信息检测，不等同于法律意义上的匿名化，也不保证保密性**。自然文本中的姓名、间接标识符、多模态内容和特殊类别数据均可能遗漏。API 始终返回 `review_required=true`；分享前必须人工验证遮蔽结果。此模块不会自动调用远程模型。

NextAI 应保留现行策略（CONFIDENTIAL 仅允许 LOCAL；拒绝 RESTRICTED），且出站处理异常时必须拒绝发送。初始共享服务令牌仅限于受保护的可信网络试点。参见[威胁模型](docs/THREAT-MODEL.md)和[路线图](https://github.com/human-centered-computing/nextroadmap/tree/main/NextShield)。许可：AGPL-3.0-or-later。

## NextLife 集成：本地试点

NextLife 通过共享外壳和四语言界面在 `/nextshield` 提供此模块。浏览器 API 请求使用 NextID 签发的 RS256 访问令牌，其受众为 `nextshield-api`，带配置的 `institution_id` 和确切的 `nextshield.view` 角色。配置 `NEXTSHIELD_ISSUER`、`NEXTSHIELD_JWKS_URL` 和 `NEXTSHIELD_INSTITUTION_ID`。服务令牌仅供可信 NextAI 调用使用。会话重用、恢复和删除均绑定经认证的会话所有者；即使持有恢复凭据，其他用户或服务也无法恢复用户会话。NextLife 浏览器不会收到服务密钥。参见 [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield) 中固定的部署配置。这仍是功能有限的文本检测试点，不表示已获准用于生产。

对 PII-Shield 交互的审查为文本文件导入（TXT/CSV/TSV/MD）、选中文本的手动遮蔽、仅所有者可访问的私有令牌字典以及三步工作流提供了参考。这些改编均独立实现，未复制上游代码或资源。[参考版本](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709)。PDF/DOCX/UDF/OCR 和 NER 仍在规划中。界面不会保存字典或将其发送给外部模型。

`GET /api/v1/sessions/{session_id}/dictionary` 携带 `X-NextShield-Session-Key` 时，只向经过 NextID 认证的所有者返回原文、令牌、类型字段；拒绝使用服务令牌的请求。可信 NextAI 的编码响应不包含字典。
