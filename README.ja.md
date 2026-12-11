[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — ローカルプライバシーゲートウェイ（試験版）

**状態：API と UI の試作版をテスト済み。本番環境には未対応です。**

NextShield は次の機能を備えます。
1. ブラウザーでテキストをマスクし、機微な語句を手動で追加し、安全にコピーできる内容を確認し、貼り付けた AI 応答のトークンを復元します。
2. NextAI 向けの信頼されたサービス間 API。外部プロバイダーに送る前に**送信プロンプト全体**をマスクし、復元用の対応表を期限付きのローカルメモリーに保管し、応答をローカルで復元します。

既存の Angular アプリ [PII-Shield](https://github.com/human-centered-computing/pii-shield) は OCR、DOCX/PDF/UDF、ブラウザー内 NER に対応する高機能クライアントの正式な参照先です。この実装は**機能を限定した FastAPI のテキスト試験版**であり、複製でも代替でもありません。

## 実行
```bash
cp .env.example .env
# Edit .env with a random secret of at least 32 characters
docker network inspect nextlife-ingress >/dev/null 2>&1 || docker network create nextlife-ingress
docker compose up --build -d
# http://127.0.0.1:8188/
```
試作画面ではローカルサービスのトークンを使用します。アプリケーションはこれをブラウザーのストレージに保存しません。**本番環境で共有サービストークンを一般のブラウザーに渡さないでください。** NextID/OIDC で認証する BFF と権限範囲を限定した NextRole を使います。

## サービス API
保護された操作には、信頼されたサービストークンか、適切な権限範囲を持つ NextID ユーザートークンが必要です（下記の NextLife 連携を参照）。

- `POST /api/v1/encode` JSON `{"text":"Contact ada@example.com","manual_terms":["Ada Example"]}` → `masked_text,session_id,restore_key,counts,review_required,expires_in_seconds`.
- `POST /api/v1/decode` JSON `{"text":"Hello [NS_PII_…]","session_id":"…","restore_key":"…"}` → `text,restored_count,unresolved_tokens`.
- `DELETE /api/v1/sessions/{session_id}`, additionally `X-NextShield-Session-Key: <restore_key>`.
- マスク要求に `session_id` と `restore_key` を指定するとセッションを再利用できます。メモリー内の対応表の有効期間は15分で、単一ワーカーに限られ、複製されません。

従来の別名 `/api/v1/mask` と `/api/v1/restore` も利用できます。外部 AI に渡すのは `masked_text` のみです。セッション ID、鍵、元データ、API 応答全体は送らないでください。UI には明示的な確認用チェックボックスと往復処理の例があります。

テスト：`pip install -r requirements.txt httpx==0.28.1` の後に `python -m unittest discover -s tests -v` を実行します。

## API の往復例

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

## セキュリティ上の限界
正規表現によるマスクは、**個人情報の完全な検出、法的な匿名化、機密性の保証ではありません**。文章中の人名、間接的な識別子、マルチモーダルな内容、特別な分類のデータを見落とす場合があります。API は常に `review_required=true` を返します。共有前に人がマスク済みテキストを確認してください。このモジュールはリモートモデルを自動で呼び出しません。

NextAI は現行ポリシー（CONFIDENTIAL は LOCAL が必須、RESTRICTED は拒否）を維持し、異常時は送信を拒否します。最初の共有トークンは、保護された信頼済みネットワーク内の試験用途に限ります。[脅威モデル](docs/THREAT-MODEL.md) と[ロードマップ](https://github.com/human-centered-computing/nextroadmap/tree/main/NextShield) を参照してください。ライセンス：AGPL-3.0-or-later。

## NextLife 連携：ローカル試験版

NextLife は共通シェルと4言語の UI を通じ、`/nextshield` で本モジュールを提供します。ブラウザーからの API 要求には NextID の RS256 アクセストークンを使い、対象者 `nextshield-api`、設定済みの `institution_id`、正確な `nextshield.view` ロールが必要です。`NEXTSHIELD_ISSUER`、`NEXTSHIELD_JWKS_URL`、`NEXTSHIELD_INSTITUTION_ID` を設定します。サービストークンは信頼された NextAI 呼び出しに限ります。セッションの再利用、復元、削除は認証された所有者に紐づきます。別のユーザーやサービスは復元用の資格情報を持っていても復元できません。NextLife のブラウザーにはサービスの秘密情報を渡しません。[NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield) の固定されたデプロイ設定を参照してください。本機能は未完成のテキスト検出試験版で、本番利用の承認を意味しません。

PII-Shield の操作を検討し、テキストファイルの読み込み（TXT/CSV/TSV/MD）、選択したテキストの手動マスク、所有者だけの非公開トークン辞書、3段階の流れに反映しました。実装は独自に記述し、上流のコードやアセットはコピーしていません。[参考にしたリビジョン](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709)。PDF/DOCX/UDF/OCR と NER は今後の予定です。この UI は辞書を保存せず、外部モデルにも送りません。

`GET /api/v1/sessions/{session_id}/dictionary` に `X-NextShield-Session-Key` を付けると、認証済み NextID 所有者だけが原文・トークン・種類の項目を取得できます。サービストークンによる要求は拒否されます。信頼された NextAI 向け encode 応答には辞書を含めません。
