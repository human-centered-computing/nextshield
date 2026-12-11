[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — dergehê nepenîtiyê yê herêmî (ceribandin)

**Rewş: prototîpa API û navrûya hat ceribandin; ji bo hilberîna rastîn NE amade ye.**

NextShield van tiştan pêşkêş dike:
1. Navrûyek gerokê ji bo veşartina beşên nivîsê, zêdekirina destan a peyvên hestiyar, kontrolkirina kopiyeke ewle û vegerandina tokenan ji bersiveke AI ya ku hatiye pêvekirin.
2. API-yeke pêbawer di navbera xizmetan de ji bo NextAI: berî şandina ji peydakirokerên derve **hemû daxwaza derçûyî** veşêre, nexşeya vegerandinê di RAM-a herêmî ya bi demê sînorkirî de biparêze û bersivan li herêmê vegerîne.

Sepana Angular [PII-Shield](https://github.com/human-centered-computing/pii-shield) çavkaniya fermî ya xerîdarê pêşketî ji bo OCR, DOCX/PDF/UDF û NER di gerokê de ye. Ev sepandin **ceribandineke nivîsê ya sînordar bi FastAPI ye**; ne kopî ye û ne cîgir e.

## Xebitandin
```bash
cp .env.example .env
# Edit .env with a random secret of at least 32 characters
docker network inspect nextlife-ingress >/dev/null 2>&1 || docker network create nextlife-ingress
docker compose up --build -d
# http://127.0.0.1:8188/
```
Tokêna xizmeta herêmî di navrûya prototîpê de bi kar bîne. Sepan wê di depoya gerokê de nahêle. **Di hilberîna rastîn de, tokêna hevpar a xizmetê qet nede gerokên asayî.** BFF-eke bi NextID/OIDC hatibe piştrastkirin û destûrên sînordar ên NextRole bi kar bîne.

## API ya xizmetê
Ji bo karên parastî tokêneke xizmeta pêbawer an tokêneke bikarhêner a NextID bi destûrên guncaw lazim e (entegrasyona NextLife li jêr bibîne).

- `POST /api/v1/encode` JSON `{"text":"Contact ada@example.com","manual_terms":["Ada Example"]}` → `masked_text,session_id,restore_key,counts,review_required,expires_in_seconds`.
- `POST /api/v1/decode` JSON `{"text":"Hello [NS_PII_…]","session_id":"…","restore_key":"…"}` → `text,restored_count,unresolved_tokens`.
- `DELETE /api/v1/sessions/{session_id}`, additionally `X-NextShield-Session-Key: <restore_key>`.
- Ji bo dubare bikaranîna danişînê `session_id` û `restore_key` di daxwaza veşartinê de bişîne. Nexşeya di bîrê de 15 deqîqeyan dimîne, tenê ji bo pêvajoyeke tenê ye û nayê kopîkirin.

Navên berê `/api/v1/mask` û `/api/v1/restore` hîn berdest in. Ji AI ya derve re tenê `masked_text` bişîne; ID-ya danişînê, kilît, daneyên eslî an hemû bersiva API qet neşîne. Di navrûyê de qutiyeke kontrolê ya eşkere û mînakeke çûn û vegerê heye.

Ceribandin: piştî `pip install -r requirements.txt httpx==0.28.1`, `python -m unittest discover -s tests -v` bixebitîne.

## Çûn û vegera API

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

## Sînorên ewlehiyê
Veşartina bi regex **hemû agahiyên kesane nabîne, anonîmkirina qanûnî nîne û nepenîtiyê garantî nake**. Navên di nivîsa xwezayî de, nasnameyên nerasterast, naveroka pirawayî û kategoriyên taybet dibe ku neyên dîtin. API her dem `review_required=true` vedigerîne; berî parvekirinê mirov divê nivîsa veşartî kontrol bike. Modûl modelên dûr bixweber بانг nake.

NextAI divê polîtîkaya heyî biparêze (ji bo CONFIDENTIAL, LOCAL pêwîst e; RESTRICTED tê redkirin) û dema çewtî çêbe şandinê rawestîne. Tokêna destpêkê ya hevpar tenê ji bo ceribandina li tora parastî û pêbawer e. [Modela metirsiyê](docs/THREAT-MODEL.md) û [nexşeya rê](https://github.com/human-centered-computing/nextroadmap/tree/main/NextShield) bibîne. Lîsans: AGPL-3.0-or-later.

## Entegrasyona NextLife: ceribandina herêmî

NextLife modûlê li `/nextshield` bi navrûya hevpar a çarzimanî dide. Daxwazên API ji gerokê bi tokêna gihîştinê ya RS256 ya NextID, bi armanca `nextshield-api`, `institution_id` ya sazkirî û rola tam a `nextshield.view` tên kirin. `NEXTSHIELD_ISSUER`, `NEXTSHIELD_JWKS_URL` û `NEXTSHIELD_INSTITUTION_ID` saz bike. Tokênên xizmetê tenê ji bo bangên pêbawer ên NextAI ne. Dubare bikaranîn, vegerandin û jêbirin bi xwediyê danişînê yê piştrastkirî ve girêdayî ne. Bikarhêner an xizmeteke din nikare danişîna bikarhênerekî vegerîne, her çend kilîta wê hebe. Tu razê xizmetê nagihîje geroka NextLife. Sazkirina diyarkirî li [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield) bibîne. Ceribandina naskirina nivîsê hîn temam nebûye; ev destûra hilberîna rastîn nîne.

Vekolîna têkiliya PII-Shield bû bingeh ji bo îtxalkirina pelên TXT/CSV/TSV/MD, veşartina destan a nivîsa hilbijartî, ferhenga taybet a tokenan tenê ji bo xwedî û herikîna sê gavî. Ev guherandin serbixwe hatin nivîsandin; kod an malzemeyên projeya eslî nehatin kopîkirin. [Guhertoya referansê](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF/DOCX/UDF/OCR û NER hîn di planê de ne. Navrû ferhengê ne dişîne modela derve û ne jî diparêze.

`GET /api/v1/sessions/{session_id}/dictionary` bi `X-NextShield-Session-Key` agahiyên eslî/token/cure tenê dide xwediyê NextID yê piştrastkirî; daxwazên bi tokêna xizmetê tên redkirin. Ferheng di bersiva encode ya NextAI ya pêbawer de tune ye.
