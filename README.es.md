[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — pasarela local de privacidad (piloto)

**Estado: prototipo de API e interfaz probado, NO apto para producción.**

NextShield ofrece:
1. Una interfaz de navegador para enmascarar texto, añadir manualmente términos sensibles, inspeccionar una versión que se pueda copiar con seguridad y restaurar los tokens de una respuesta de IA pegada.
2. Una API de confianza entre servicios para NextAI: enmascara **toda la solicitud saliente** antes de enviarla a proveedores externos, guarda las correspondencias en memoria local con caducidad y restaura las respuestas localmente.

La aplicación Angular [PII-Shield](https://github.com/human-centered-computing/pii-shield) es la referencia oficial del cliente avanzado para OCR, DOCX/PDF/UDF y NER en el navegador. Esta implementación es un **piloto limitado de texto con FastAPI**, no una copia ni un sustituto.

## Ejecución
```bash
cp .env.example .env
# Edit .env with a random secret of at least 32 characters
docker network inspect nextlife-ingress >/dev/null 2>&1 || docker network create nextlife-ingress
docker compose up --build -d
# http://127.0.0.1:8188/
```
Usa el token local del servicio en la interfaz del prototipo. La aplicación no lo guarda en el navegador. **Nunca expongas el token compartido del servicio a navegadores ordinarios en producción.** Despliega en su lugar un BFF autenticado con NextID/OIDC y permisos de alcance limitado de NextRole.

## API del servicio
Las operaciones protegidas requieren un token de servicio de confianza o un token de usuario NextID con el alcance correspondiente (consulta la integración con NextLife).

- `POST /api/v1/encode` JSON `{"text":"Contact ada@example.com","manual_terms":["Ada Example"]}` → `masked_text,session_id,restore_key,counts,review_required,expires_in_seconds`.
- `POST /api/v1/decode` JSON `{"text":"Hello [NS_PII_…]","session_id":"…","restore_key":"…"}` → `text,restored_count,unresolved_tokens`.
- `DELETE /api/v1/sessions/{session_id}`, additionally `X-NextShield-Session-Key: <restore_key>`.
- Reutiliza una sesión pasando `session_id` y `restore_key` en la solicitud de enmascaramiento. La correspondencia en memoria caduca en 15 minutos, se limita a un proceso y no se replica.

Siguen disponibles los alias `/api/v1/mask` y `/api/v1/restore`. Envía a la IA externa solo `masked_text`, nunca el ID de sesión, la clave, los datos originales ni la respuesta completa. La interfaz incluye una casilla explícita de revisión y un ejemplo de ida y vuelta.

Pruebas: ejecuta `python -m unittest discover -s tests -v` después de `pip install -r requirements.txt httpx==0.28.1`.

## Ejemplo de ida y vuelta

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

## Límites de seguridad
El enmascaramiento con expresiones regulares **no detecta todos los datos personales, no equivale a anonimización jurídica y no garantiza la confidencialidad**. Puede omitir nombres en prosa, identificadores indirectos, contenido multimodal y categorías especiales. La API siempre devuelve `review_required=true`: una persona debe verificar el texto antes de compartirlo. El módulo no llama automáticamente a modelos remotos.

NextAI debe conservar su política actual (CONFIDENTIAL requiere LOCAL; RESTRICTED se deniega) y bloquear la salida ante fallos. El token inicial compartido solo se destina al piloto en una red protegida y de confianza. Véanse el [modelo de amenazas](docs/THREAT-MODEL.md) y la [hoja de ruta](https://github.com/human-centered-computing/nextroadmap/tree/main/NextShield). Licencia: AGPL-3.0-or-later.

## Integración con NextLife: piloto local

NextLife publica el módulo en `/nextshield` mediante su interfaz común en cuatro idiomas. El navegador usa un token de acceso RS256 de NextID, con audiencia `nextshield-api`, el `institution_id` configurado y exactamente el rol `nextshield.view`. Configura `NEXTSHIELD_ISSUER`, `NEXTSHIELD_JWKS_URL` y `NEXTSHIELD_INSTITUTION_ID`. Los tokens de servicio se reservan para llamadas de confianza de NextAI. La reutilización, la restauración y la eliminación de sesiones quedan ligadas al titular autenticado: otro usuario o servicio no puede restaurar una sesión de usuario ni siquiera con su clave. El navegador NextLife no recibe secretos del servicio. Consulta el despliegue fijado en [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield). La detección de texto del piloto sigue incompleta y esto no implica aprobación para producción.

La revisión de PII-Shield orientó la importación de TXT/CSV/TSV/MD, el enmascaramiento manual de texto seleccionado, el diccionario privado de tokens y el flujo de tres pasos. Las adaptaciones se escribieron de forma independiente y no copiaron código ni recursos. [Revisión de referencia](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF/DOCX/UDF/OCR y NER siguen previstos. La interfaz no guarda el diccionario ni lo envía a modelos externos.

`GET /api/v1/sessions/{session_id}/dictionary` con `X-NextShield-Session-Key` devuelve entradas original/token/tipo solo al titular autenticado de NextID. Se deniegan los tokens de servicio. La respuesta de codificación de confianza de NextAI no contiene el diccionario.
