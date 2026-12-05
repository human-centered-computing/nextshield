# NextShield — Datenschutz-Gateway für NextLife
[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md)

**Status:** Funktionsfähiger Prototyp, nicht produktionsreif. Die Oberfläche maskiert Text und stellt Platzhalter einer KI-Antwort wieder her. NextAI kann die lokale API vor externen Modellaufrufen verwenden. Die Zuordnung verbleibt im internen Arbeitsspeicher und verfällt nach 15 Minuten.

Regelbasierte Erkennung garantiert keine vollständige Anonymisierung. Menschliche Prüfung ist nötig. Bestehende NextAI-Beschränkungen für CONFIDENTIAL und RESTRICTED bleiben verbindlich. Produktivzugriff erfordert NextID/OIDC und NextRole. Einrichtung, API und Sicherheit: [README](README.md). Referenz: [PII-Shield](https://github.com/human-centered-computing/pii-shield).


**API:** `POST /api/v1/encode` · `POST /api/v1/decode` · `DELETE /api/v1/sessions/{session_id}`.
