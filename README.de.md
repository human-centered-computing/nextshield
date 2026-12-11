[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — Datenschutz-Gateway für NextLife

**Status:** Funktionsfähiger Prototyp, nicht produktionsreif. Die Oberfläche maskiert Text und stellt Platzhalter einer KI-Antwort wieder her. NextAI kann die lokale API vor externen Modellaufrufen verwenden. Die Zuordnung verbleibt im internen Arbeitsspeicher und verfällt nach 15 Minuten.

Regelbasierte Erkennung garantiert keine vollständige Anonymisierung. Menschliche Prüfung ist nötig. Bestehende NextAI-Beschränkungen für CONFIDENTIAL und RESTRICTED bleiben verbindlich. Produktivzugriff erfordert NextID/OIDC und NextRole. Einrichtung, API und Sicherheit: [README](README.md). Referenz: [PII-Shield](https://github.com/human-centered-computing/pii-shield).


**API:** `POST /api/v1/encode` · `POST /api/v1/decode` · `DELETE /api/v1/sessions/{session_id}`.

## NextLife-Integration — lokaler Pilot

Das Modul ist unter `/nextshield` in der gemeinsamen NextLife-Oberfläche in vier Sprachen verfügbar. Browseranfragen benötigen ein RS256-NextID-Zugriffstoken mit Zielgruppe `nextshield-api`, konfigurierter `institution_id` und Rolle `nextshield.view`. Konfigurieren Sie `NEXTSHIELD_ISSUER`, `NEXTSHIELD_JWKS_URL` und `NEXTSHIELD_INSTITUTION_ID`. Das gemeinsame Dienstgeheimnis bleibt ausschließlich bei vertrauenswürdigen NextAI-Aufrufen. Sitzungen sind an ihren authentifizierten Eigentümer gebunden; andere Benutzer oder Dienste können sie auch mit den Sitzungsschlüsseln nicht wiederherstellen. Kein Dienstgeheimnis gelangt in den Browser. [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield). Die Texterkennung bleibt unvollständig; keine Produktionsfreigabe.

Die PII-Shield-Prüfung führte zu TXT/CSV/TSV/MD-Import, manueller Maskierung ausgewählter Texte, einem privaten benutzergebundenen Verzeichnis und dem dreistufigen Ablauf. Unabhängig implementiert, ohne Code- oder Assetkopien. [Referenz](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF/DOCX/UDF/OCR und NER sind geplant. Das Verzeichnis wird nicht an externe Modelle gesendet oder von dieser Oberfläche dauerhaft gespeichert.
