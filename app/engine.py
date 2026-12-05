"""NextShield local deterministic baseline. Regex detection is not complete PII detection."""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass, field
import re
import secrets
from typing import Iterable

@dataclass(frozen=True)
class Finding:
    start: int
    end: int
    kind: str
    priority: int

PATTERNS: tuple[tuple[str, str, int, int], ...] = (
    ('EMAIL', r'(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}(?!\w)', 100, 0),
    ('IBAN', r'(?<!\w)TR\s*\d{2}(?:[\s-]*\d){22}(?!\w)', 100, re.I),
    ('NATIONAL_ID', r'(?<!\d)[1-9]\d{10}(?!\d)', 95, 0),
    ('PHONE', r'(?<!\d)(?:\+90[\s.-]?|0090[\s.-]?|0)?5\d{2}[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?!\d)', 90, 0),
    ('PHONE', r'(?<!\w)\+\d{1,3}(?:[ .-]?\d){8,12}(?!\d)', 90, 0),
    ('DATE_OF_BIRTH', r'(?im)\b(?:doğum tarihi|date of birth|geburtsdatum)\s*[:=]\s*(\d{1,4}[./-]\d{1,2}[./-]\d{2,4})', 90, 0),
    ('IPV4', r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', 70, 0),
    ('CREDIT_CARD', r'(?<!\d)(?:\d[ -]?){13,19}(?!\d)', 65, 0),
    ('API_KEY', r'(?im)\b(?:api[_ -]?key|client[_ -]?secret|access[_ -]?token|password|parola|şifre)\s*[:=]\s*["\x27]?([^\s"\x27,;]{6,})', 95, 0),
    ('PERSON', r'(?im)^\s*(?:adı\s*soyadı|ad\s*soyad|full\s*name|name\s*and\s*surname|isim\s*soyisim)\s*[:=]\s*([^\r\n;]{3,100})', 85, 0),
    ('ADDRESS', r'(?im)^\s*(?:ikamet\s*adres[ıi]|açık\s*adres|address|ev\s*adresi)\s*[:=]\s*([^\r\n]{5,180})', 85, 0),
)

@dataclass
class MaskEngine:
    salt: str = field(default_factory=lambda: secrets.token_hex(6).upper())
    mapping: dict[str, str] = field(default_factory=dict)
    reverse: dict[str, str] = field(default_factory=dict)
    kinds: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def _find(text: str, manual_terms: Iterable[str]) -> list[Finding]:
        candidates: list[Finding] = []
        for kind, source, priority, flags in PATTERNS:
            for m in re.finditer(source, text, flags):
                a, b = m.span(1) if m.lastindex else m.span()
                while a < b and text[a].isspace():
                    a += 1
                while b > a and text[b - 1].isspace():
                    b -= 1
                if a < b:
                    candidates.append(Finding(a, b, kind, priority))
        for term in manual_terms:
            if not term or len(term) > 250 or len(term) < 2:
                continue
            for m in re.finditer(re.escape(term), text, re.I):
                candidates.append(Finding(m.start(), m.end(), 'CUSTOM', 200))
        # Mask the union of overlapping spans, never just one fragment.
        candidates.sort(key=lambda f: (f.start, f.end))
        selected: list[Finding] = []
        for c in candidates:
            if selected and c.start < selected[-1].end:
                prev = selected.pop()
                best = max((prev, c), key=lambda f: f.priority)
                selected.append(Finding(prev.start, max(prev.end, c.end), best.kind, best.priority))
            else:
                selected.append(c)
        return selected

    def mask(self, text: str, manual_terms: Iterable[str] = ()) -> tuple[str, dict[str, int]]:
        # No inbound placeholders: prevent chosen-token injection into a reused vault.
        if '[NS_PII_' in text:
            raise ValueError('reserved_placeholder_in_input')
        findings = self._find(text, manual_terms)
        values = {text[f.start:f.end] for f in findings}
        if len(self.mapping) + len(values - self.reverse.keys()) > 2000:
            raise ValueError('session_mapping_capacity')
        parts = []
        cursor = 0
        counts: Counter[str] = Counter()
        for f in findings:
            original = text[f.start:f.end]
            token = self.reverse.get(original)
            if token is None:
                token = f'[NS_PII_{self.salt}_{len(self.mapping)+1:04d}]'
                self.mapping[token] = original
                self.reverse[original] = token
                self.kinds[token] = f.kind
            parts.extend((text[cursor:f.start], token))
            cursor = f.end
            counts[f.kind] += 1
        parts.append(text[cursor:])
        return ''.join(parts), dict(counts)

    def restore(self, text: str) -> tuple[str, int, list[str]]:
        count = 0
        pattern = re.compile(r'\[NS_PII_[A-F0-9]{12}_[0-9]{4,}\]')
        unresolved = set()
        def sub(m: re.Match[str]) -> str:
            nonlocal count
            token = m.group()
            if token in self.mapping:
                count += 1
                return self.mapping[token]
            unresolved.add(token)
            return token
        return pattern.sub(sub, text), count, sorted(unresolved)

