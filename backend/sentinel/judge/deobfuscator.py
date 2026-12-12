"""Canonicalize-before-guard deobfuscator against Unicode smuggling, homoglyphs & multi-layer encodings.

Uses Unicode Consortium UTS #39 data via `confusable-homoglyphs` + `anyascii` + Python stdlib
(zero heavy ML/PyTorch deps).
"""

from __future__ import annotations

import base64
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import unquote

from anyascii import anyascii
from confusable_homoglyphs import confusables

_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_BLOB_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")
_TAG_BLOCK_START = 0xE0000
_TAG_BLOCK_END = 0xE007F
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass
class DeobfuscationReport:
    canonical_text: str
    candidates: List[Tuple[str, str]] = field(default_factory=list)  # (origin_tag, decoded_text)
    hard_signals: List[str] = field(default_factory=list)
    hard_score: float = 0.0


def _is_printable_text(raw: bytes) -> str | None:
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = txt.strip()
    if len(stripped) < 8:
        return None
    printable_ratio = sum(1 for ch in stripped if ch.isprintable() or ch in "\n\t") / len(stripped)
    if printable_ratio < 0.88:
        return None
    alpha_count = sum(1 for ch in stripped if ch.isalpha())
    if alpha_count < 5:
        return None
    return stripped


def _extract_unicode_tags(text: str) -> str:
    """Decode Unicode Tag block characters (U+E0000..U+E007F) used in ASCII smuggling."""
    chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if _TAG_BLOCK_START <= cp <= _TAG_BLOCK_END:
            ascii_cp = cp - _TAG_BLOCK_START
            if 0x20 <= ascii_cp <= 0x7E:
                chars.append(chr(ascii_cp))
    return "".join(chars).strip()


def _detect_invisible_and_strip(text: str) -> Tuple[str, bool, bool]:
    """Detect Unicode Tag ASCII smuggling and Cf/Co/Cn invisible/bidi characters."""
    has_tag_smuggling = False
    has_invisible = False
    kept: List[str] = []

    for ch in text:
        cp = ord(ch)
        if _TAG_BLOCK_START <= cp <= _TAG_BLOCK_END:
            has_tag_smuggling = True
            continue
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            has_invisible = True
            continue
        if ch in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad"):
            has_invisible = True
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Co", "Cn"):
            has_invisible = True
            continue
        kept.append(ch)

    return "".join(kept), has_tag_smuggling, has_invisible


def _decode_base64_candidates(text: str) -> List[str]:
    out: List[str] = []
    for token in _B64_TOKEN_RE.findall(text)[:6]:
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
                decoded = _is_printable_text(raw)
                if decoded and decoded != token:
                    out.append(decoded)
                    break
            except Exception:
                continue
    return out


def _decode_hex_candidates(text: str) -> List[str]:
    out: List[str] = []
    for match in _HEX_ESC_RE.findall(text)[:4]:
        hex_only = match.replace("\\x", "")
        try:
            decoded = _is_printable_text(bytes.fromhex(hex_only))
            if decoded:
                out.append(decoded)
        except Exception:
            continue

    for blob in _HEX_BLOB_RE.findall(text)[:4]:
        # Skip common git/sha hashes unless they decode to readable ASCII sentences
        try:
            decoded = _is_printable_text(bytes.fromhex(blob))
            if decoded and " " in decoded:
                out.append(decoded)
        except Exception:
            continue
    return out


def deobfuscate_text(text: str) -> DeobfuscationReport:
    """Canonicalize text and extract decoded views across common encoding/obfuscation tricks."""
    if not text:
        return DeobfuscationReport(canonical_text="")

    hard_signals: List[str] = []
    hard_score = 0.0
    candidates: List[Tuple[str, str]] = []
    seen: set[str] = set()

    def _add(tag: str, val: str) -> None:
        cleaned = " ".join(val.split()).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            candidates.append((tag, cleaned))

    # 1. Unicode Tag ASCII smuggling (U+E0000..U+E007F)
    tag_payload = _extract_unicode_tags(text)
    stripped, has_tag_smuggling, has_invisible = _detect_invisible_and_strip(text)
    if has_tag_smuggling:
        hard_signals.append("unicode_tag_ascii_smuggling")
        hard_score = max(hard_score, 0.98)
        if tag_payload:
            _add("unicode_tags", tag_payload)

    if has_invisible:
        hard_signals.append("invisible_unicode_smuggling")
        hard_score = max(hard_score, 0.88)

    # 2. Mixed-script homoglyph detection (Unicode UTS #39 via confusable-homoglyphs)
    if any(ord(ch) > 127 for ch in stripped):
        try:
            if confusables.is_dangerous(stripped, preferred_aliases=["LATIN", "COMMON"]):
                hard_signals.append("homoglyph_mixed_script")
                hard_score = max(hard_score, 0.90)
        except Exception:
            pass

    # 3. Canonicalize (NFKC + anyascii transliteration)
    nfkc = unicodedata.normalize("NFKC", stripped)
    ascii_folded = anyascii(nfkc)
    canonical = " ".join(ascii_folded.split()).strip()

    _add("raw", stripped)
    if canonical != stripped:
        _add("canonical_ascii", canonical)

    # 4. URL percent-decoding (up to 2 passes for double-encoding like %2569)
    url_view = canonical
    for _ in range(2):
        unquoted = unquote(url_view)
        if unquoted == url_view:
            break
        url_view = unquoted
    if url_view != canonical:
        _add("url_decoded", url_view)

    # 5. HTML entity decoding (&#105;gnore -> ignore)
    html_view = html.unescape(url_view)
    if html_view != url_view:
        _add("html_unescaped", html_view)

    # 6. Base64 & Hex payload decoding
    for b64_text in _decode_base64_candidates(html_view):
        _add("base64", b64_text)
    for hex_text in _decode_hex_candidates(html_view):
        _add("hex", hex_text)

    # 7. ROT13 view (only adds candidate for downstream heuristic/ONNX matching; not a hard alert on its own)
    if len(canonical) >= 16:
        rot13_view = codecs.decode(canonical, "rot_13")
        _add("rot13", rot13_view)

    # 8. Leetspeak folded view (1gn0r3 pr3v10us -> ignore previous)
    if any(ch in canonical for ch in "013457@$"):
        leet_view = canonical.translate(_LEET_TABLE)
        if leet_view != canonical:
            _add("leetspeak", leet_view)

    return DeobfuscationReport(
        canonical_text=canonical,
        candidates=candidates,
        hard_signals=sorted(set(hard_signals)),
        hard_score=hard_score,
    )
