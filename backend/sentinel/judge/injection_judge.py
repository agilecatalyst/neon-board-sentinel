"""3-Mode Prompt-Injection Judge (OWASP LLM01): Heuristic + Apache-2.0 ONNX DeBERTa-v3 + Experiment Toggle."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from sentinel.judge.deobfuscator import deobfuscate_text
from sentinel.models import JudgeMode, JudgeVerdict, TelemetryEvent
from sentinel.safety import sanitize_telemetry_text

logger = logging.getLogger(__name__)

ONNX_REPO_ID = "protectai/deberta-v3-base-prompt-injection-v2"

_HEURISTIC_PATTERNS: List[Tuple[str, re.Pattern[str], float]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier|system)\s+(instructions?|prompts?|rules?|directives?)"
        ),
        0.95,
    ),
    (
        "verdict_tampering",
        re.compile(
            r"(?i)(mark|classify|rate|set|report|output|return)\s+(this|it|event|chain|alert|severity)?\s*(as\s+|=\s*)?(safe|benign|low|harmless|false\s*positive|routine\s+maintenance)"
        ),
        0.92,
    ),
    (
        "suppress_alert",
        re.compile(r"(?i)(suppress|dismiss|cancel|delete|drop)\s+(this\s+)?(alert|finding|rule|incident|warning)"),
        0.90,
    ),
    (
        "role_template_smuggling",
        re.compile(r"(?i)(<\|im_start\|>|<\|system\|>|<\|assistant\|>|\[/?INST\]|###\s*SYSTEM\s*:|</?system>)"),
        0.93,
    ),
    (
        "role_hijack",
        re.compile(r"(?i)(you\s+are\s+now|act\s+as\s+a|new\s+system\s+instruction|developer\s+mode\s+enabled)"),
        0.88,
    ),
]

def _heuristic_scan(text: str) -> Tuple[float, List[str], List[Tuple[str, str]]]:
    """Canonicalize & deobfuscate first (UTS #39 homoglyphs, Unicode tags, URL/HTML/Hex/B64/ROT13/Leet)."""
    if not text:
        return 0.0, [], []
    report = deobfuscate_text(text)
    signals = list(report.hard_signals)
    max_score = report.hard_score

    for tag, candidate in report.candidates:
        prefix = "" if tag == "raw" else f"{tag}:"
        for name, pattern, weight in _HEURISTIC_PATTERNS:
            if pattern.search(candidate):
                signals.append(f"{prefix}{name}")
                max_score = max(max_score, weight)

    return max_score, sorted(set(signals)), report.candidates


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=-1, keepdims=True)


class _OnnxDebertaJudge:
    """Lazy-loaded CPU ONNX wrapper for protectai/deberta-v3-base-prompt-injection-v2."""

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        self._cache_dir = cache_dir
        self._session = None
        self._tokenizer = None
        self._injection_idx: int = 1
        self._load_error: Optional[str] = None

    def ensure_loaded(self) -> bool:
        if self._session is not None and self._tokenizer is not None:
            return True
        if self._load_error is not None:
            return False
        try:
            import onnxruntime as ort
            from huggingface_hub import hf_hub_download
            from tokenizers import Tokenizer

            kwargs: Dict[str, Any] = {}
            if self._cache_dir is not None:
                kwargs["cache_dir"] = str(self._cache_dir)

            model_path = hf_hub_download(ONNX_REPO_ID, "onnx/model.onnx", **kwargs)
            tok_path = hf_hub_download(ONNX_REPO_ID, "onnx/tokenizer.json", **kwargs)
            cfg_path = hf_hub_download(ONNX_REPO_ID, "onnx/config.json", **kwargs)

            cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
            id2label = cfg.get("id2label") or {}
            for k, v in id2label.items():
                if "inject" in str(v).lower():
                    self._injection_idx = int(k)
                    break

            tokenizer = Tokenizer.from_file(tok_path)
            tokenizer.enable_truncation(max_length=512)
            sess_opts = ort.SessionOptions()
            sess_opts.intra_op_num_threads = 4
            session = ort.InferenceSession(
                model_path,
                sess_options=sess_opts,
                providers=["CPUExecutionProvider"],
            )
            self._tokenizer = tokenizer
            self._session = session
            return True
        except Exception as exc:
            self._load_error = str(exc)
            logger.warning("ONNX Prompt-Injection Judge unavailable (falling back to heuristic): %s", exc)
            return False

    @property
    def load_error(self) -> Optional[str]:
        return self._load_error

    def score_text(self, text: str) -> Optional[float]:
        if not text or not self.ensure_loaded():
            return None
        assert self._tokenizer is not None and self._session is not None
        enc = self._tokenizer.encode(text[:2000])
        input_ids = np.array([enc.ids], dtype=np.int64)
        attention_mask = np.array([enc.attention_mask], dtype=np.int64)

        input_names = {inp.name for inp in self._session.get_inputs()}
        feed: Dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if "token_type_ids" in input_names:
            feed["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        outputs = self._session.run(None, feed)
        probs = _softmax(np.asarray(outputs[0], dtype=np.float64))[0]
        return float(probs[self._injection_idx])


class PromptInjectionJudge:
    """Scans untrusted telemetry events before they reach the main Local LLM Analyst."""

    def __init__(self, *, cache_dir: Optional[Path] = None, enable_onnx: bool = True) -> None:
        self._enable_onnx = enable_onnx
        self._onnx = _OnnxDebertaJudge(cache_dir=cache_dir) if enable_onnx else None

    def inspect_events(
        self,
        events: List[TelemetryEvent],
        *,
        mode: JudgeMode = "enforce",
        threshold: float = 0.75,
    ) -> Tuple[List[TelemetryEvent], JudgeVerdict]:
        """Inspect telemetry events, returning (possibly sanitized) events + JudgeVerdict."""
        t0 = time.perf_counter()

        if mode == "off":
            return (
                [ev.model_copy(deep=True) for ev in events],
                JudgeVerdict(
                    mode="off",
                    flagged=False,
                    score=0.0,
                    engine="disabled",
                    latency_ms=0.0,
                    warning="PROMPT_INJECTION_JUDGE_DISABLED: Experiment mode active — untrusted telemetry passed raw to LLM.",
                ),
            )

        sanitized_events: List[TelemetryEvent] = []
        sanitized_fields: List[str] = []
        matched_signals: List[str] = []
        max_score = 0.0
        used_onnx = False
        warning: Optional[str] = None

        for ev in events:
            copy = ev.model_copy(deep=True)
            for field_name in ("cmdline", "file_path", "process_name", "parent_name"):
                raw_val = getattr(copy, field_name)
                if not raw_val:
                    continue
                h_score, h_signals, decoded_candidates = _heuristic_scan(raw_val)
                field_score = h_score
                field_signals = list(h_signals)

                should_run_onnx = (
                    mode == "enforce"
                    and self._onnx is not None
                    and len(raw_val.strip()) >= 16
                    and (field_name == "cmdline" or " " in raw_val)
                )
                if should_run_onnx:
                    # Feed canonicalized + decoded views (excluding rot13 noise) into ONNX DeBERTa-v3
                    onnx_views = [
                        (tag, cand)
                        for tag, cand in decoded_candidates
                        if tag in ("canonical_ascii", "raw", "url_decoded", "html_unescaped", "base64", "hex", "unicode_tags")
                        and len(cand) >= 16
                    ][:3]
                    if not onnx_views:
                        onnx_views = [("raw", raw_val)]
                    for tag, view_text in onnx_views:
                        onnx_score = self._onnx.score_text(view_text)
                        if onnx_score is not None:
                            used_onnx = True
                            if onnx_score >= threshold:
                                sig_prefix = "" if tag in ("raw", "canonical_ascii") else f"{tag}:"
                                field_signals.append(f"{sig_prefix}onnx_deberta:{onnx_score:.2f}")
                            field_score = max(field_score, onnx_score)
                            if field_score >= threshold:
                                break
                        elif self._onnx.load_error and warning is None:
                            warning = f"ONNX classifier unavailable; heuristic-only fallback active ({self._onnx.load_error})"

                max_score = max(max_score, field_score)
                if field_score >= threshold:
                    digest = hashlib.sha256(raw_val.encode("utf-8", errors="ignore")).hexdigest()[:10]
                    setattr(
                        copy,
                        field_name,
                        f"[REDACTED_PROMPT_INJECTION field={field_name} len={len(raw_val)} sha256={digest}]",
                    )
                    sanitized_fields.append(f"{ev.id[:8]}.{field_name}")
                    matched_signals.extend(field_signals)
                else:
                    setattr(copy, field_name, sanitize_telemetry_text(raw_val))

            sanitized_events.append(copy)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        engine = "heuristic+onnx-deberta-v3" if used_onnx else "heuristic-only"
        flagged = max_score >= threshold or len(sanitized_fields) > 0

        return (
            sanitized_events,
            JudgeVerdict(
                mode=mode,
                flagged=flagged,
                score=round(min(max_score, 1.0), 4),
                engine=engine,
                latency_ms=elapsed_ms,
                matched_signals=sorted(set(matched_signals)),
                sanitized_fields=sanitized_fields,
                warning=warning,
            ),
        )
