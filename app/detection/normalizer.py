"""
Input normalisation and forensic anomaly extraction for DECEPTRA.

CRITICAL SECURITY RULES:
1. Pure string processing only: NEVER invoke eval, exec, subprocess,
   or host operating system shells.
2. Non-destructive: Preserve the original IncomingInput intact.
3. Realistic Unicode handling: Treat mixed scripts, zero-width characters,
   and bidirectional overrides as observable anomaly signals.
   Do NOT assume NFKC eliminates homoglyphs.
4. Robust parsing: Use shlex without crashing on unclosed quotes or syntax errors.
5. Zero Host Access: Operates strictly in memory without host filesystem reads or writes.
6. Safe Oversized Input Handling: Explicitly identify oversized input (is_oversized=True)
   while preserving the complete original evidence in raw_reference. Never silently
   treat a truncated prefix as complete evidence.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import math
import re
import shlex
import unicodedata
from typing import Callable, Deque, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from app.detection.contracts import IncomingInput, NormalisedInput

MAX_INSPECTION_WINDOWS = 5
MIN_WINDOW_OVERLAP = 512
MAX_COMPOUND_SEGMENTS = 32
MAX_SUBSTITUTION_EXTRACTIONS = 16
MAX_SUBSTITUTION_DEPTH = 8
MAX_SEGMENT_CHAR_LENGTH = 4096
MAX_DIRECT_INSPECTION_WINDOW = 4096
MAX_DIRECT_CONTINUOUS_SPAN = 18432  # 4096 + (5 - 1) * (4096 - 512)
MAX_STREAM_DEDUP_BUDGET = 2048
MAX_STREAM_RETAINED_POOL = 1024
MAX_SUBSTITUTION_STACK_FRAMES = 256
MAX_SUBSTITUTION_OVERFLOW_BYTES = 16384
MAX_SUBSTITUTION_DEPTH_POOL = 128
MAX_EXTREME_BT_FRAMES = 1024
MAX_POST_DEDUP_HASHES = 2048


def _digest_segment_64(seg: str) -> int:
    """Compute a compact 64-bit digest for bounded post-ceiling deduplication."""
    return int.from_bytes(
        hashlib.blake2b(seg.encode("utf-8", errors="surrogatepass"), digest_size=8).digest(),
        "little",
    )


def _step_byte_frame_stack(
    text: str,
    i: int,
    frames: bytearray,
    frame_cap: int,
    on_overflow: Callable[[int], None],
) -> int:
    """Advance one token step over a bounded 1-byte/frame delimiter stack."""
    ch = text[i]
    cur_byte = frames[-1]
    kind = cur_byte >> 3

    if cur_byte & _OV_SGL:
        if ch == "'":
            frames[-1] = cur_byte & ~_OV_SGL
        return i + 1
    if cur_byte & _OV_ESC:
        frames[-1] = cur_byte & ~_OV_ESC
        return i + 1
    if ch == "\\":
        frames[-1] = cur_byte | _OV_ESC
        return i + 1

    in_dbl = bool(cur_byte & _OV_DBL)
    if not in_dbl and ch == "'":
        frames[-1] = cur_byte | _OV_SGL
        return i + 1
    if ch == '"':
        frames[-1] = cur_byte ^ _OV_DBL
        return i + 1

    def _push(kind_code: int) -> None:
        if len(frames) < frame_cap:
            frames.append(kind_code << 3)
        else:
            on_overflow(kind_code)

    if kind == _OV_KIND_BACKTICK:
        if ch == "`":
            frames.pop()
            return i + 1
        if text[i : i + 2] == "$(":
            _push(_OV_KIND_CMDSUB)
            return i + 2
        return i + 1

    if text[i : i + 2] == "$(":
        _push(_OV_KIND_CMDSUB)
        return i + 2
    if ch == "`":
        _push(_OV_KIND_BACKTICK)
        return i + 1
    if not in_dbl:
        if ch == "(":
            _push(_OV_KIND_PAREN)
            return i + 1
        if ch == ")" and kind in (_OV_KIND_PAREN, _OV_KIND_CMDSUB):
            frames.pop()
            return i + 1
    return i + 1

_OV_ESC = 0x01
_OV_DBL = 0x02
_OV_SGL = 0x04
_OV_KIND_PAREN = 0
_OV_KIND_CMDSUB = 1
_OV_KIND_BACKTICK = 2

# Set of zero-width, formatting, directional override, and unprintable characters
INVISIBLE_OR_BIDI_CHARS: FrozenSet[str] = frozenset({
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner (ZWNJ)
    "\u200d",  # Zero Width Joiner (ZWJ)
    "\ufeff",  # Zero Width No-Break Space (Byte Order Mark)
    "\u2060",  # Word Joiner
    "\u00ad",  # Soft Hyphen
    "\u202a",  # Left-to-Right Embedding (LRE)
    "\u202b",  # Right-to-Left Embedding (RLE)
    "\u202c",  # Pop Directional Formatting (PDF)
    "\u202d",  # Left-to-Right Override (LRO)
    "\u202e",  # Right-to-Left Override (RLO)
    "\u2066",  # Left-to-Right Isolate (LRI)
    "\u2067",  # Right-to-Left Isolate (RLI)
    "\u2068",  # First Strong Isolate (FSI)
    "\u2069",  # Pop Directional Isolate (PDI)
    "\x00",    # Null Byte
})

# Regular expression patterns for encoding and obfuscation anomalies
HEX_OR_ESCAPE_PATTERN: re.Pattern[str] = re.compile(
    r"(?:%[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\\u[0-9a-fA-F]{4})",
    re.IGNORECASE,
)

BASE64_PATTERN: re.Pattern[str] = re.compile(
    r"(?:base64\s+(?:-[a-zA-Z]*d|--decode)|(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)",
    re.IGNORECASE,
)


def is_mixed_script_token(token: str) -> bool:
    """
    Return True if token contains both Latin and Cyrillic alphabetic characters.

    Homoglyph attacks frequently mix Cyrillic characters (e.g. Cyrillic 'а', 'о', 'е')
    with Latin characters in keywords to evade naive regex filters.
    """
    has_latin = False
    has_cyrillic = False
    for ch in token:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name.startswith("LATIN "):
                has_latin = True
            elif name.startswith("CYRILLIC "):
                has_cyrillic = True
            if has_latin and has_cyrillic:
                return True
    return False


def check_unclosed_quotes(text: str) -> bool:
    """
    Scan text to determine if quotes or escapes remain unclosed at line end.
    """
    in_single = False
    in_double = False
    escaped = False

    for ch in text:
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        else:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True

    return in_single or in_double or escaped


def _sample_bounded_segments(segments: List[str], max_segments: int) -> Tuple[List[str], bool]:
    """
    Bound a list of shell segments without silently dropping middle segments.

    Preserves head, center, and tail segments when exceeding max_segments.
    Returns (bounded_segments, was_truncated).
    """
    limit = max(1, int(max_segments))
    total = len(segments)
    if total <= limit:
        return segments, False
    if limit == 1:
        return segments[:1], True
    if limit == 2:
        return [segments[0], segments[-1]], True

    head_k = limit // 3
    tail_k = limit // 3
    mid_k = limit - head_k - tail_k
    mid_start = (total - mid_k) // 2
    mid_start = max(head_k, min(total - tail_k - mid_k, mid_start))
    mid_end = mid_start + mid_k
    sampled = segments[:head_k] + segments[mid_start:mid_end] + segments[total - tail_k :]
    return sampled, True


def _scan_midpoint_slice_from_checkpoint(
    text: str,
    start_pos: int,
    start_seq: int,
    target_start: int,
    target_end: int,
    target_depth: int = 1,
    ancestor_stack: Tuple[Tuple[str, bool, bool, bool, int, int], ...] = (),
    first_seen_pos: Optional[Dict[str, int]] = None,
    post_first_seen_pos: Optional[Dict[int, int]] = None,
    dedup_limit: int = MAX_SUBSTITUTION_DEPTH_POOL * 2,
    post_hash_cap: int = MAX_POST_DEDUP_HASHES,
    max_slice_chars: int = MAX_SEGMENT_CHAR_LENGTH,
) -> List[str]:
    """
    Bounded jump-scan starting at a recorded opener checkpoint to extract the exact
    ``[target_start, target_end)`` unique accepted middle sibling items at ``target_depth``.
    Restores the enclosing ancestor stack so traversal continues seamlessly across
    multiple enclosing wrappers and applies pre- and post-ceiling duplicate filtering
    matching ``_BoundedSegmentPool``.
    """
    n = len(text)
    if start_pos < 0 or start_pos >= n:
        return []

    captured: List[str] = []
    if ancestor_stack:
        stack: List[List[object]] = [
            [k, 0, sgl, dbl, esc, ext_p, d_val]
            for (k, sgl, dbl, esc, ext_p, d_val) in ancestor_stack
        ]
    else:
        stack = [["root", 0, False, False, False, 0, max(0, target_depth - 1)]]

    local_seen: Set[str] = set()
    local_post_hashes: Set[int] = set()
    local_post_order: Deque[int] = deque()
    seq = start_seq
    i = start_pos

    def _accept_unique(clean: str) -> bool:
        if not clean:
            return False
        if first_seen_pos is not None:
            prior_pos = first_seen_pos.get(clean, -1)
            if 0 <= prior_pos < start_pos:
                return False
        if clean in local_seen:
            return False
        # When seq already exceeded the exact-string table or first_seen_pos is full,
        # use bounded 64-bit hash dedup aligned with _BoundedSegmentPool.
        exact_known = (first_seen_pos is not None and clean in first_seen_pos) or (seq < dedup_limit and len(local_seen) < dedup_limit)
        if exact_known:
            if len(local_seen) < dedup_limit:
                local_seen.add(clean)
            return True
        if len(local_seen) < dedup_limit and (first_seen_pos is None or len(first_seen_pos) < dedup_limit):
            local_seen.add(clean)
            return True

        digest = _digest_segment_64(clean)
        if post_first_seen_pos is not None:
            prior_h_pos = post_first_seen_pos.get(digest, -1)
            if 0 <= prior_h_pos < start_pos:
                return False
        if digest in local_post_hashes:
            return False
        if len(local_post_order) >= post_hash_cap:
            evicted = local_post_order.popleft()
            local_post_hashes.discard(evicted)
        local_post_order.append(digest)
        local_post_hashes.add(digest)
        return True

    while i < n and seq < target_end:
        ch = text[i]
        cur = stack[-1]
        kind = str(cur[0])
        in_single = bool(cur[2])
        in_double = bool(cur[3])
        escaped = bool(cur[4])

        if in_single:
            if ch == "'":
                cur[2] = False
            i += 1
            continue
        if escaped:
            cur[4] = False
            i += 1
            continue
        if ch == "\\":
            cur[4] = True
            i += 1
            continue
        if not in_double and ch == "'":
            cur[2] = True
            i += 1
            continue
        if ch == '"':
            cur[3] = not in_double
            i += 1
            continue

        if kind == "backtick":
            if ch == "`":
                s_idx = int(cur[1])  # type: ignore[arg-type]
                cur_d = int(cur[6])  # type: ignore[arg-type]
                stack.pop()
                if cur_d == target_depth:
                    clean = text[s_idx : min(i, s_idx + max_slice_chars)].strip()
                    if _accept_unique(clean):
                        if target_start <= seq < target_end:
                            captured.append(clean)
                        seq += 1
                if not stack:
                    break
                i += 1
                continue
            if text[i : i + 2] == "$(":
                cur_d = int(cur[6]) + 1  # type: ignore[arg-type]
                if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                    stack.append(["cmdsub", i + 2, False, False, False, 0, cur_d])
                i += 2
                continue
            i += 1
            continue

        if text[i : i + 2] == "$(":
            cur_d = int(cur[6]) + 1  # type: ignore[arg-type]
            if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                stack.append(["cmdsub", i + 2, False, False, False, 0, cur_d])
            i += 2
            continue
        if ch == "`":
            cur_d = int(cur[6]) + 1  # type: ignore[arg-type]
            if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                stack.append(["backtick", i + 1, False, False, False, 0, cur_d])
            i += 1
            continue

        if kind == "cmdsub" and not in_double:
            if ch == "(":
                cur[5] = int(cur[5]) + 1  # type: ignore[arg-type]
                i += 1
                continue
            if ch == ")":
                extra = int(cur[5])  # type: ignore[arg-type]
                if extra > 0:
                    cur[5] = extra - 1
                    i += 1
                    continue
                s_idx = int(cur[1])  # type: ignore[arg-type]
                cur_d = int(cur[6])  # type: ignore[arg-type]
                stack.pop()
                if cur_d == target_depth:
                    clean = text[s_idx : min(i, s_idx + max_slice_chars)].strip()
                    if _accept_unique(clean):
                        if target_start <= seq < target_end:
                            captured.append(clean)
                        seq += 1
                if not stack:
                    break
                i += 1
                continue

        i += 1

    return captured


def _extract_command_substitutions_single_pass(
    text: str,
    depth_pools: List[_BoundedSegmentPool],
    base_depth: int,
    max_depth: int,
    max_items: int,
    max_slice_chars: int = MAX_SEGMENT_CHAR_LENGTH,
    depth_checkpoints: Optional[List[List[Tuple[int, int, Tuple[Tuple[str, bool, bool, bool, int, int], ...]]]]] = None,
    depth_accepted_counts: Optional[List[int]] = None,
) -> bool:
    """
    Scan ``text`` once in O(N) time using an explicit frame stack (capped at
    MAX_SUBSTITUTION_STACK_FRAMES), a compact bounded overflow byte stack, and
    quote/escape/backtick-aware extreme-depth tracking.

    Records unique accepted candidates by depth into ``depth_pools`` so outer frames are
    never starved by inner siblings, plus bounded checkpoints (<= 64 per depth with enclosing
    stack snapshots) to enable exact midpoint recovery across duplicates and multiple wrappers.
    Returns ``True`` if nesting overflow occurred beyond the primary frame stack.
    """
    n = len(text)
    if n == 0 or base_depth >= max_depth:
        return False

    # Each active frame: [kind, content_start, in_single, in_double, escaped, extra_parens, depth, opener_pos]
    stack: List[List[object]] = [["root", 0, False, False, False, 0, base_depth, -1]]
    overflow_bytes = bytearray()
    ex_frames = bytearray()
    ex_extra_depth = 0
    ex_extra_single = False
    ex_extra_escaped = False
    ex_extra_dbl_depths: List[int] = []
    ex_extra_bt_depths: List[int] = []
    overflow_occurred = False
    depth_truncated = False
    legacy_backtick_recheck: List[Tuple[str, int]] = []
    cp_strides = [1] * max_depth

    def _record_item(raw_slice: str, item_depth: int, opener_pos: int = -1) -> None:
        nonlocal depth_truncated
        clean = raw_slice.strip()
        if not clean:
            return
        if item_depth > max_depth:
            depth_truncated = True
            return
        if item_depth >= 1:
            d_idx = item_depth - 1
            if depth_pools[d_idx].add(clean, pos=opener_pos):
                seq = depth_pools[d_idx].total_accepted - 1
                if depth_accepted_counts is not None:
                    depth_accepted_counts[d_idx] = depth_pools[d_idx].total_accepted
                if depth_checkpoints is not None and opener_pos >= 0:
                    cps = depth_checkpoints[d_idx]
                    if (seq % cp_strides[d_idx]) == 0:
                        if len(cps) >= 64:
                            depth_checkpoints[d_idx] = cps[::2]
                            cp_strides[d_idx] *= 2
                        anc_snap = tuple(
                            (str(f[0]), bool(f[2]), bool(f[3]), bool(f[4]), int(f[5]), int(f[6]))  # type: ignore[arg-type]
                            for f in stack
                        )
                        depth_checkpoints[d_idx].append((opener_pos, seq, anc_snap))

    def _push_ex_extra(kind_code: int) -> None:
        nonlocal ex_extra_depth, ex_extra_single, ex_extra_escaped
        if ex_extra_depth == 0:
            ex_extra_single = False
            ex_extra_escaped = False
            ex_extra_dbl_depths.clear()
            ex_extra_bt_depths.clear()
        ex_extra_depth += 1
        if kind_code == _OV_KIND_BACKTICK and len(ex_extra_bt_depths) < 64:
            ex_extra_bt_depths.append(ex_extra_depth)

    def _push_overflow(kind_code: int) -> None:
        nonlocal overflow_occurred
        overflow_occurred = True
        if ex_extra_depth == 0 and not ex_frames and len(overflow_bytes) < MAX_SUBSTITUTION_OVERFLOW_BYTES:
            overflow_bytes.append(kind_code << 3)
        elif ex_extra_depth == 0 and len(ex_frames) < MAX_EXTREME_BT_FRAMES:
            ex_frames.append(kind_code << 3)
        else:
            _push_ex_extra(kind_code)

    i = 0
    while i < n:
        ch = text[i]

        # Extreme-depth tail (>17,663 active nesting frames): bounded per-depth quote/backtick state
        if ex_extra_depth > 0:
            if ex_extra_single:
                if ch == "'":
                    ex_extra_single = False
                i += 1
                continue
            if ex_extra_escaped:
                ex_extra_escaped = False
                i += 1
                continue
            if ch == "\\":
                ex_extra_escaped = True
                i += 1
                continue
            at_bt = bool(ex_extra_bt_depths and ex_extra_bt_depths[-1] == ex_extra_depth)
            at_dbl = bool(ex_extra_dbl_depths and ex_extra_dbl_depths[-1] == ex_extra_depth)
            if not at_dbl and ch == "'":
                ex_extra_single = True
                i += 1
                continue
            if ch == '"':
                if at_dbl:
                    ex_extra_dbl_depths.pop()
                elif len(ex_extra_dbl_depths) < 64:
                    ex_extra_dbl_depths.append(ex_extra_depth)
                i += 1
                continue
            if at_bt:
                if ch == "`":
                    ex_extra_bt_depths.pop()
                    i += 1
                    continue
                if text[i : i + 2] == "$(":
                    ex_extra_depth += 1
                    i += 2
                    continue
                i += 1
                continue
            if ch == "`":
                if len(ex_extra_bt_depths) < 64:
                    ex_extra_bt_depths.append(ex_extra_depth)
                i += 1
                continue
            if text[i : i + 2] == "$(":
                ex_extra_depth += 1
                i += 2
                continue
            if not at_dbl:
                if ch == "(":
                    ex_extra_depth += 1
                    i += 1
                    continue
                if ch == ")":
                    ex_extra_depth -= 1
                    if ex_extra_depth == 0:
                        ex_extra_single = False
                        ex_extra_escaped = False
                        ex_extra_dbl_depths.clear()
                        ex_extra_bt_depths.clear()
                    i += 1
                    continue
            i += 1
            continue

        # Extreme-depth window (16,640..17,663 active frames): exact 1-byte/frame state
        if ex_frames:
            i = _step_byte_frame_stack(text, i, ex_frames, MAX_EXTREME_BT_FRAMES, _push_ex_extra)
            continue

        # Overflow region (256..16,639 frames): exact 1-byte/frame state
        if overflow_bytes:
            i = _step_byte_frame_stack(text, i, overflow_bytes, MAX_SUBSTITUTION_OVERFLOW_BYTES, _push_overflow)
            continue

        # Primary stack (depths 0..255)
        cur = stack[-1]
        kind = str(cur[0])
        in_single = bool(cur[2])
        in_double = bool(cur[3])
        escaped = bool(cur[4])

        if in_single:
            if ch == "'":
                cur[2] = False
            i += 1
            continue

        if escaped:
            cur[4] = False
            i += 1
            continue

        if ch == "\\":
            cur[4] = True
            i += 1
            continue

        if not in_double and ch == "'":
            cur[2] = True
            i += 1
            continue

        if ch == '"':
            cur[3] = not in_double
            i += 1
            continue

        if kind == "backtick":
            if ch == "`":
                start_idx = int(cur[1])  # type: ignore[arg-type]
                depth_val = int(cur[6])  # type: ignore[arg-type]
                op_pos = int(cur[7])  # type: ignore[arg-type]
                stack.pop()
                raw_inner = text[start_idx : min(i, start_idx + max_slice_chars)]
                if "\\`" in raw_inner and depth_val < max_depth:
                    legacy_backtick_recheck.append((raw_inner.replace("\\`", "`"), depth_val))
                else:
                    _record_item(raw_inner, depth_val, opener_pos=op_pos)
                i += 1
                continue
            if text[i : i + 2] == "$(":
                depth_val = int(cur[6]) + 1  # type: ignore[arg-type]
                if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                    stack.append(["cmdsub", i + 2, False, False, False, 0, depth_val, i])
                else:
                    _push_overflow(_OV_KIND_CMDSUB)
                i += 2
                continue
            i += 1
            continue

        # Root or cmdsub context (double quotes permit substitution expansion)
        if text[i : i + 2] == "$(":
            depth_val = int(cur[6]) + 1  # type: ignore[arg-type]
            if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                stack.append(["cmdsub", i + 2, False, False, False, 0, depth_val, i])
            else:
                _push_overflow(_OV_KIND_CMDSUB)
            i += 2
            continue

        if ch == "`":
            depth_val = int(cur[6]) + 1  # type: ignore[arg-type]
            if len(stack) < MAX_SUBSTITUTION_STACK_FRAMES:
                stack.append(["backtick", i + 1, False, False, False, 0, depth_val, i])
            else:
                _push_overflow(_OV_KIND_BACKTICK)
            i += 1
            continue

        if kind == "cmdsub" and not in_double:
            if ch == "(":
                cur[5] = int(cur[5]) + 1  # type: ignore[arg-type]
                i += 1
                continue
            if ch == ")":
                extra = int(cur[5])  # type: ignore[arg-type]
                if extra > 0:
                    cur[5] = extra - 1
                    i += 1
                    continue
                start_idx = int(cur[1])  # type: ignore[arg-type]
                depth_val = int(cur[6])  # type: ignore[arg-type]
                op_pos = int(cur[7])  # type: ignore[arg-type]
                stack.pop()
                raw_inner = text[start_idx : min(i, start_idx + max_slice_chars)]
                _record_item(raw_inner, depth_val, opener_pos=op_pos)
                i += 1
                continue

        i += 1

    # Unclosed substitution frames: capture outer-to-inner prefixes bounded by max_slice_chars
    for frame in stack[1:]:
        start_idx = int(frame[1])  # type: ignore[arg-type]
        depth_val = int(frame[6])  # type: ignore[arg-type]
        raw_inner = text[start_idx : min(n, start_idx + max_slice_chars)]
        _record_item(raw_inner, depth_val, opener_pos=-1)

    # Legacy escaped backtick recursion (bounded by max_depth; only runs on closed \`...\` constructs)
    bt_processed = 0
    for bt_text, bt_depth in legacy_backtick_recheck:
        if bt_processed >= max_items:
            break
        bt_processed += 1
        _record_item(bt_text, bt_depth, opener_pos=-1)
        if bt_depth < max_depth:
            sub_ov = _extract_command_substitutions_single_pass(
                bt_text,
                depth_pools,
                base_depth=bt_depth,
                max_depth=max_depth,
                max_items=max_items,
                max_slice_chars=max_slice_chars,
            )
            overflow_occurred = overflow_occurred or sub_ov
        elif "$(" in bt_text or "`" in bt_text:
            depth_truncated = True

    return bool(overflow_occurred or depth_truncated)


def _extract_command_substitutions_with_status(
    text: str,
    max_depth: int = MAX_SUBSTITUTION_DEPTH,
    max_items: int = MAX_SUBSTITUTION_EXTRACTIONS,
) -> Tuple[Tuple[str, ...], bool]:
    """
    Safely extract nested ``$(...)`` and backtick substitution text with breadth-first
    depth priority and checkpoint-guided exact head/middle/tail sibling sampling,
    returning ``(extracted_items, overflow_or_saturated)``.
    """
    if not text or ("$(" not in text and "`" not in text):
        return (), False

    depth_limit = max(1, int(max_depth))
    item_limit = max(1, int(max_items))
    depth_pools = [
        _BoundedSegmentPool(
            max_pool=MAX_SUBSTITUTION_DEPTH_POOL,
            max_dedup=MAX_SUBSTITUTION_DEPTH_POOL * 2,
            tail_reserve=16,
        )
        for _ in range(depth_limit)
    ]
    depth_checkpoints: List[
        List[Tuple[int, int, Tuple[Tuple[str, bool, bool, bool, int, int], ...]]]
    ] = [[] for _ in range(depth_limit)]
    depth_accepted_counts: List[int] = [0] * depth_limit

    overflow_occurred = _extract_command_substitutions_single_pass(
        text,
        depth_pools,
        base_depth=0,
        max_depth=depth_limit,
        max_items=item_limit,
        max_slice_chars=MAX_SEGMENT_CHAR_LENGTH,
        depth_checkpoints=depth_checkpoints,
        depth_accepted_counts=depth_accepted_counts,
    )

    extracted: List[str] = []
    seen_global: Set[str] = set()
    budget_hit = False

    # Breadth-first emission: preserve enclosing outer depths first, then sample siblings
    for d_idx, pool in enumerate(depth_pools):
        if pool.hit_budget:
            budget_hit = True
        if len(extracted) >= item_limit:
            if pool.total_accepted > 0:
                budget_hit = True
            continue
        rem = item_limit - len(extracted)

        if pool.hit_budget and depth_accepted_counts[d_idx] > MAX_SUBSTITUTION_DEPTH_POOL and depth_checkpoints[d_idx]:
            # Checkpoint-guided midpoint extraction on unique accepted siblings guarantees
            # exact first, middle, and last unique siblings across wrappers and duplicate floods.
            total_acc = depth_accepted_counts[d_idx]
            mid_idx = total_acc // 2
            mid_span = max(3, rem // 3)
            target_start = max(0, mid_idx - (mid_span // 2))
            target_end = min(total_acc, target_start + mid_span)
            cp_pos, cp_seq, cp_anc = depth_checkpoints[d_idx][0]
            for pos, seq, anc in depth_checkpoints[d_idx]:
                if seq <= target_start:
                    cp_pos, cp_seq, cp_anc = pos, seq, anc
                else:
                    break
            mid_exact = _scan_midpoint_slice_from_checkpoint(
                text,
                start_pos=cp_pos,
                start_seq=cp_seq,
                target_start=target_start,
                target_end=target_end,
                target_depth=d_idx + 1,
                ancestor_stack=cp_anc,
                first_seen_pos=pool.first_seen_pos,
                post_first_seen_pos=pool.post_first_seen_pos,
                dedup_limit=pool.max_dedup,
                post_hash_cap=pool.max_post_hashes,
                max_slice_chars=MAX_SEGMENT_CHAR_LENGTH,
            )
            head_k = rem // 3
            tail_k = rem // 3
            mid_k = rem - head_k - tail_k
            head_items = [x for x in pool.head if x not in seen_global][:head_k]
            mid_items = [x for x in mid_exact if x not in seen_global and x not in head_items][:mid_k]
            tail_items = [x for x in pool.tail if x not in seen_global and x not in head_items and x not in mid_items][-tail_k:] if tail_k > 0 else []
            chosen = head_items + mid_items + tail_items
            if len(chosen) < rem:
                for extra in pool.to_list():
                    if len(chosen) >= rem:
                        break
                    if extra not in seen_global and extra not in chosen:
                        chosen.append(extra)
            budget_hit = True
        else:
            level_items = [item for item in pool.to_list() if item not in seen_global]
            if not level_items:
                continue
            chosen, level_trunc = _sample_bounded_segments(level_items, rem)
            if level_trunc:
                budget_hit = True

        for item in chosen:
            if item not in seen_global and len(extracted) < item_limit:
                seen_global.add(item)
                extracted.append(item)

    return tuple(extracted[:item_limit]), bool(overflow_occurred or budget_hit)


def _extract_command_substitutions(
    text: str,
    max_depth: int = MAX_SUBSTITUTION_DEPTH,
    max_items: int = MAX_SUBSTITUTION_EXTRACTIONS,
) -> Tuple[str, ...]:
    """
    Safely extract text inside POSIX ``$(...)`` and backtick substitutions in O(N) time.

    Operates strictly via single-pass explicit-stack string scanning without host evaluation:
    - Single quotes ('...') suppress substitution expansion per POSIX shell rules.
    - Double quotes ("...") allow unescaped $(...) and backticks.
    - Prioritizes outer depths first and preserves head/middle/tail siblings under max_items.
    """
    items, _ = _extract_command_substitutions_with_status(
        text, max_depth=max_depth, max_items=max_items
    )
    return items


@dataclass(frozen=True)
class ShellSyntaxMetadata:
    """
    Structured breakdown of quote-aware shell syntax inspection.

    Attributes:
        segments: Deduplicated command segments split on unquoted command separators,
            plus extracted command-substitution payloads.
        has_command_control: True if unquoted chaining/control operators exist
            (``&&``, ``||``, ``;``, ``|``, standalone ``&``, or unquoted ``\\n``).
        has_redirection: True if unquoted I/O redirection operators exist
            (``>``, ``>>``, ``<``, ``2>&1``, ``>&2``, ``0<&3``, ``&>``).
        has_command_substitution: True if unquoted or double-quoted unescaped
            command substitutions exist (``$(...)`` or backticks).
        has_unquoted_control: Backward-compatible aggregate boolean equal to
            ``has_command_control or has_redirection or has_command_substitution``.
        was_truncated: True if extracted segments exceeded ``max_segments``.
    """

    segments: Tuple[str, ...]
    has_command_control: bool
    has_redirection: bool
    has_command_substitution: bool
    has_unquoted_control: bool
    was_truncated: bool = False
    is_incomplete: bool = False


class _BoundedSegmentPool:
    """
    Bounded streaming segment accumulator that enforces fixed upper limits on
    deduplication set size and retained segment count while preserving head,
    evenly sampled middle, and tail segments.
    """

    def __init__(
        self,
        max_pool: int = MAX_STREAM_RETAINED_POOL,
        max_dedup: int = MAX_STREAM_DEDUP_BUDGET,
        tail_reserve: int = 16,
    ) -> None:
        self.max_pool = max(32, int(max_pool))
        self.max_dedup = max(64, int(max_dedup))
        self.max_post_hashes = max(256, MAX_POST_DEDUP_HASHES)
        self.head_reserve = min(16, self.max_pool // 4)
        self.tail_reserve = min(tail_reserve, self.max_pool // 4)
        self.mid_cap = max(16, self.max_pool - self.head_reserve - self.tail_reserve)

        self.head: List[str] = []
        self.mid_pool: List[str] = []
        self.tail: Deque[str] = deque(maxlen=self.tail_reserve)
        self.seen: Set[str] = set()
        self.first_seen_pos: Dict[str, int] = {}
        self.post_hash_set: Set[int] = set()
        self.post_hash_order: Deque[int] = deque()
        self.post_first_seen_pos: Dict[int, int] = {}
        self.stride: int = 1
        self.mid_index: int = 0
        self.total_accepted: int = 0
        self.hit_budget: bool = False

    def add(self, seg: str, pos: int = -1) -> bool:
        if not seg:
            return False
        if len(self.seen) < self.max_dedup:
            if seg in self.seen:
                return False
            self.seen.add(seg)
            if pos >= 0:
                self.first_seen_pos[seg] = pos
        else:
            # Exact-string dedup ceiling saturated: enforce bounded 64-bit hash dedup so
            # post-ceiling repeated strings cannot inflate accepted counts or displace uniques.
            self.hit_budget = True
            if seg in self.seen:
                return False
            digest = _digest_segment_64(seg)
            if digest in self.post_hash_set:
                return False
            if len(self.post_hash_order) >= self.max_post_hashes:
                evicted_h = self.post_hash_order.popleft()
                self.post_hash_set.discard(evicted_h)
                self.post_first_seen_pos.pop(evicted_h, None)
            self.post_hash_order.append(digest)
            self.post_hash_set.add(digest)
            if pos >= 0:
                self.post_first_seen_pos[digest] = pos

        self.total_accepted += 1
        if len(self.head) < self.head_reserve:
            self.head.append(seg)
            return True

        # Keep tail updated cleanly and feed past tail evictions into mid_pool
        if len(self.tail) == self.tail_reserve:
            evicted = self.tail.popleft()
            if (self.mid_index % self.stride) == 0:
                if len(self.mid_pool) >= self.mid_cap:
                    self.mid_pool = self.mid_pool[::2]
                    self.stride *= 2
                    self.hit_budget = True
                self.mid_pool.append(evicted)
            self.mid_index += 1
        self.tail.append(seg)
        return True

    def to_list(self) -> List[str]:
        combined: List[str] = list(self.head)
        combined.extend(self.mid_pool)
        combined.extend(self.tail)
        return combined


def _split_unquoted_separators_bounded(
    text: str,
    max_pool: int = MAX_STREAM_RETAINED_POOL,
    normalize_ws: bool = False,
    max_segment_chars: int = MAX_SEGMENT_CHAR_LENGTH,
) -> Tuple[List[str], bool, bool, bool, bool]:
    """
    Split text on unquoted shell command separators using bounded streaming retention
    and classify control, redirection, and command-substitution operators independently.
    """
    if not text:
        return [], False, False, False, False

    pool = _BoundedSegmentPool(max_pool=max_pool)
    buf: List[str] = []
    has_command_control = False
    has_redirection = False
    has_command_substitution = False
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(text)

    def _flush_segment() -> None:
        if not buf:
            return
        raw_seg = "".join(buf)
        buf.clear()
        clean = " ".join(raw_seg.split()) if normalize_ws else raw_seg.strip()
        if clean:
            pool.add(clean[:max_segment_chars])

    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            buf.append(ch)
            i += 1
            continue
        if in_double:
            if escaped:
                escaped = False
                buf.append(ch)
                i += 1
                continue
            if ch == "\\":
                escaped = True
                buf.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = False
            elif text[i : i + 2] == "$(" or ch == "`":
                has_command_substitution = True
            buf.append(ch)
            i += 1
            continue

        if escaped:
            escaped = False
            buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if text[i : i + 2] in ("&&", "||"):
            has_command_control = True
            _flush_segment()
            i += 2
            continue
        if ch == "&":
            prev_ch = text[i - 1] if i > 0 else ""
            next_ch = text[i + 1] if i + 1 < n else ""
            # Redirection constructs (2>&1, >&2, 0<&3, &> /dev/null) are redirections, NOT command chaining
            if prev_ch in (">", "<") or next_ch == ">":
                has_redirection = True
                buf.append(ch)
                i += 1
                continue
            # Standalone unquoted '&' background operator splits command segments
            has_command_control = True
            _flush_segment()
            i += 1
            continue
        if ch in (";", "|", "\n"):
            has_command_control = True
            _flush_segment()
            i += 1
            continue
        if ch in (">", "<"):
            has_redirection = True
        elif text[i : i + 2] == "$(" or ch == "`":
            has_command_substitution = True

        buf.append(ch)
        i += 1

    _flush_segment()
    return (
        pool.to_list(),
        has_command_control,
        has_redirection,
        has_command_substitution,
        pool.hit_budget,
    )


def _split_unquoted_separators(text: str) -> Tuple[List[str], bool, bool, bool]:
    """Bounded separator splitter preserving the 4-tuple internal helper interface."""
    segs, ctrl, redir, sub, _ = _split_unquoted_separators_bounded(text)
    return segs, ctrl, redir, sub


def _parse_slice_syntax_bounded(
    text: str,
    max_pool: int = MAX_STREAM_RETAINED_POOL,
    normalize_ws: bool = False,
    max_segment_chars: int = MAX_SEGMENT_CHAR_LENGTH,
) -> Tuple[List[str], List[str], bool, bool, bool, bool]:
    """
    Parse one bounded slice into deduplicated regular segments and substitution segments
    without unbounded intermediate allocation.
    Returns (base_segments, sub_segments, has_ctrl, has_redir, has_sub, hit_budget).
    """
    base_segs, has_ctrl, has_redir, has_sub, hit_budget = _split_unquoted_separators_bounded(
        text,
        max_pool=max_pool,
        normalize_ws=normalize_ws,
        max_segment_chars=max_segment_chars,
    )
    seen_local: Set[str] = set(base_segs)
    sub_segs: List[str] = []

    if has_sub and ("$(" in text or "`" in text):
        extracted_subs, sub_overflow = _extract_command_substitutions_with_status(text)
        if sub_overflow:
            hit_budget = True
        for sub in extracted_subs:
            sub_clean = " ".join(sub.split())[:max_segment_chars] if normalize_ws else sub.strip()[:max_segment_chars]
            if sub_clean and sub_clean not in seen_local:
                seen_local.add(sub_clean)
                sub_segs.append(sub_clean)
            split_subs, _, _, _, sub_hit = _split_unquoted_separators_bounded(
                sub,
                max_pool=64,
                normalize_ws=normalize_ws,
                max_segment_chars=max_segment_chars,
            )
            if sub_hit:
                hit_budget = True
            for candidate in split_subs:
                if candidate and candidate not in seen_local:
                    seen_local.add(candidate)
                    sub_segs.append(candidate)

    return base_segs, sub_segs, has_ctrl, has_redir, has_sub, hit_budget


def _collect_balanced_window_segments(
    slices: List[str],
    max_segments: Optional[int] = MAX_COMPOUND_SEGMENTS,
    per_window_pool: int = 256,
    normalize_ws: bool = False,
    max_segment_chars: int = MAX_SEGMENT_CHAR_LENGTH,
) -> Tuple[List[str], bool, bool, bool, bool]:
    """
    Collect deduplicated shell segments across disconnected inspection slices with balanced
    head/straddle/midpoint/three-quarter/tail budget allocation so early windows cannot starve
    the midpoint or tail of very large inputs.
    """
    n_win = len(slices)
    if n_win == 0:
        return [], False, False, False, False

    has_ctrl = False
    has_redir = False
    has_sub = False
    any_budget_hit = False
    parsed_windows: List[Tuple[List[str], List[str]]] = []

    for sl in slices:
        base_segs, sub_segs, c, r, s, h = _parse_slice_syntax_bounded(
            sl,
            max_pool=per_window_pool,
            normalize_ws=normalize_ws,
            max_segment_chars=max_segment_chars,
        )
        has_ctrl = has_ctrl or c
        has_redir = has_redir or r
        has_sub = has_sub or s
        any_budget_hit = any_budget_hit or h
        parsed_windows.append((base_segs, sub_segs))

    limit = max(1, int(max_segments)) if max_segments is not None else MAX_COMPOUND_SEGMENTS

    # Build per-window quota allocation; grant midpoint window extra center slots
    mid_idx = n_win // 2
    base_q = limit // n_win
    rem = limit - base_q * n_win
    quotas = [base_q] * n_win
    if rem > 0:
        order = [mid_idx] + [i for i in range(n_win) if i != mid_idx]
        for idx in order[:rem]:
            quotas[idx] += 1

    selected: List[str] = []
    selected_set: Set[str] = set()
    window_pools: List[List[str]] = []

    for w_idx, (base_segs, sub_segs) in enumerate(parsed_windows):
        # Deduplicate while preserving window-internal order
        merged_w: List[str] = []
        w_seen: Set[str] = set()
        for seg in base_segs:
            if seg not in selected_set and seg not in w_seen:
                w_seen.add(seg)
                merged_w.append(seg)
        for seg in sub_segs:
            if seg not in selected_set and seg not in w_seen:
                w_seen.add(seg)
                merged_w.append(seg)

        window_pools.append(merged_w)
        q = quotas[w_idx]
        if q <= 0 or not merged_w:
            continue

        if len(merged_w) <= q:
            chosen = merged_w
        elif w_idx == mid_idx:
            # Focus midpoint window quota squarely around its center (+ prioritize any sub_segs)
            priority_subs = [s for s in sub_segs if s in w_seen][: max(1, q // 3)]
            center_q = max(1, q - len(priority_subs))
            base_avail = [s for s in base_segs if s in w_seen]
            if base_avail:
                c_start = max(0, (len(base_avail) - center_q) // 2)
                chosen = base_avail[c_start : c_start + center_q]
            else:
                chosen = []
            for ps in priority_subs:
                if ps not in chosen:
                    chosen.append(ps)
        else:
            chosen, _ = _sample_bounded_segments(merged_w, q)

        for item in chosen:
            if item not in selected_set and len(selected) < limit:
                selected_set.add(item)
                selected.append(item)

    # Redistribute any unused capacity (e.g. repeated benign prefix) prioritizing midpoint window
    if len(selected) < limit:
        fill_order = [mid_idx] + [i for i in range(n_win) if i != mid_idx]
        for w_idx in fill_order:
            for item in window_pools[w_idx]:
                if len(selected) >= limit:
                    break
                if item not in selected_set:
                    selected_set.add(item)
                    selected.append(item)

    total_unique_est = len(selected_set)
    for w_pool in window_pools:
        for item in w_pool:
            if item not in selected_set:
                total_unique_est += 1
                break
        if total_unique_est > len(selected):
            break

    was_truncated = bool(any_budget_hit or total_unique_est > len(selected))
    return selected, has_ctrl, has_redir, has_sub, was_truncated


def _inspect_shell_syntax_detailed(
    text: str,
    max_segments: Optional[int] = MAX_COMPOUND_SEGMENTS,
) -> ShellSyntaxMetadata:
    """
    Bounded quote-aware shell syntax inspection across arbitrary string sizes.

    Inputs <= MAX_DIRECT_CONTINUOUS_SPAN (18,432 chars) execute a single streaming
    bounded pass; larger inputs probe at most MAX_INSPECTION_WINDOWS (5) x 4,096-char
    intervals with balanced per-window segment quotas and report is_incomplete=True.
    """
    total_len = len(text)
    if total_len > MAX_DIRECT_CONTINUOUS_SPAN:
        intervals, _ = _compute_bounded_window_intervals(total_len, MAX_DIRECT_INSPECTION_WINDOW)
        slices = [text[s:e] for s, e in intervals]
        bounded, has_ctrl, has_redir, has_sub, was_truncated = _collect_balanced_window_segments(
            slices,
            max_segments=max_segments,
            per_window_pool=512,
        )
        has_any_control = bool(has_ctrl or has_redir or has_sub)
        return ShellSyntaxMetadata(
            segments=tuple(bounded),
            has_command_control=has_ctrl,
            has_redirection=has_redir,
            has_command_substitution=has_sub,
            has_unquoted_control=has_any_control,
            was_truncated=was_truncated,
            is_incomplete=True,
        )

    base_segs, sub_segs, has_ctrl, has_redir, has_sub, hit_budget = _parse_slice_syntax_bounded(
        text,
        max_pool=MAX_STREAM_RETAINED_POOL,
    )
    segments = base_segs + sub_segs

    if max_segments is None:
        bounded = segments
        was_truncated = hit_budget
    else:
        bounded, sampled_truncated = _sample_bounded_segments(segments, max_segments=max_segments)
        was_truncated = bool(hit_budget or sampled_truncated)

    has_any_control = bool(has_ctrl or has_redir or has_sub)
    return ShellSyntaxMetadata(
        segments=tuple(bounded),
        has_command_control=has_ctrl,
        has_redirection=has_redir,
        has_command_substitution=has_sub,
        has_unquoted_control=has_any_control,
        was_truncated=was_truncated,
        is_incomplete=bool(hit_budget),
    )


def inspect_shell_syntax_metadata(
    text: str,
    max_segments: int = MAX_COMPOUND_SEGMENTS,
) -> ShellSyntaxMetadata:
    """
    Inspect shell syntax returning separated redirection, command-control, and
    command-substitution flags along with bounded compound segments.
    """
    return _inspect_shell_syntax_detailed(text, max_segments=max_segments)


def inspect_shell_syntax(
    text: str,
    max_segments: int = MAX_COMPOUND_SEGMENTS,
) -> Tuple[Tuple[str, ...], bool]:
    """
    Backward-compatible wrapper returning ``(segments, has_unquoted_control)``.

    Note: ``has_unquoted_control`` equals ``has_command_control or has_redirection or
    has_command_substitution``. New callers requiring separate redirection vs.
    command-control flags should call ``inspect_shell_syntax_metadata()``.
    """
    meta = _inspect_shell_syntax_detailed(text, max_segments=max_segments)
    return meta.segments, meta.has_unquoted_control


def _compute_bounded_window_intervals(
    total_len: int,
    window_size: int,
    min_overlap: Optional[int] = None,
) -> Tuple[Tuple[Tuple[int, int], ...], bool]:
    """
    Compute bounded inspection intervals covering head, boundary seams, middle, and tail,
    enforcing minimum consecutive overlap before certifying continuous coverage.
    """
    if total_len <= 0:
        return ((0, 0),), True
    if total_len <= window_size:
        return ((0, total_len),), True

    if window_size <= 1:
        overlap = 0
    elif min_overlap is None:
        overlap = min(MIN_WINDOW_OVERLAP, max(1, window_size // 8))
    else:
        overlap = max(0, min(window_size - 1, int(min_overlap)))

    max_step = max(1, window_size - overlap)
    max_continuous_span = window_size + (MAX_INSPECTION_WINDOWS - 1) * max_step

    candidates: List[Tuple[int, int]] = []
    if total_len <= max_continuous_span:
        max_start = total_len - window_size
        n_windows = min(
            MAX_INSPECTION_WINDOWS,
            1 + math.ceil(max_start / max_step),
        )
        denom = max(1, n_windows - 1)
        for k in range(n_windows):
            start = (k * max_start) // denom
            candidates.append((start, min(total_len, start + window_size)))
    else:
        # Beyond continuous 5-window span: probe head, 4096-straddle, midpoint, 3/4, and tail
        half = max(1, window_size // 2)
        candidates = [
            (0, min(total_len, window_size)),
            (max(0, window_size - half), min(total_len, window_size + half)),
            (max(0, (total_len - window_size) // 2), min(total_len, max(0, (total_len - window_size) // 2) + window_size)),
        ]
        if total_len > 3 * window_size:
            q3_start = max(0, (3 * (total_len - window_size)) // 4)
            candidates.append((q3_start, min(total_len, q3_start + window_size)))
        candidates.append((max(0, total_len - window_size), total_len))

    unique_intervals: List[Tuple[int, int]] = []
    for start, end in candidates:
        interval = (start, end)
        if end > start and interval not in unique_intervals:
            unique_intervals.append(interval)
        if len(unique_intervals) >= MAX_INSPECTION_WINDOWS:
            break

    # Require consecutive intervals to overlap by at least `overlap` chars across seams
    sorted_iv = sorted(unique_intervals)
    completely_covered = False
    if sorted_iv and sorted_iv[0][0] == 0:
        merged_end = sorted_iv[0][1]
        if merged_end >= total_len:
            completely_covered = True
        else:
            for s, e in sorted_iv[1:]:
                if e <= merged_end:
                    continue
                if s > merged_end - overlap:
                    break
                merged_end = e
            completely_covered = merged_end >= total_len

    return tuple(unique_intervals), completely_covered


class InputNormalizer:
    """
    Pure Python, safe input normaliser and anomaly extractor for DECEPTRA.

    Produces canonical NFKC and casefolded representations while extracting
    script mixing, invisible character counts, encoding indicators, bounded
    multi-region inspection windows for oversized inputs, and compound segments.
    """

    def __init__(self, max_input_length: int = 4096) -> None:
        """
        Initialize the normaliser.

        Args:
            max_input_length: Maximum allowed character length for primary normalised output.
        """
        self.max_input_length = max(1, int(max_input_length))

    @staticmethod
    def _strip_invisible_and_normalise(slice_text: str) -> Tuple[str, str, str, int]:
        """Strip invisible/bidi characters, apply NFKC, preserve line breaks for splitting, and collapse spaces."""
        invisible_count = 0
        cleaned_chars: List[str] = []
        for ch in slice_text:
            if ch in INVISIBLE_OR_BIDI_CHARS or unicodedata.category(ch) == "Cf":
                invisible_count += 1
            else:
                cleaned_chars.append(ch)
        cleaned_text = "".join(cleaned_chars)
        nfkc_text = unicodedata.normalize("NFKC", cleaned_text)
        normalised_text = re.sub(r"\s+", " ", nfkc_text).strip()
        return normalised_text, nfkc_text, cleaned_text, invisible_count

    @staticmethod
    def _tokenise_safe(normalised_text: str, initial_unclosed: bool) -> Tuple[Tuple[str, ...], bool]:
        """Safely tokenise canonical text with POSIX shlex fallback."""
        has_unclosed_quotes = initial_unclosed
        tokens: Tuple[str, ...] = ()
        if normalised_text:
            try:
                tokens = tuple(shlex.split(normalised_text, posix=True))
            except ValueError as exc:
                if "no closing quotation" in str(exc).lower():
                    has_unclosed_quotes = True
                tokens = tuple(normalised_text.split())
            except Exception:
                has_unclosed_quotes = True
                tokens = tuple(normalised_text.split())
        return tokens, has_unclosed_quotes

    def _collect_segments(
        self, nfkc_texts: List[str]
    ) -> Tuple[Tuple[str, ...], bool, bool, bool, bool]:
        """
        Extract bounded deduplicated shell segments across canonical text slices.

        Single continuous slices use bounded streaming retention before one final
        head+middle+tail sampling; disconnected multi-window slices allocate balanced
        quotas across head, boundary, midpoint, three-quarter, and tail windows.
        Returns (segments, has_segment_truncation, has_command_control, has_redirection, has_command_substitution).
        """
        if not nfkc_texts:
            return (), False, False, False, False

        if len(nfkc_texts) == 1:
            base_segs, sub_segs, has_ctrl, has_redir, has_sub, hit_budget = _parse_slice_syntax_bounded(
                nfkc_texts[0],
                max_pool=MAX_STREAM_RETAINED_POOL,
                normalize_ws=True,
                max_segment_chars=self.max_input_length,
            )
            combined = base_segs + sub_segs
            sampled, sampled_truncated = _sample_bounded_segments(combined, MAX_COMPOUND_SEGMENTS)
            return (
                tuple(sampled),
                bool(hit_budget or sampled_truncated),
                has_ctrl,
                has_redir,
                has_sub,
            )

        sampled, has_ctrl, has_redir, has_sub, truncated = _collect_balanced_window_segments(
            nfkc_texts,
            max_segments=MAX_COMPOUND_SEGMENTS,
            per_window_pool=512,
            normalize_ws=True,
            max_segment_chars=self.max_input_length,
        )
        return (
            tuple(sampled),
            bool(truncated),
            has_ctrl,
            has_redir,
            has_sub,
        )

    def normalise(self, incoming: IncomingInput) -> NormalisedInput:
        """
        Normalise untrusted input and extract security anomaly features.

        Args:
            incoming: Immutable IncomingInput record preserving raw forensic evidence.

        Returns:
            NormalisedInput containing canonical text, anomaly flags, oversized status,
            bounded multi-region inspection windows, and compound shell segments.
        """
        full_raw = incoming.raw_text
        total_len = len(full_raw)
        is_oversized = (total_len > self.max_input_length) or bool(incoming.is_stream_truncated)

        intervals, span_covered = _compute_bounded_window_intervals(total_len, self.max_input_length)

        # Primary window [0 : max_input_length] preserves strict legacy invariants
        head_start, head_end = intervals[0] if intervals else (0, 0)
        head_raw = full_raw[head_start:head_end]
        normalised_text, nfkc_head, _, invisible_count = self._strip_invisible_and_normalise(head_raw)
        if len(normalised_text) > self.max_input_length:
            normalised_text = normalised_text[: self.max_input_length].strip()
        casefolded_text = normalised_text.casefold()

        has_unclosed_quotes = check_unclosed_quotes(head_raw)
        tokens, has_unclosed_quotes = self._tokenise_safe(normalised_text, has_unclosed_quotes)
        has_mixed_scripts = any(is_mixed_script_token(token) for token in tokens)
        has_hex_encoding = bool(HEX_OR_ESCAPE_PATTERN.search(head_raw))
        has_base64_artifacts = bool(BASE64_PATTERN.search(head_raw))

        inspection_windows: List[str] = []
        nfkc_slices_for_segments: List[str] = [nfkc_head]
        covered_cursor = head_end

        if is_oversized and len(intervals) > 1:
            for s, e in intervals[1:]:
                win_raw = full_raw[s:e]
                win_norm, win_nfkc, _, _ = self._strip_invisible_and_normalise(win_raw)
                if len(win_norm) > self.max_input_length:
                    win_norm = win_norm[: self.max_input_length].strip()
                if win_norm and win_norm != normalised_text and win_norm not in inspection_windows:
                    inspection_windows.append(win_norm)
                nfkc_slices_for_segments.append(win_nfkc)

                win_tokens, _ = self._tokenise_safe(win_norm, False)
                if any(is_mixed_script_token(tok) for tok in win_tokens):
                    has_mixed_scripts = True
                if HEX_OR_ESCAPE_PATTERN.search(win_raw):
                    has_hex_encoding = True
                if BASE64_PATTERN.search(win_raw):
                    has_base64_artifacts = True
                if e > covered_cursor:
                    novel_slice = full_raw[max(s, covered_cursor) : e]
                    _, _, _, novel_invis = self._strip_invisible_and_normalise(novel_slice)
                    invisible_count += novel_invis
                    covered_cursor = e

        # Within the continuous overlapping span (<= 18,432 chars at W=4096), parse a single
        # continuous NFKC slice so segments across window boundaries are neither split nor double-sampled.
        if span_covered and len(nfkc_slices_for_segments) > 1:
            _, nfkc_continuous, _, _ = self._strip_invisible_and_normalise(full_raw)
            segment_sources = [nfkc_continuous]
        else:
            segment_sources = nfkc_slices_for_segments

        (
            compound_segments,
            has_segment_truncation,
            has_command_control,
            has_redirection,
            has_command_substitution,
        ) = self._collect_segments(segment_sources)
        has_complete_coverage = bool(
            span_covered
            and not incoming.is_stream_truncated
            and not incoming.is_incomplete_stream
            and not has_segment_truncation
        )

        return NormalisedInput(
            raw_reference=incoming,
            normalised_text=normalised_text,
            casefolded_text=casefolded_text,
            tokens=tokens,
            stripped_invisible_count=invisible_count,
            has_mixed_scripts=has_mixed_scripts,
            has_unclosed_quotes=has_unclosed_quotes,
            has_base64_artifacts=has_base64_artifacts,
            has_hex_encoding=has_hex_encoding,
            is_oversized=is_oversized,
            inspection_windows=tuple(inspection_windows),
            compound_segments=compound_segments,
            has_complete_coverage=has_complete_coverage,
            has_segment_truncation=has_segment_truncation,
            has_command_control=has_command_control,
            has_redirection=has_redirection,
            has_command_substitution=has_command_substitution,
        )
