"""#721: the per-unit budget for assembled enhanced code.

Every dependency inliner (the C and JavaScript generators in both directions,
the Swift, Rust and Go generators upstream-only) concatenated the primary code
with every inlined dependency and caller it found, with an included-code set as
the only dedup — no byte cap, no count cap, no truncation marker. One campaign
dataset inflated 34.2x (725 KB of extracted bodies became 24.8 MB of assembled
``primary_code``), and because analyze has no input cap of its own the inflated
payload is paid at the analyze stage — up to the provider's context ceiling,
where the overflow errors re-occur on every resume.

This module is the one budget every generator shares:

- ``DEFAULT_MAX_ENHANCED_CODE_CHARS`` — the default budget, deliberately the
  same number as ``utilities.agentic_enhancer.agent.MAX_PROMPT_CHARS`` (the
  #291 cap on the inlined unit code at the verify side): one number for "what
  one prompt may carry" across the pipeline. The owner tunes it per generator
  through the ``max_enhanced_chars`` option; ``0`` or a negative value disables
  the budget.
- :func:`budget_chunks` — the shared selection: the primary chunk is always
  kept (truncated only when it alone exceeds the budget); the remaining chunks
  are included in order while the whole fits; the first chunk that does not
  fit ends the selection (deterministic, no skipping ahead), and an explicit
  truncation marker is appended as its own boundary-separated part so the
  consumer's boundary split keeps it out of the "analyze this function" block.
  The budget bounds the primary plus the included parts; the marker (one
  boundary and one line) is the disclosure riding on top of it, so an assembled
  text is at most the budget plus one boundary plus the marker line. A "char"
  is a Unicode code point everywhere: Python measures code points, the Go copy
  measures runes and cuts on a rune boundary, the JavaScript copy measures and
  cuts between code points. A budget smaller than the marker line itself leaves
  no room for code (the primary is cut to nothing); use ``0`` to disable instead.
- Reach: every generator reads the ``max_enhanced_chars`` option (JavaScript:
  ``maxEnhancedChars``), every standalone pipeline entry point that exposes
  ``--depth`` exposes ``--max-enhanced-chars`` and forwards it, and the Go
  parser binary takes ``-max-enhanced-chars``.
- :func:`truncation_marker` — the marker text. Every generator renders the
  same sentence (the JavaScript and Go generators carry the literal and a
  parity test pins them to this module).

The generators build their own chunks (per-function for C/JavaScript/Go, per-file
for Swift/Rust — each already carrying its leading file boundary) and call
:func:`budget_chunks`; the included chunk labels give ``files_included`` so the
file list never names a dependency whose code was omitted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

DEFAULT_MAX_ENHANCED_CODE_CHARS = 60_000
MAX_ENHANCED_CODE_CHARS_OPTION = "max_enhanced_chars"

# The marker is one line; its length varies with the omitted count and the budget,
# so the selection reserves room for the longest form before the count is known.
_MARKER_ROOM = 160


# The disclosure sentence truncation_marker produces, matched as a whole line so a
# cap can carry it across its cut (#927).
_DISCLOSURE_LINE_RE = re.compile(
    r"^\.\.\. \[enhanced code truncated at [0-9]+ chars: [^\n]*\(#721\)\]$", re.MULTILINE
)


def cap_keeping_disclosure(text: str, limit: int, marker: str = "\n... (truncated)") -> str:
    """Cap ``text`` at ``limit`` the way the prompt builders always have (a cut and
    ``marker``), but when the text carries the #721 disclosure line, keep its LAST
    occurrence after the marker.

    #927: an assembly may run one file boundary past its budget, and the prompt
    caps cut exactly there - the disclosure that said what the assembler omitted
    was the text they removed, replaced by a generic "(truncated)". The enhance
    loop caps a primary whose disclosure is its last line; the verify stage caps
    the same primary with the agent's include parts appended AFTER the disclosure,
    so the line can sit mid-text - the last occurrence is the one kept."""
    if len(text) <= limit:
        return text
    disclosure = _DISCLOSURE_LINE_RE.findall(text)
    keep = f"\n{disclosure[-1]}" if disclosure else ""
    cut = limit - len(marker) - len(keep)
    if disclosure:
        start = text.rfind(disclosure[-1])
        if start < cut < start + len(disclosure[-1]):
            # the cut would have landed inside the kept line: cut before it instead
            cut = start
    head = text[:cut]
    if disclosure:
        head = head.rstrip("\n")
    return head + marker + keep


def truncation_marker(omitted: int, budget: int, primary_truncated: bool = False) -> str:
    """The one marker sentence every generator appends (also a literal in the
    JavaScript and Go generators; parity tests pin them to this text)."""
    what = "the primary code was truncated" if primary_truncated else f"{omitted} dependency part(s) omitted"
    return f"... [enhanced code truncated at {budget} chars: {what} (#721)]"


@dataclass
class BudgetResult:
    included: List[Tuple[str, Optional[str]]]
    omitted: int
    marker: Optional[str]
    primary_truncated: bool


def budget_chunks(chunks: Sequence[Tuple[str, Optional[str]]], max_chars: int,
                  boundary: str) -> BudgetResult:
    """Select the chunks that fit the budget.

    ``chunks`` is the ordered list of ``(text, file_path_or_None)`` parts: the
    first is the primary (no leading boundary), every later chunk already carries
    its leading boundary. ``boundary`` is the separator the caller uses; the
    marker is returned as ``boundary + marker`` text in ``marker`` (None when
    nothing was omitted), to be appended after the included chunks.
    """
    if max_chars is None or max_chars <= 0 or not chunks:
        return BudgetResult(list(chunks), 0, None, False)
    primary, primary_file = chunks[0]
    if len(primary) > max_chars:
        marker = truncation_marker(0, max_chars, primary_truncated=True)
        room = max_chars - len(boundary) - len(marker)
        if room < 0:
            room = max(0, min(room, max_chars))
        return BudgetResult([(primary[:room], primary_file)], len(chunks) - 1,
                            boundary + marker, True)
    # Pass 1: does everything fit the budget as stated? Then the assembly is
    # byte-identical to the unbudgeted render and carries no marker — the
    # reserve for the marker must not shrink an assembly that already fits.
    total = sum(len(text) for text, _ in chunks)
    if total <= max_chars:
        return BudgetResult(list(chunks), 0, None, False)
    # Pass 2: something must be omitted, so room is reserved for the marker
    # line and the remaining chunks are included while they fit.
    limit = max_chars - _MARKER_ROOM
    included = [chunks[0]]
    total = len(primary)
    omitted = 0
    for text, file_path in chunks[1:]:
        if total + len(text) <= limit:
            included.append((text, file_path))
            total += len(text)
        else:
            omitted = len(chunks) - len(included)
            break
    marker = truncation_marker(omitted, max_chars)
    return BudgetResult(included, omitted, boundary + marker, False)


def assemble_budgeted_parts(func_data: dict, upstream_deps: list, downstream_callers: list,
                             boundary: str, max_chars: int, neutralize) -> tuple:
    """The C-shaped assembler (C, PHP, Ruby, Python): per-function parts, an
    included-code set as the dedup, every part neutralized before joining.

    Returns ``(text, included_upstream, included_downstream)``; the primary
    always comes first and is truncated only when it alone exceeds the budget.
    """
    included_code: set = {func_data.get('code', '')}
    chunks: list = [(neutralize(func_data.get('code', '')), func_data.get('file_path', ''))]
    upstream_chunks: list = []
    for dep in upstream_deps:
        dep_code = dep.get('code', '')
        if dep_code and dep_code not in included_code:
            upstream_chunks.append((dep, boundary + neutralize(dep_code)))
            included_code.add(dep_code)
    caller_chunks: list = []
    for caller in downstream_callers:
        caller_code = caller.get('code', '')
        if caller_code and caller_code not in included_code:
            caller_chunks.append((caller, boundary + neutralize(caller_code)))
            included_code.add(caller_code)
    ordered = [chunks[0]]
    ordered += [(text, dep.get('file_path', '')) for dep, text in upstream_chunks]
    ordered += [(text, caller.get('file_path', '')) for caller, text in caller_chunks]
    result = budget_chunks(ordered, max_chars, boundary)
    kept_texts = [t for t, _ in result.included[1:]]
    included_up = [dep for dep, text in upstream_chunks if text in kept_texts]
    included_down = [caller for caller, text in caller_chunks if text in kept_texts]
    text = ''.join(t for t, _ in result.included)
    if result.marker:
        text += result.marker
    return text, included_up, included_down


def max_enhanced_chars_from(options: Optional[dict]) -> int:
    """The per-generator option read (``max_enhanced_chars``); the shared default
    when absent."""
    if not options:
        return DEFAULT_MAX_ENHANCED_CODE_CHARS
    value = options.get(MAX_ENHANCED_CODE_CHARS_OPTION, DEFAULT_MAX_ENHANCED_CODE_CHARS)
    if not isinstance(value, int) or isinstance(value, bool):
        return DEFAULT_MAX_ENHANCED_CODE_CHARS
    return value
