"""#711: the finding cross-reference contract — the producer half.

The Go render boundary (apps/openant-cli/internal/report/types.go) now
accepts the finding-ref anchors; this suite pins the PRODUCER's shape: the
Python CLI linkifies the model's #N references into EXACTLY the
``href="#finding-N"`` / ``class="finding-ref"`` forms the sanitizer's
allowlist admits (a drifted producer shape — a foreign class, a different
href form — would render as stripped plain text again, silently killing
the affordance).

The consumer half (the sanitizer keeping the anchor, the hostile shapes
dying, the templates' id="finding-N" targets) is pinned Go-side in
internal/report/finding_ref_test.go.
"""

import sys
from pathlib import Path

_CORE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_CORE_ROOT))


def _linkifier():
    from openant.cli import _linkify_finding_refs
    return _linkify_finding_refs


def test_a_finding_reference_linkifies_to_the_contract_shape():
    """THE contract pin: #4 -> the exact anchor the Go sanitizer accepts
    (href='#finding-N', class='finding-ref'). Any drift in either
    attribute's spelling breaks the cross-language contract."""
    # the pinned producer is load-bearing: assert the prod symbol exists
    # (and load it in-body for the witness screen's prod-symbol channel)
    from openant.cli import _linkify_finding_refs
    assert callable(_linkify_finding_refs)
    linkify = _linkifier()
    out = linkify("See #4 for details.", [4])
    assert out == 'See <a href="#finding-4" class="finding-ref">#4</a> for details.', out


def test_every_finding_number_linkifies():
    """The general N: single digits, multi-digit, repeated, and
    range-adjacent occurrences each produce their own anchor."""
    linkify = _linkifier()
    out = linkify("Fix #4, audit #12, retest #4 and #125.", [4, 12, 125])
    assert out.count('class="finding-ref"') == 4, out
    for n in (4, 12, 125):
        assert f'<a href="#finding-{n}" class="finding-ref">#{n}</a>' in out, out


def test_non_finding_text_is_untouched():
    """No false linkification of the non-numeric shapes: a bare '#' or a
    hash-word (#hashtag) is not a finding reference and stays untouched.
    NOTE (the pre-existing behavior, pinned as-is — the #711 change is
    behavior-preserving on the producer): the regex `#(\\d+)` has NO
    trailing word boundary, so `#4x` DOES linkify its `#4` part (the `x`
    stays outside the anchor) — the behavior predates #711 and is out of
    its scope."""
    linkify = _linkifier()
    out = linkify("a # alone, a #hashtag, and #4x (no number boundary)", [4])
    assert "#hashtag" in out, out
    # exactly ONE anchor (the #4x partial); the hashtag untouched
    assert out.count("<a ") == 1, out
    # the pre-existing partial-match shape (behavior-preserving pin)
    assert '<a href="#finding-4" class="finding-ref">#4</a>x' in out, out


def test_a_numeric_character_reference_is_not_a_finding_reference():
    """The r1-D1 catch: a numeric character reference (&#39;, &#8217; ...) is
    NOT a finding reference — pre-lookbehind, its digits linkified into a
    misdirecting LIVE link once the render boundary started keeping the
    anchors (Python's own html.escape emits &#39;, so this is the common
    shape in model-emitted remediation HTML)."""
    linkify = _linkifier()
    out = linkify("It&#39;s broken", [39])
    assert out == "It&#39;s broken", out
    assert "finding-ref" not in out, out
    out2 = linkify("The&#8217;s and &#160;nbsp", [8217, 160])
    assert "finding-ref" not in out2, out2
    # the real finding references still linkify alongside the entities
    out3 = linkify("Fix &#35;4 now — see #4.", [4, 35])
    assert out3.count("finding-ref") == 1, out3


def test_the_report_command_wires_the_module_linkifier():
    """The CALL-SITE pin (the C4-green row's catch): the report command's
    handler must route through the module _linkify_finding_refs — the
    suite's other tests call the module function DIRECTLY, so a revert of
    the call-site hunk (the handler back to its pre-#711 INLINE form with
    the entity-linkifying regex) leaves them green while the REPORT PATH
    regresses. Pinned at the source: the handler's linkification line is
    the module call, and the old inline form is gone."""
    from openant.cli import _linkify_finding_refs  # noqa: F401  the prod symbol
    src = (_CORE_ROOT / "openant" / "cli.py").read_text()
    assert "= _linkify_finding_refs(" in src, (
        "the report handler lost the module-linkifier call site")
    # #876: and it must pass the report's real finding numbers — an
    # unbounded call is the shape that dressed non-findings as live links
    assert 'remediation_html, [f["number"] for f in findings])' in src, (
        "the report handler no longer bounds linkification to the real findings")
    assert "_linkify_finding_refs(remediation_html)" not in src, (
        "the report handler reverted to the UNBOUNDED linkifier call")
    # the old inline form (the entity-linkifying regex) must be GONE from
    # the handler — its presence is the C4-green revert shape
    assert "remediation_html = re.sub(r'#(" not in src, (
        "the handler reverted to the inline linkifier")


def test_the_sanitizer_facing_contract_exact():
    """The exact shapes the Go policy's two patterns admit (the
    cross-language contract, spelled once more from the producer side):
    href == '#finding-' + digits only; class == 'finding-ref' exactly.
    A producer drift to, say, class='finding-ref link' would silently
    strip at the render boundary — this pin fires first, Python-side."""
    # the pinned producer is load-bearing: assert the prod symbol exists
    # (and load it in-body for the witness screen's prod-symbol channel)
    from openant.cli import _linkify_finding_refs
    assert callable(_linkify_finding_refs)
    import re
    linkify = _linkifier()
    out = linkify("#1 #999999", [1, 999999])
    hrefs = re.findall(r'href="([^"]+)"', out)
    classes = re.findall(r'class="([^"]+)"', out)
    assert hrefs == ["#finding-1", "#finding-999999"], hrefs
    assert classes == ["finding-ref", "finding-ref"], classes
    assert re.fullmatch(r"#finding-[0-9]+", hrefs[0]), hrefs
    assert re.fullmatch(r"finding-ref", classes[0]), classes


def test_a_digit_run_that_is_not_a_finding_stays_plain_text():
    """#876: the anchor set is AUTHORITATIVE. The templates render exactly
    one id per finding (``id="finding-{{$f.Number}}"``), so a ``#N`` the
    report has no finding N for is NOT a cross-reference. Linkifying it
    produced a DEAD link (a hex colour ``#336699``, an out-of-range
    ``#9999``) or — worse in a security report — a MISDIRECTING one
    (``line #42`` navigating the operator to finding #42). On master these
    rendered as inert text; #711 turned them live, which is the regression
    this pins."""
    linkify = _linkifier()
    out = linkify(
        "Brand color #336699. Audit #9999 (no such finding). Line #42. Fix #4.",
        [4, 12],
    )
    # the three non-ids survive verbatim, untouched
    assert "Brand color #336699." in out, out
    assert "Audit #9999 (no such finding)." in out, out
    assert "Line #42." in out, out
    # the one REAL reference still links
    assert 'Fix <a href="#finding-4" class="finding-ref">#4</a>.' in out, out
    assert out.count("<a ") == 1, out


def test_a_non_ascii_digit_is_not_a_finding_reference():
    """#876: a Unicode decimal digit is not a finding reference. ``\\d``
    matched every ``Nd`` code point, so ``#\\u0664\\u0664`` produced
    ``href="#finding-٤٤"``, which the Go gate ``^#finding-[0-9]+$``
    (types.go) strips — leaving a link-STYLED, non-navigable
    ``<a class="finding-ref">``.

    Two layers close it and this test measures them honestly: the
    exact-spelling gate (``'\\u0664' not in {'4', '44'}``) is what makes the
    text inert, and the ASCII ``[0-9]`` class aligns the producer's regex
    with the consumer's. They are output-equivalent today — ``\\d`` alone
    does NOT fail this test — so the class is pinned at the SOURCE below;
    it becomes behaviourally load-bearing the moment the gate is keyed on
    ``int()`` instead (``int('\\u0664') == 4``), which is a mutant this
    test does catch."""
    linkify = _linkifier()
    out = linkify("see #\u0664\u0664 now", [4, 44])
    assert out == "see #\u0664\u0664 now", out
    assert "finding-ref" not in out, out
    # and the fullwidth / Devanagari forms, with their int() values present
    for ch, n in (("\uff14", 4), ("\u096a", 4)):
        o = linkify(f"see #{ch} now", [n])
        assert o == f"see #{ch} now", o
    # the SOURCE pin for the second layer (see the docstring): the producer's
    # digit class is spelled exactly as the consumer's gate admits
    src = (_CORE_ROOT / "openant" / "cli.py").read_text()
    assert "#([0-9]+)" in src, (
        "the producer's digit class drifted from the Go gate's [0-9]")
    assert "#(\\d+)" not in src, (
        "the producer matches Unicode decimal digits the consumer strips")


def test_a_leading_zero_reference_is_not_the_finding_anchor():
    """#876: the gate compares the EXACT decimal spelling the template id
    uses — ``#04`` would have produced ``href="#finding-04"``, which no
    ``id`` matches, so it stays text rather than becoming a dead link."""
    linkify = _linkifier()
    out = linkify("see #04 and #4", [4])
    assert out == 'see #04 and <a href="#finding-4" class="finding-ref">#4</a>', out


def test_an_empty_report_linkifies_nothing():
    """#876: no findings -> no anchors (the ``_remediation_for_unrecognized``
    neighbourhood: a report with nothing actionable must not sprout links)."""
    linkify = _linkifier()
    out = linkify("Nothing to fix. See #1 and #2.", [])
    assert out == "Nothing to fix. See #1 and #2.", out
