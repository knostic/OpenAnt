"""#952: a Swift hook name wrapped in backticks seeds through the hook families.

Before: the extractor reports the declared name as written (``func `viewDidLoad```
arrives as ``\\`viewDidLoad\\```), the family rules compared the bare name and
never matched, and the declaration guard compared the bare name against code that
still carried the backticks and rejected the method - the unit was never a seed.
"""
import pathlib
import sys

_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities.agentic_enhancer.entry_point_detector import is_swift_framework_hook  # noqa: E402


def _unit(name, code):
    return {"id": f"a.swift:{name}", "name": name, "file_path": "a.swift", "unit_type": "function",
            "code": code, "start_line": 3, "end_line": 5}


def _hook(unit):
    """The family rule itself (is_swift_framework_hook) is the surface the issue
    names: the extractor's declared name, read against the hook families."""
    return is_swift_framework_hook(unit)


BT = "`viewDidLoad`"
BACKTICKED = _unit(BT, f"override func {BT}() {{\n    super.viewDidLoad()\n}}")
BARE_CODE_BACKTICKED = _unit("viewDidLoad", f"override func {BT}() {{\n}}")
PLAIN = _unit("viewDidLoad", "override func viewDidLoad() {\n}")


def test_a_backtick_wrapped_name_seeds_through_the_hook_family():
    # the family rule itself, called on the unit as the extractor reports it
    assert is_swift_framework_hook(BACKTICKED), "the backtick-wrapped name is a hook seed"


def test_a_bare_name_with_backticked_code_passes_the_declaration_guard():
    assert _hook(BARE_CODE_BACKTICKED)


def test_a_plain_hook_still_seeds_and_a_backticked_non_hook_does_not():
    assert _hook(PLAIN)
    assert not _hook(_unit("`notAHook`", "func `notAHook`() {}"))


def test_a_backticked_argument_label_still_matches_the_labeled_hook_family():
    """The r1 catch: the labeled-hook rule reads the signature labels with the
    same as-written spelling - backticked labels are normalized too."""
    unit = _unit("prepare", "func prepare(`for` segue: UIStoryboardSegue, sender: Any?) {}")
    unit["signature"] = ["`for`", "sender"]
    assert is_swift_framework_hook(unit), unit
