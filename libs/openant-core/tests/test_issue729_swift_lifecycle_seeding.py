"""#729: Swift lifecycle hooks seed structurally; the bare ``gets`` no longer
seeds from a comment.

Before #729 a Swift app's lifecycle roots (the ``application(_:didFinish
LaunchingWithOptions:)`` / ``applicationWillTerminate`` family) existed only
as LLM signals promoted at the ``high`` tier (#345's pinned default), so a
signal that flipped or was not emitted under prompt drift pruned the seed
with its closure — the structural detector had no lifecycle idiom. And the
Ruby stdin heuristic ``\\bgets\\b`` lived in lists that are not language-
scoped, so the English verb in a comment of any language seeded the unit
(the documented accident; live corpus hits in swift-jpeg units) — and a
false FIRST seed silently prunes every unit the zero-seed keep-all net
previously kept.

The witnesses drive the REAL Swift pipeline (the tree-sitter extractor, the
call graph, the real detector and reachability filter) and the real detector
over its own rows; the reachability-safe controls pin the Ruby and C forms.
"""
import json
import pathlib
import subprocess
import sys

import pytest

pytest.importorskip("tree_sitter_swift", reason="the Swift pipeline witnesses need the tree-sitter-swift grammar")


_CORE = pathlib.Path(__file__).resolve().parents[1]
if str(_CORE) not in sys.path:
    sys.path.insert(0, str(_CORE))

from utilities.agentic_enhancer.entry_point_detector import (  # noqa: E402
    EntryPointDetector, classify_seeds)


def _run_swift(tmp_path, files, level="reachable"):
    fix = tmp_path / "fixture"
    fix.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        (fix / rel).write_text(text)
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-B", "-m", "parsers.swift.test_pipeline", str(fix),
                        "--output", str(out), "--processing-level", level],
                       cwd=str(_CORE), capture_output=True, text=True)
    assert r.returncode == 0, f"the Swift parse failed: {r.stderr[-600:]}"
    dataset = json.loads((out / "dataset.json").read_text())
    functions = json.loads((out / "call_graph.json").read_text())["functions"]
    return dataset, functions, json.loads((out / "dataset.json").read_text()).get("metadata", {})


def _reasons(functions, fid):
    det = EntryPointDetector(functions, {})
    return det._get_entry_point_reasons(functions[fid])


APP_WITH_COMMENT_GETS = '''import UIKit

final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        return true
    }

    func applicationWillTerminate(_ application: UIApplication) {
        // this hook gets called when the app exits
    }
}

func formatLog(_ line: String) -> String {
    return line.uppercased()
}
'''

COMMENT_ONLY_GETS = '''import Foundation

final class Tokenizer {
    func next(_ s: String) -> String? {
        // the parser gets the next token from the stream
        return s.split(separator: " ").first.map(String.init)
    }
}

static func main() {
    print("hi")
}

func unusedHelper() -> Int { 1 }
'''


# --- leg 1: Swift lifecycle hooks are structural seeds ------------------------

def test_swift_lifecycle_hooks_survive_as_structural_seeds(tmp_path):
    """The REAL Swift pipeline at --processing-level reachable: both lifecycle
    hooks are analyzed (structural seeds), the uncalled helper is pruned as
    dead, and the record counts the hooks as structural — not incidental."""
    dataset, functions, meta = _run_swift(tmp_path, {"App.swift": APP_WITH_COMMENT_GETS})
    ids = {u["id"] for u in dataset["units"]}
    assert "App.swift:AppDelegate.application" in ids, sorted(ids)
    assert "App.swift:AppDelegate.applicationWillTerminate" in ids, sorted(ids)
    assert not any("formatLog" in i for i in ids), sorted(ids)        # the dead control stays pruned
    reasons = _reasons(functions, "App.swift:AppDelegate.application")
    assert "name:swift_framework_hook" in reasons, reasons
    term = _reasons(functions, "App.swift:AppDelegate.applicationWillTerminate")
    assert "name:swift_framework_hook" in term, term
    assert not any(r.startswith("input_pattern") for r in term), term   # the comment no longer seeds
    rf = meta.get("reachability_filter") or {}
    assert rf.get("structural_entry_points", 0) >= 2, rf
    det = EntryPointDetector(functions, {})
    det.detect_entry_points()
    structural, incidental = classify_seeds(det.entry_point_details)
    assert structural == 2 and incidental == 0, (structural, incidental, det.entry_point_details)


def test_a_swift_scene_hook_seeds_by_its_selector(tmp_path):
    """The scene-cycle selector (``scene(_:willConnectTo:options:)`` — name
    ``scene`` + the label) is a lifecycle seed on the extractor's own rows."""
    src = '''import UIKit

final class AppDelegate: UIResponder, UIApplicationDelegate {}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: [String: Any]) {
        // no-op
    }
}
'''
    _, functions, _ = _run_swift(tmp_path, {"Scene.swift": src})
    scene = [fid for fid in functions if "SceneDelegate.scene" in fid]
    assert scene, list(functions)
    assert "name:swift_framework_hook" in _reasons(functions, scene[0]), _reasons(functions, scene[0])


def test_a_same_named_method_in_another_language_is_never_a_framework_hook():
    from utilities.agentic_enhancer.entry_point_detector import is_swift_framework_hook
    assert not is_swift_framework_hook({"name": "applicationWillTerminate", "file_path": "app.py"})
    assert not is_swift_framework_hook({"name": "application", "file_path": "App.m"})
    assert is_swift_framework_hook({"name": "application", "file_path": "App.swift"})
    assert is_swift_framework_hook({"name": "applicationWillTerminate", "language": "Swift"})
    assert is_swift_framework_hook({"name": "sceneDidBecomeActive", "file_path": "Scene.swift"})
    # the prefixes are the delegate families only — a non-hook is never seeded
    assert not is_swift_framework_hook({"name": "applyTheme", "file_path": "Theme.swift"})
    assert not is_swift_framework_hook({"name": "scenery", "file_path": "Stage.swift"})


DEEP_LINK_APP = '''import UIKit

final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        return true
    }

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        return DeepLinkRouter().route(url)
    }

    func application(_ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any],
                     fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
        PushHandler().handle(userInfo)
    }
}

final class DeepLinkRouter {
    func route(_ url: URL) -> Bool { true }
}

final class PushHandler {
    func handle(_ payload: [String: Any]) { }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: [String: Any]) { }
    func sceneDidBecomeActive(_ scene: UIScene) { }
    func windowScene(_ windowScene: UIWindowScene, didUpdateCoordinatePair coordinatePair: UICoordinatePair, for window: UIWindow) { }
}

final class NotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        NotificationRouter().routeNotification(response)
    }
}

final class NotificationRouter {
    func routeNotification(_ response: UNNotificationResponse) { }
}

final class PushRegistryDelegate: NSObject, PKPushRegistryDelegate {
    func pushRegistry(_ registry: PKPushRegistry, didReceiveIncomingPushWith payload: PKPushPayload, for type: PKPushType) {
        VoIPHandler().handleVoIP(payload)
    }
}

final class VoIPHandler {
    func handleVoIP(_ payload: PKPushPayload) { }
}

final class ShareExtension: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) { ShareHandler().handleShare(context) }
}

final class ShareHandler {
    func handleShare(_ context: NSExtensionContext) { }
}

final class Container {
    // a computed property named like a delegate selector: an accessor row,
    // never a hook (r2-F2)
    var scene: Int { return 0 }
}

final class Session {
    func refresh() { }
}
'''


def test_the_whole_delegate_family_survives_the_first_seed(tmp_path):
    """r1-F1 / r2-F1: the covered hooks are the FIRST seeds, so the zero-seed
    keep-all net is off — every framework-invoked root family must then be a
    seed too, or the deep-link sink, the push handler, the notification router,
    the VoIP handler, the extension's handler and the window-scene hook are
    pruned as orphans (the base kept everything through the net). An accessor
    row named like a selector is NOT a seed (r2-F2)."""
    dataset, functions, meta = _run_swift(tmp_path, {"App.swift": DEEP_LINK_APP})
    ids = {u["id"] for u in dataset["units"]}
    assert "App.swift:AppDelegate.application" in ids, sorted(ids)
    assert any("open" in i for i in ids if "AppDelegate" in i), sorted(ids)   # application(_:open:options:)
    assert "App.swift:DeepLinkRouter.route" in ids, sorted(ids)            # the deep-link sink survives
    assert any("didReceiveRemoteNotification" in i for i in ids), sorted(ids)   # the push selector (uncovered at the partial list)
    assert "App.swift:PushHandler.handle" in ids, sorted(ids)              # reached only through the push selector
    assert "App.swift:SceneDelegate.sceneDidBecomeActive" in ids, sorted(ids)
    assert "App.swift:SceneDelegate.windowScene" in ids, sorted(ids)
    assert "App.swift:NotificationDelegate.userNotificationCenter" in ids, sorted(ids)
    assert "App.swift:NotificationRouter.routeNotification" in ids, sorted(ids)
    assert "App.swift:PushRegistryDelegate.pushRegistry" in ids, sorted(ids)
    assert "App.swift:VoIPHandler.handleVoIP" in ids, sorted(ids)
    assert "App.swift:ShareExtension.beginRequest" in ids, sorted(ids)
    assert "App.swift:ShareHandler.handleShare" in ids, sorted(ids)
    assert not any("Session.refresh" in i for i in ids), sorted(ids)       # the dead control stays pruned
    det = EntryPointDetector(functions, {})
    det.detect_entry_points()
    structural, incidental = classify_seeds(det.entry_point_details)
    # 3 application + 3 scene/window selectors + userNotificationCenter + pushRegistry + beginRequest
    assert structural == 9 and incidental == 0, (structural, incidental, det.entry_point_details)
    # the accessor row named like a selector is never a seed
    accessor = [fid for fid in functions if "Container.scene" in fid]
    assert accessor and det._get_entry_point_reasons(functions[accessor[0]]) == [], accessor


USER_DELEGATE_NAMES = '''protocol FrameSink {
    func didReceive(frame: Data)
}

final class Logger: FrameSink {
    func didReceive(frame: Data) { Formatter().format(frame) }
}

final class HTTPClient {
    func beginRequest(url: URL) { }
}

final class Formatter {
    func format(_ frame: Data) { }
}

final class Store {
    func save() { }
}
'''


def test_user_named_did_receive_and_begin_request_do_not_flip_the_keep_all_net(tmp_path):
    """r3-F1: a user class's own didReceive(frame:) / beginRequest(url:) are
    not framework hooks — in a zero-seed Swift library the keep-all net must
    stay on (every unit kept, loudly), not be flipped to a silent prune."""
    dataset, functions, meta = _run_swift(tmp_path, {"Socket.swift": USER_DELEGATE_NAMES})
    ids = {u["id"] for u in dataset["units"]}
    assert len(ids) == len(functions) and "Socket.swift:Store.save" in ids, sorted(ids)
    det = EntryPointDetector(functions, {})
    det.detect_entry_points()
    assert det.entry_points == set(), det.entry_point_details
    rf = meta["reachability_filter"]
    assert rf.get("entry_points", 0) == 0 and rf.get("keep_all") is True if "keep_all" in rf else rf.get("entry_points", 0) == 0, rf


def test_a_prefix_named_getter_is_not_a_framework_hook_but_a_no_arg_callback_is(tmp_path):
    """The final audit's C729-02: the accessor guard applies to the prefix
    branch too — a ``var sceneCount: Int`` getter (the extractor's method row
    whose code is the getter body) never seeds, while the zero-argument
    ``applicationDidReceiveMemoryWarning()`` callback (its code starts with
    ``func``) still does."""
    src = '''import UIKit

final class Settings {
    var sceneCount: Int { return 0 }
    func helper() -> Int { return sceneCount }
}

final class AppDelegate: UIResponder, UIApplicationDelegate {
    func applicationDidReceiveMemoryWarning() { }
    @objc func applicationDidFinishLaunching() { }
    override func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: [String: Any]) { }
    @available(iOS 13.0, *)
    public func application(_ application: UIApplication,
                            didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool { return true }
}
'''
    dataset, functions, meta = _run_swift(tmp_path, {"Settings.swift": src})
    det = EntryPointDetector(functions, {})
    det.detect_entry_points()
    getter = [fid for fid in functions if "Settings.sceneCount" in fid][0]
    assert det._get_entry_point_reasons(functions[getter]) == [], functions[getter]
    assert "Settings.swift:Settings.helper" not in det.entry_points
    # the delta audit's C729-D01: a comment between func and the name or between
    # the name and its parenthesis is still a declaration of the hook
    for code in ("func /* why */ scene(_ s: UIScene, willConnectTo x: Int) { }",
                 "func scene /* why */ (_ s: UIScene, willConnectTo x: Int) { }",
                 "func scene\n(_ s: UIScene) { }",
                 "func // why\nscene(_ s: UIScene) { }",
                 "func scene // why\n(_ s: UIScene) { }"):
        assert "name:swift_framework_hook" in det._get_entry_point_reasons(
            {"name": "scene", "file_path": "Scene.swift", "parameters": ["s"], "signature": ["_", "willConnectTo"], "code": code}), code
    # r8-F1: a run of comments before a non-matching tail must not backtrack
    # exponentially (28 comments: the lazy form takes ~10 s here and FAILS the
    # bound instead of hanging — the ledger's unclassified-timeout shape);
    # r8-F2: funcscene( is not a declaration of scene
    import time
    _t = time.perf_counter()
    # separated runs and a slash banner are the exponential shapes (r13)
    assert det._get_entry_point_reasons({"name": "scene", "file_path": "Scene.swift", "code": "func " + "/**/" * 28 + " x"}) == []
    assert det._get_entry_point_reasons({"name": "scene", "file_path": "Scene.swift", "code": "func " + "// x\n" * 28 + " x"}) == []
    assert det._get_entry_point_reasons({"name": "scene", "file_path": "Scene.swift", "code": "func " + "/" * 200 + " x"}) == []
    assert time.perf_counter() - _t < 2.0
    assert det._get_entry_point_reasons({"name": "scene", "file_path": "Scene.swift", "parameters": ["s"], "signature": ["_"],
                                         "code": "funcscene(_ s: UIScene) { }"}) == []
    cb = [fid for fid in functions if "applicationDidReceiveMemoryWarning" in fid][0]
    assert det._get_entry_point_reasons(functions[cb]) == ["name:swift_framework_hook"], functions[cb]
    # r6-F1: a declaration with modifiers/attributes still declares the hook
    for needle in ("applicationDidFinishLaunching", "AppDelegate.scene", "AppDelegate.application"):
        rows = [fid for fid in functions if needle in fid and "Settings.swift:AppDelegate" in fid]
        assert rows, (needle, list(functions))
        for fid in rows:
            assert "name:swift_framework_hook" in det._get_entry_point_reasons(functions[fid]), (fid, functions[fid]["code"][:60])
    ids = {u["id"] for u in dataset["units"]}
    assert "Settings.swift:Settings.helper" not in ids and "Settings.swift:AppDelegate.applicationDidReceiveMemoryWarning" in ids, sorted(ids)


def test_the_exotic_c_call_forms_still_seed():
    """The final audit's C729-01: a comment between the designator and the
    parenthesis, and a parenthesized designator, are still C calls."""
    det = EntryPointDetector({}, {})
    for code in ("char *tally(char *buf) { return gets/**/(buf); }",
                 "char *tally(char *buf) { return (gets)(buf); }",
                 "char *tally(char *buf) { return gets (buf); }",
                 "char *tally(char *buf) { return ( gets )(buf); }",
                 "char *tally(char *buf) { return ((gets))(buf); }",
                 "char *tally(char *buf) { return (gets/**/)(buf); }",
                 "char *tally(char *buf) { return gets /* a\n b */ (buf); }",
                 "char *tally(char *buf) { return gets // note\n (buf); }",
                 "char *tally(char *buf) { return (gets) // note\n (buf); }"):
        reasons = det._get_entry_point_reasons({"name": "tally", "unit_type": "function", "file_path": "t.c", "code": code})
        assert any(r.startswith("input_pattern:gets") or r.startswith("input_pattern:(gets") for r in reasons), (code, reasons)
    # the comment word alone still does not
    assert det._get_entry_point_reasons({"name": "t", "unit_type": "function", "file_path": "t.c",
                                         "code": "// gets the value\nint t(void) { return 1; }"}) == []
    # a comment run before a non-matching tail must not backtrack exponentially
    # (28 comments: the lazy form FAILS the bound instead of hanging)
    import time
    _t = time.perf_counter()
    assert det._get_entry_point_reasons({"name": "t", "unit_type": "function", "file_path": "t.c",
                                         "code": "int t(void) { gets " + "/**/" * 28 + " x; }"}) == []
    assert det._get_entry_point_reasons({"name": "t", "unit_type": "function", "file_path": "t.c",
                                         "code": "int t(void) { gets " + "// x\n" * 28 + " x; }"}) == []
    assert det._get_entry_point_reasons({"name": "t", "unit_type": "function", "file_path": "t.c",
                                         "code": "int t(void) { gets " + "/**/ " * 28 + " x; }"}) == []
    assert det._get_entry_point_reasons({"name": "t", "unit_type": "function", "file_path": "t.c",
                                         "code": "int t(void) { gets " + "/" * 200 + " x; }"}) == []
    assert time.perf_counter() - _t < 2.0


def test_a_ruby_comment_only_gets_no_longer_seeds():
    """The final audit's C729-03: Ruby's own comments are stripped before the
    bare-gets match — a comment-only 'gets' on a Ruby function or module is
    not a seed; a real gets before a trailing comment still is."""
    det = EntryPointDetector({}, {})
    assert det._get_entry_point_reasons({"name": "tally", "unit_type": "function", "file_path": "lib/tally.rb",
                                         "code": "def tally\n  # This value gets cached later.\n  1\nend"}) == []
    assert "module_level_with_input" not in det._get_entry_point_reasons(
        {"name": "<module:t>", "unit_type": "module_level", "file_path": "lib/t.rb", "code": "# gets cached\nvalue = 1"})
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "ask", "unit_type": "function", "file_path": "lib/ask.rb", "code": "def ask\n  line = gets # reads stdin\nend"}))
    # r16-F2: the general patterns read raw code, so a real read after an
    # over-stripped '#' on the same line keeps its seed (the disclosed
    # over-strip never prunes); a Ruby comment carrying the call form is the
    # disclosed over-seed
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "r", "unit_type": "function", "file_path": "lib/r.rb", "code": "def r\n  re = /#/; line = gets()\nend"}))
    assert any(r.startswith("input_pattern:ARGV") for r in det._get_entry_point_reasons(
        {"name": "w", "unit_type": "function", "file_path": "lib/w.rb", "code": "def w\n  tags = %w(#a #b); v = ARGV.first\nend"}))
    # r15-F3: one input reason a unit — Ruby's gets() reports once
    assert det._get_entry_point_reasons({"name": "g", "unit_type": "function", "file_path": "lib/g.rb",
                                         "code": "def g\n  line = gets()\nend"}) == ["input_pattern:gets("]
    # the delta audit's false negative: a '#' inside a string literal is not a
    # comment start — the real gets after it on the same line keeps its seed
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "m", "unit_type": "function", "file_path": "lib/m.rb", "code": 'marker = "#"; gets'}))
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "i", "unit_type": "function", "file_path": "lib/i.rb", "code": 'x = "#{gets}"'}))
    # #951: a backtick command is a string literal too - its '#' interpolation
    # is not a comment start, so a gets on the rest of that line keeps its seed
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "b", "unit_type": "function", "file_path": "lib/b.rb", "code": 'out = `echo #{x}`; line = gets'}))
    # the delta audit's C729-D02: the quote state carries across lines, so an
    # interpolation on its own line inside a multi-line string keeps its seed
    assert any(r.startswith("input_pattern:gets") for r in det._get_entry_point_reasons(
        {"name": "a", "unit_type": "function", "file_path": "lib/a.rb", "code": 'def a\n  value = "\n#{gets}\n"\nend'}))


# --- leg 2: a comment-only gets no longer seeds -------------------------------

def test_a_comment_only_gets_in_swift_no_longer_seeds(tmp_path):
    """The REAL Swift pipeline: a method whose only 'input' is the English verb
    in a comment is NOT a seed — with a real seed present it is pruned as an
    orphan; the detector's reasons carry no input_pattern for it."""
    dataset, functions, _ = _run_swift(tmp_path, {"Tok.swift": COMMENT_ONLY_GETS})
    ids = {u["id"] for u in dataset["units"]}
    assert any(i.endswith("main") for i in ids), sorted(ids)             # the real seed
    assert not any("Tokenizer.next" in i for i in ids), sorted(ids)      # the over-seed closed
    tok = [fid for fid in functions if "Tokenizer.next" in fid][0]
    detector = EntryPointDetector(functions, {})
    assert detector._get_entry_point_reasons(functions[tok]) == [], functions[tok]["code"]
    assert tok not in detector.detect_entry_points()


def test_a_python_comment_with_the_verb_gets_is_not_a_seed():
    """The lists are still not language-scoped, but the bare verb is now Ruby-
    only: a Python function whose comment says 'gets' has no reason."""
    det = EntryPointDetector({"a.py:f": {"name": "f", "unit_type": "function", "file_path": "a.py",
                                         "code": "def f():\n    # gets the value\n    return 1"}}, {})
    assert det._get_entry_point_reasons({"name": "f", "unit_type": "function", "file_path": "a.py",
                                         "code": "def f():\n    # gets the value\n    return 1"}) == []


# --- reachability-safe controls (an over-seed beats a false negative) --------

def test_rubys_bare_gets_and_the_c_call_form_still_seed():
    det = EntryPointDetector({}, {})
    ruby = {"name": "run", "unit_type": "function", "file_path": "bin/run.rb",
            "code": "def run\n  line = gets\nend"}
    reasons = det._get_entry_point_reasons(ruby)
    assert any(r.startswith("input_pattern:gets") for r in reasons), reasons
    ruby_lang = {"name": "run", "unit_type": "function", "language": "Ruby", "code": "gets"}
    assert any(r.startswith("input_pattern") for r in det._get_entry_point_reasons(ruby_lang))
    c = {"name": "read_line", "unit_type": "function", "file_path": "read.c",
         "code": "char buf[10];\ngets(buf);"}
    c_reasons = det._get_entry_point_reasons(c)
    assert any(r.startswith("input_pattern:gets") for r in c_reasons), c_reasons
    ruby_module = {"name": "<module:bin.rb>", "unit_type": "module_level", "file_path": "bin/x.rb",
                   "code": "puts gets"}
    assert "module_level_with_input" in det._get_entry_point_reasons(ruby_module)
    assert "module_level_with_input" in det._get_entry_point_reasons(
        {"name": "<module:x>", "unit_type": "module_level", "file_path": "x.rb", "code": "x = gets"})
    # r2-F3: the module-level half of leg 2 — a non-Ruby module whose comment
    # says "gets" is not a module-level input seed
    assert "module_level_with_input" not in det._get_entry_point_reasons(
        {"name": "<module:x>", "unit_type": "module_level", "file_path": "x.py", "code": "# gets the value\nvalue = 1"})
    # r3-F2 / r4-F1: no bin/ directory rule — a nested bin/ of another language
    # (Cargo's src/bin/*.rs) and an extension-less non-Ruby script are not Ruby
    assert det._get_entry_point_reasons(
        {"name": "boot", "unit_type": "function", "file_path": "src/bin/cli.rs",
         "code": "fn boot() {\n    // gets the config\n"}) == []
    assert det._get_entry_point_reasons(
        {"name": "boot", "unit_type": "function", "file_path": "src/bin/tool",
         "code": "fn boot() {\n    // gets the config\n}"}) == []
