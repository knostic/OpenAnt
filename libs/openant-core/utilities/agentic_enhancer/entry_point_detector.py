"""
Entry Point Detector

Identifies entry points where user input enters the application.
Entry points are functions that directly receive external input such as:
- HTTP route handlers (Flask, FastAPI, Django, Express)
- CLI argument handlers (argparse, click, sys.argv)
- WebSocket handlers
- File/stdin readers
- Streamlit input widgets

This is used for reachability analysis to determine if vulnerable code
can be reached from user-controlled input.

Usage:
    detector = EntryPointDetector(functions, call_graph)
    entry_points = detector.detect_entry_points()
    # entry_points is a set of func_ids that are entry points
"""

import re
from typing import Dict, List, Set


def _unit_type(func_data: Dict) -> str:
    """Read a unit's type tolerating both key casings.

    The per-parser reachable path normalizes function metadata under the
    camelCase key ``unitType`` (parsers/{c,php,ruby}/test_pipeline.py), while the
    central Python path and this detector historically used the snake_case
    ``unit_type``. Reading only one casing left Check-1 (and the module_level
    Check-4) dead on the camelCase path — a valid entry type was silently
    ignored. Prefer snake_case, fall back to camelCase.
    """
    return func_data.get('unit_type') or func_data.get('unitType') or ''


# Entry point patterns by unit_type (from function extractor classification)
ENTRY_POINT_TYPES = {
    'route_handler',      # Flask/FastAPI/Express routes
    'route_middleware',   # Express anonymous middleware callbacks (req, res, next)
    'view_function',      # Django views
    'websocket_handler',  # WebSocket endpoints
    'cli_handler',        # CLI commands
    # Native program entry points emitted by the systems-language parsers.
    # The C and Go extractors classify a top-level `main` as unit_type='main'
    # (parsers/c/function_extractor.py, go_parser/types.go UnitTypeMain); the
    # Zig extractor does too once its `main` classifier branch is fixed. Without
    # these the only seed for a compiled binary is absent, so reachability seeds
    # zero entry points and silently empties the dataset for every C/Go/Zig repo.
    'main',               # C/Go/Zig program entry
    # Go runs every package-level `func init()` automatically at startup, before
    # main (Go spec: Package initialization). The Go extractor classifies it as
    # unit_type='init' (go_parser/types.go UnitTypeInit). It is an execution root,
    # so its transitive callees (config loaders, registrations, side-effecting
    # startup code that can reach sinks) must be reachable; omitting it blacked
    # them out. Over-approximating an auto-run root is reachability-safe.
    'init',               # Go package init() — auto-run startup root
    'http_handler',       # Go net/http handlers (go_parser/types.go UnitTypeHTTPHandler)
    'middleware',         # Go HTTP middleware (go_parser/types.go UnitTypeMiddleware)
}

# Decorator patterns indicating entry points (case-insensitive matching)
ENTRY_POINT_DECORATORS = [
    # Python web frameworks
    r'@app\.route',
    r'@router\.(get|post|put|delete|patch|options|head|websocket)',
    # N3 fix: FastAPI / Flask 2.0 direct-app decorators (@app.get/@app.post/…),
    # the canonical modern idiom, previously unmatched by any pattern here. The
    # trailing \b keeps it from over-matching @app.getter / @app.headers.
    r'@app\.(get|post|put|delete|patch|options|head|websocket)\b',
    r'@blueprint\.',
    # F4 additive: custom APIRouter / router instances — `@api.get`, `@v1.post`,
    # `@router.api_route`, any method on an `api`/`v1`/`router` receiver. ADDED
    # alongside the `@router\.(get|...)` pattern above (which stays); this widens
    # to custom-named routers the fixed verb list misses. Over-seeding is safe.
    r'@(api|v1|router)\.\w',
    # F4 additive: aiohttp RouteTableDef — `@routes.get`/`@routes.post`/`@routes.view`/...
    r'@routes\.(get|post|put|delete|patch|options|head|view|route|static)\b',
    # F4 additive: Starlette websocket route decorator `@app.websocket_route`
    # (the `@app\.(...|websocket)\b` pattern below misses it — the `_route` suffix
    # defeats the word boundary after `websocket`).
    r'@app\.websocket_route',
    r'@(get|post|put|delete|patch)\b',
    r'@api_view',
    r'@action\b',
    # Django
    r'@require_(GET|POST|http_methods)',
    r'@csrf_exempt',
    # WebSockets
    r'@(websocket|socketio|sio)\.',
    r'@app\.on_event',
    # CLI
    r'@click\.(command|group)',
    r'@app\.command',
    # #836: task-queue / event-dispatch handler idioms — the framework, not
    # a route, is the invoker: Celery's @shared_task and the app-bound
    # @app.task / @celery.task / @celery_app.task registrations, and
    # Django's signal @receiver. The dispatcher lives outside the parsed
    # repo, so the call graph records no inbound edge and the handler's
    # whole subtree falls out of reachability at --level reachable
    # (executed in #836: the mixed-fixture differential — the same body
    # under @app.route analyzed, under @shared_task pruned as an orphan
    # indistinguishable from dead code). Idiom-set membership of the same
    # kind this list already grants @app.route.
    #
    # The receiver pattern requires the CALL form — Django's @receiver
    # always takes the signal argument (@receiver(post_save, ...)), and
    # the bare name would over-match the @receiver.setter/@receiver.deleter
    # property idiom and any 'receiver' token inside a decorator's own
    # argument text (the JS/TS extractor attaches a class's full decorator
    # source — template strings included — to every method row). A FALSE
    # seed is not budget-only: the FIRST seed in a repo flips the loud
    # zero-seed keep-all net (parser_adapter) to a narrow prune, so a
    # fabricated seed silently prunes units the net previously kept — the
    # patterns stay pinned to the exact idiom forms for that reason.
    # The optional qualifier admits @dispatch.receiver(...); with
    # IGNORECASE the same form matches NGXS's @Receiver({...}) — a real
    # dispatch handler, over-seeded by the same (defensible) channel: the
    # lists are not language-scoped.
    # The task patterns carry a BOUNDARY LOOKAHEAD (?=\(|\s+@|\s*$) (the
    # astra-r1 + fable-r3 + astra-r2 + astra-r3 catches): the JS/TS
    # extractor attaches a class's full decorator source — template
    # strings included — to every method row, and arg-text tokens like
    # 'info@shared_task.example.com' (the astra-r1 differential: the
    # unrelated unit silently pruned with no keep-all warning),
    # 'info@shared_task-jobs.example.com' / '@celery.task:' (the fable-r3
    # differential), 'Contact @app.task team' (the astra-r2 counterexample),
    # or 'Contact @app.task (support)' / 'Contact @app.task@support' (the
    # astra-r3 shapes: the real call form has NO space before '(', and the
    # real stacked join ALWAYS has whitespace before '@') would otherwise
    # fabricate seeds. The lookahead accepts exactly the real forms — the
    # call form '(' immediately after the token, the per-decorator
    # join-whitespace followed by the next decorator's '@', the bare
    # decorator at string end — and rejects every dot/hyphen/colon/slash/
    # plural continuation and the mid-text prose/space-call/zero-space-@
    # shapes.
    #
    # THE EXPLICIT ACCEPTANCE (the astra-r3/r4/r5 demands — no impossibility
    # claim, every residual named with its cost): THREE matching contexts
    # remain inside decorator ARGUMENT TEXT, each byte-shape-identical to
    # a REAL form's matching context (the complete input differs, the
    # matching context does not — these local SUFFIX lookaheads cannot
    # distinguish the contexts: a string-ANCHORED pattern could reject
    # the forged mid-string shapes, but it would reject the real
    # stacked-join form too, so the acceptance below stands on its
    # cost-benefit, never on a claim of impossibility):
    #   * the immediate-call context — 'Contact @app.task(support)' —
    #     byte-identical to the real call form '@app.task(...)';
    #   * the whitespace-'@' context — 'Contact @app.task @support' —
    #     byte-identical to the real stacked join;
    #   * the exact-end context — a token at the joined string's end —
    #     byte-identical to the real bare form's end.
    # Each fabricates a seed whose COST IS NAMED: a false FIRST seed
    # suppresses the zero-seed keep-all net and SILENTLY PRUNES every
    # unit the net previously kept loud (the astra executed
    # differentials). Accepted DELIBERATELY: the idiom membership this
    # list grants is worth the rare forged seed; the channel is
    # PRE-EXISTING extractor infrastructure the base patterns already
    # carry ('info@api.example.com' seeds at BASE via
    # '@(api|v1|router)\.\w'), so the new patterns expose nothing the
    # base list does not already ship; the channel's REPAIR (the
    # extractor not attaching class-decorator argument text to method
    # rows, or language-scoped lists) is a bigger semantic change than
    # this issue's ask and belongs to its own change. The Python
    # extractor strips decorator arguments ('@x(...)'), so python rows
    # cannot carry the channel. The receiver pattern needs no lookahead:
    # its call form already rejects every continuation.
    r'@shared_task(?=\(|\s+@|\s*$)',
    r'@app\.task(?=\(|\s+@|\s*$)',
    r'@celery\.task(?=\(|\s+@|\s*$)',
    r'@celery_app\.task(?=\(|\s+@|\s*$)',
    r'@(?:\w+\.)?receiver\s*\(',
    # JavaScript/TypeScript (as comments or decorators)
    r'@(Get|Post|Put|Delete|Patch)\(',
    r'@Controller\(',
    r'@WebSocketGateway',
    # Swift: ObjC-exposed / Interface-Builder-invoked methods are externally
    # callable via the ObjC runtime / UI even when they are not `public`, so a
    # method carrying one is an entry-point root. The Swift extractor emits these
    # as `decorators` (base name, e.g. '@objc', '@IBAction'). Over-seeding an
    # externally-invokable method is reachability-safe.
    r'@objc\b',
    r'@IBAction\b',
    r'@IBSegueAction\b',
]

# PHP 8 routing attributes (Symfony / API-Platform): `#[Route(...)]`, `#[Get]`,
# `#[Post]`, ... A method carrying one of these IS a route handler regardless of
# the class name, so a handler on a class NOT named *Controller (which the PHP
# extractor's name/path-based classifier leaves as a plain `method`) is still
# seeded as an entry point.
ROUTE_ATTRIBUTE_PATTERNS = [
    # A PHP 8 routing attribute anywhere in the attribute list — not only right
    # after `#[`. Allows a namespace prefix (#[Routing\Route], #[\Symfony\...\Route]),
    # grouped attributes (#[Foo, Route(...)]), and (with IGNORECASE at compile)
    # case-insensitive class names, since PHP class names are case-insensitive.
    r'#\[[^\]]*\b(Route|Get|Post|Put|Delete|Patch|Options|Head)\b',
]
# #729 (leg 2): the Ruby-only stdin heuristics, matched on Ruby units only.
RUBY_ONLY_INPUT_PATTERNS = [
    r'\bgets\b',
]



# #729 (leg 1): Swift framework-invoked delegate hooks (the AppKit/UIKit
# application- and scene-lifecycle families first) are STRUCTURAL entry
# points. The framework — not the parsed repo — invokes them
# (the same membership this list grants a route handler), so a Swift app's
# lifecycle roots must not depend on a tier-gated LLM signal (#345 pinned the
# promotion tier at "high"): when a lifecycle seed's signal flips or is not
# emitted under prompt drift the seed prunes with its whole closure.
#
# THE FAMILY RULE (r1-F1, the over-seed rule applied to the first-seed
# hazard): a hand-list of hooks is partial by construction, and a PARTIAL
# list is worse than none — at base a Swift app with no other seed hit the
# zero-seed keep-all net (every unit kept, loudly); with a partial list the
# covered hooks become the FIRST seeds, the net is suppressed, and every
# UNCOVERED hook (application(_:open:options:) — a deep-link URL — the push
# and background-fetch selectors, the whole scene-cycle family
# sceneDidBecomeActive/sceneWillEnterForeground/...) is pruned as an orphan
# with its closure (an executed differential: 8/8 kept at base vs 2/8 at
# the partial list, the deep-link sink among the pruned). So the rule is
# the delegate selector FAMILY, over-seeding in the protected direction:
# a Swift method named exactly ``application`` or ``scene`` (any argument
# labels — every such selector on UIApplicationDelegate /
# NSApplicationDelegate / UISceneDelegate is framework-invoked) or whose
# name starts with ``application`` / ``scene`` (the lifecycle callbacks
# and the AppKit delegate queries alike). A same-named method that is not a
# delegate hook is a rare, cheap over-seed; a missed hook is a silent prune.
# Scoped to Swift units (a language field if an extractor ever emits one,
# else the file extension) so another language is never seeded. The
# class-level ``@UIApplicationMain`` / ``@main`` attributes ride no method
# row (the extractor's shape); a ``static func main()`` under ``@main``
# already seeds through ``name:main``.
SWIFT_FRAMEWORK_HOOK_PREFIXES = (
    # the UIApplicationDelegate / NSApplicationDelegate / UISceneDelegate families
    'application', 'scene',
    # r2-F1: the other externally-invoked root families — the push-tap
    # router and notification settings (UNUserNotificationCenterDelegate),
    # the VoIP push registry (PKPushRegistryDelegate), the window-scene
    # geometry / quick-action hooks (UIWindowSceneDelegate)
    'userNotificationCenter', 'pushRegistry', 'windowScene',
    # r17-F1 (THE FAMILY RULE applied to its own gap): the families above are
    # the APP and SCENE roots only. Every other framework-invoked Swift root
    # — the whole view layer of a storyboard UIKit app — was UNCOVERED, so the
    # app/scene hooks became the FIRST seeds, the zero-seed keep-all net was
    # suppressed, and the view controllers and their sinks were pruned as
    # orphans with their closures (an executed differential on a canonical
    # Xcode UIKit template: 27/27 kept at base with the loud net, 3/27 at the
    # partial list with NO warning — the #722 orphan-rate guard does not fire
    # at rate 0.29 < 0.5; the JS-eval, URL-open, SQL and TLS-trust sinks were
    # all among the pruned). These are the delegate/dataSource selector
    # families whose name IS a framework TYPE name (UITableView,
    # UICollectionView, UITextField, UITextView, WKWebView, URLSession,
    # UIScrollView, UINavigationController, UITabBarController,
    # UISplitViewController, UISearchBar, UIImagePickerController,
    # UIDocumentPicker, WKUserContentController, CLLocationManager) — a user
    # type's own method named for a UIKit class is rare, so these carry no
    # FALSE-first-seed hazard of the r3-F1 kind (the generic verb-phrases stay
    # label-gated below, and the generic-English roots are exact names).
    'tableView', 'collectionView', 'textField', 'textView', 'webView',
    'urlSession', 'scrollView', 'navigationController', 'tabBarController',
    'splitViewController', 'searchBar',
    'imagePickerController', 'documentPicker', 'userContentController',
    'locationManager',
)
# (this fix's own hunt) ``touches``/``presses`` were prefixes here first and are
# NOT: unlike the type-named families above they are generic English, so the
# prefix rule seeded a geometry/physics library's own ``touchesIntersecting``,
# ``touchesGround`` or ``pressesKey`` — a FALSE first seed that flips a
# zero-seed library's keep-all net to a silent prune, the r3-F1 hazard this
# file forbids. The UIResponder event roots are listed as EXACT selectors in
# the lifecycle set below instead, which costs no root and opens no hazard.
# ``searchController`` was likewise dropped as dead weight: the real
# UISearchControllerDelegate selectors are ``willPresentSearchController`` and
# friends, which the lifecycle set carries by exact name.
# r17-F1: the UIViewController / UIView / NSViewController lifecycle selectors.
# These CANNOT ride SWIFT_FRAMEWORK_HOOK_EXACT_NAMES: that branch requires >=1
# parameter (every app/scene selector takes the framework object, so a
# zero-parameter row there is the r2-F2 computed-property accessor), and the
# lifecycle hooks are nullary or one-argument by definition — ``viewDidLoad()``
# takes none. So they are an EXACT set matched at ANY arity, still behind the
# ``func <name>`` declaration guard (a ``var viewDidLoad`` accessor row is not a
# hook). An exact set, NOT a ``view`` prefix: ``view`` + an UpperCase
# continuation would seed ``viewModel`` / ``viewMatrix``, and a FALSE first seed
# in a zero-seed library flips the keep-all net to a silent prune — the exact
# hazard r3-F1 carved ``didReceive`` and ``beginRequest`` out for. Every name
# here is UIViewController/UIView-only in practice, so the over-seed stays in
# the protected direction without re-opening that hazard.
SWIFT_FRAMEWORK_HOOK_LIFECYCLE_NAMES = frozenset({
    # UIViewController / NSViewController appearance + layout cycle
    'viewDidLoad', 'loadView', 'viewWillAppear', 'viewDidAppear',
    'viewWillDisappear', 'viewDidDisappear', 'viewWillLayoutSubviews',
    'viewDidLayoutSubviews', 'viewSafeAreaInsetsDidChange',
    'viewLayoutMarginsDidChange', 'viewWillTransition', 'viewDidUnload',
    'updateViewConstraints', 'didReceiveMemoryWarning',
    # NIB/storyboard instantiation and Interface Builder
    'awakeFromNib', 'prepareForInterfaceBuilder',
    # UIView layout + hierarchy callbacks
    'layoutSubviews', 'didMoveToSuperview', 'didMoveToWindow',
    'traitCollectionDidChange', 'safeAreaInsetsDidChange',
    # state restoration (the framework decodes attacker-influenced state here)
    'encodeRestorableState', 'decodeRestorableState',
    # UIResponder touch / press / motion events — where touch input enters.
    # Exact selectors, never a ``touches``/``presses`` prefix (see above).
    'touchesBegan', 'touchesMoved', 'touchesEnded', 'touchesCancelled',
    'pressesBegan', 'pressesChanged', 'pressesEnded', 'pressesCancelled',
    'motionBegan', 'motionEnded', 'motionCancelled',
    # UISearchControllerDelegate / UISearchResultsUpdating
    'updateSearchResults', 'willPresentSearchController',
    'didPresentSearchController', 'willDismissSearchController',
    'didDismissSearchController',
})
SWIFT_FRAMEWORK_HOOK_EXACT_NAMES = frozenset({
    # the delegate selectors proper: application(_:...), scene(_:...), and
    # the r2-F1 root families whose selector IS the bare name with labels
    # after it: userNotificationCenter(_:...), pushRegistry(_:...),
    # windowScene(_:...)
    'application', 'scene',
    'userNotificationCenter', 'pushRegistry', 'windowScene',
    # r17-F1: the view-layer delegate/dataSource selectors proper —
    # tableView(_:didSelectRowAt:), collectionView(_:didSelectItemAt:),
    # textField(_:shouldChangeCharactersIn:replacementString:),
    # webView(_:decidePolicyFor:decisionHandler:),
    # urlSession(_:didReceive:completionHandler:), scrollView(_:...),
    # userContentController(_:didReceive:) (the JS->native bridge),
    # locationManager(_:didUpdateLocations:), numberOfSections(in:).
    # Listed here as well as in the prefixes so they inherit this branch's
    # r2-F2 accessor guard: a ``var tableView: UITableView`` row that reports
    # its parameters and reports NONE is not a hook.
    'tableView', 'collectionView', 'textField', 'textView', 'webView',
    'urlSession', 'scrollView', 'navigationController', 'tabBarController',
    'splitViewController', 'searchBar', 'imagePickerController',
    'documentPicker', 'userContentController', 'locationManager',
    'numberOfSections',
})
# r3-F1: two r2-F1 roots are generic verb-phrases in Swift (a user class's
# own ``didReceive(frame:)`` delegate or ``beginRequest(url:)`` HTTP client
# is a FALSE first seed in a zero-seed library — it flips the keep-all net to
# a silent prune), so they seed only on the framework selector's own
# argument labels: NSExtensionRequestHandling.beginRequest(with:) and
# UNNotificationServiceExtension.didReceive(_:withContentHandler:). A row
# without the signature key is unknown and seeds (the over-seed direction).
SWIFT_FRAMEWORK_HOOK_LABELED_NAMES = {
    'beginRequest': (['with'],),
    'didReceive': (['_', 'withContentHandler'],),
    # r17-F1: the storyboard segue hook UIViewController.prepare(for:sender:)
    # — where a storyboard app hands user data to the next controller, so the
    # taint enters the view layer through it. ``prepare`` is a generic verb,
    # so it seeds only on the framework selector's own labels (the r3-F1
    # mechanism), never on a user type's own ``prepare(query:)``.
    'prepare': (['for', 'sender'],),
}


def _is_swift_unit(func_data: Dict) -> bool:
    """Swift unit: a ``language`` field when an extractor emits one, else the
    extension (the live producer today — no parser sets a language key)."""
    language = func_data.get('language')
    if isinstance(language, str) and language:
        return language.lower() == 'swift'
    path = func_data.get('file_path') or func_data.get('filePath') or ''
    return str(path).lower().endswith('.swift')


def is_swift_framework_hook(func_data: Dict) -> bool:
    """#729: a Swift framework-invoked delegate method, by the selector family.

    A method named exactly ``application`` / ``scene`` / ``userNotificationCenter`` /
    ``pushRegistry`` / ``windowScene`` / ``beginRequest`` / ``didReceive`` is a
    delegate selector — every such selector takes the
    framework object as an argument, so a row that reports its parameters
    and reports NONE is a computed-property accessor the extractor emits as a
    method row (``var scene: SCNScene`` — r2-F2), never a hook; a row without
    the key is unknown and seeds (the over-seed direction). A name starting
    with a family prefix followed by an UpperCase continuation is a lifecycle
    or delegate callback (``applicationDidFinishLaunching``,
    ``sceneDidBecomeActive``, ``userNotificationCenter(_:willPresent:)``);
    'scenery' is not. 'applicationLog' (the prefix + an UpperCase
    continuation) IS seeded as an over-seed: a non-delegate method so named
    is rare and cheap beside a missed root, which is a silent prune.

    r17-F1 completes the family past the app/scene roots, because a PARTIAL
    list is what the FAMILY RULE above forbids: the view-layer delegate and
    dataSource selectors named for a UIKit/WebKit/Foundation TYPE
    (``tableView(_:didSelectRowAt:)``, ``webView(_:decidePolicyFor:...)``,
    ``urlSession(_:didReceive:...)``, ``textFieldShouldReturn``, ...) join the
    prefix and exact families, the UIViewController/UIView lifecycle selectors
    (``viewDidLoad``, ``viewWillAppear``, ``awakeFromNib``, ...) match as an
    exact set at ANY arity, and ``prepare(for:sender:)`` is label-gated like
    its two generic-verb siblings. Without them, a storyboard UIKit app's
    app/scene hooks were its ONLY seeds and the whole view layer pruned
    silently (27 units -> 3, no warning).
    """
    if not _is_swift_unit(func_data):
        return False
    name = func_data.get('name') or ''
    if not isinstance(name, str) or not name:
        return False
    # #952: the extractor reports a declared name as written - a hook name
    # wrapped in backticks (``func `viewDidLoad```) arrives as "`viewDidLoad`"
    # and the family rules compare the bare name; normalize here, where the
    # rule reads it
    name = name.strip('`')
    # (the final audit's C729-02, r6-F1's correction) the extractor emits a
    # computed-property accessor as a method row whose ``code`` is the getter
    # body — never a declaration of THIS method; a real hook row's code is its
    # own declaration, modifiers and attributes included (``override func``,
    # ``@objc func``, ``@MainActor func``, ``public func``), so the test is
    # name-anchored: the row's code must DECLARE ``func <name>``. Applied to
    # every branch (a ``var sceneCount: Int`` getter is not a root under the
    # prefix rule either); a row without code is unknown and seeds.
    # A comment may sit between ``func`` and the name or between the name and
    # its parenthesis (the delta audits' C729-D01 and D04) — the declaration
    # match skips block and line comments at both boundaries and across lines.
    code = func_data.get('code')
    # Each comment is matched with a tempered body (`(?:(?!\*/).)*`) so a
    # run of comments cannot partition in exponentially many ways (r8-F1:
    # the lazy-dot form backtracked exponentially on a failed match); nested
    # block comments — a rare Swift feature — are then not skipped (a false
    # negative on that shape only, disclosed). ``\bfunc\b`` keeps
    # ``funcscene(`` from reading as a declaration of ``scene``.
    _c = r'(?:(?:(?s:/\*(?:(?!\*/).)*\*/)|//[^\n]*+)\s*)*'
    # #952: the declaration guard accepts the same spelling in the code - an
    # optional backtick on each side of the name (the name alone was not
    # enough: the guard then compared the bare name against code that still
    # carried the backticks and rejected the method)
    if isinstance(code, str) and not re.search(
            r'\bfunc\b\s*' + _c + r'`?' + re.escape(name) + r'`?\s*' + _c + r'[({<]', code):
        return False
    # r17-F1: the view-layer lifecycle selectors, at ANY arity — ``viewDidLoad()``
    # is nullary, so the >=1-parameter accessor guard below would reject it. The
    # ``func <name>`` declaration guard above already excludes the accessor rows
    # this guard exists for.
    if name in SWIFT_FRAMEWORK_HOOK_LIFECYCLE_NAMES:
        return True
    if name in SWIFT_FRAMEWORK_HOOK_EXACT_NAMES or name in SWIFT_FRAMEWORK_HOOK_LABELED_NAMES:
        signature = func_data.get('signature')
        if name in SWIFT_FRAMEWORK_HOOK_LABELED_NAMES and isinstance(signature, (list, tuple)):
            labels = [str(x).strip('`') for x in signature]  # #952: the labels too
            if labels not in SWIFT_FRAMEWORK_HOOK_LABELED_NAMES[name]:
                return False
        for key in ('parameters', 'signature'):
            if key in func_data:
                params = func_data.get(key) or []
                if not isinstance(params, (list, tuple)) or len(params) == 0:
                    return False
        return True
    for prefix in SWIFT_FRAMEWORK_HOOK_PREFIXES:
        if name.startswith(prefix):
            rest = name[len(prefix):len(prefix) + 1]
            if rest and rest.isupper():
                return True
    return False


def _strip_ruby_comments(code: str) -> str:
    """#729 (the final audit's C729-03 and its delta findings): Ruby's own
    comments before the bare-gets match — quote-aware ACROSS lines. A ``#``
    outside a string literal starts a comment to the end of the line (a real
    ``gets`` before it keeps its match, a comment-only ``gets`` loses it); a
    ``#`` inside a single- or double-quoted string is literal text and keeps
    the rest of the line (``marker = "#"; gets``, ``"#{gets}"``), and the
    quote state carries across lines, so an interpolation on its own line
    inside a multi-line string (``"\n#{gets}\n"``) keeps its seed (the delta
    audit's C729-D02: a per-line reset read that ``#`` as a comment).
    #951: a backtick command (a backtick-quoted ``echo`` whose
    interpolation reads ``#{gets}``) is a third string
    delimiter with the same escape and close handling, so the ``#`` inside
    it is literal and the rest of the line survives the strip. An
    unterminated backtick (an odd backtick in a heredoc) over-seeds the
    same way an unterminated quote does; a ``%x{}`` command literal is in
    the percent-literal residual above.
    Residual over-strips (false negatives, rare): a ``#`` inside a regex
    literal (``/ # /``), a ``%w``/``%Q``/``%r`` literal, a ``?#`` character
    literal or a nested quote inside an interpolation is read as a comment
    start — a ``gets`` after it on that line is missed. Residual over-seeds
    (never a prune): an unterminated quote (an apostrophe in prose, a heredoc
    body) keeps every following line until a quote closes it, so a comment
    ``gets`` after it still seeds; ``=begin``/``=end`` blocks are not
    stripped. No corpus shows any of these shapes."""
    if not isinstance(code, str):
        return code
    out = []
    quote = None
    for line in code.splitlines():
        cut = None
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == '\\':
                    i += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in ('"', "'", "`"):
                # #951: a backtick command is a string literal too (its ``#``
                # interpolation is not a comment start); before this the strip
                # cut the line at the ``#`` and a bare gets on the rest of the
                # line was never seen
                quote = ch
            elif ch == '#':
                cut = i
                break
            i += 1
        out.append(line if cut is None else line[:cut])
    return "\n".join(out)


def _is_ruby_unit(func_data: Dict) -> bool:
    """#729: a Ruby unit, by the language field or the file extension."""
    language = func_data.get('language')
    if isinstance(language, str) and language:
        return language.lower() == 'ruby'
    path = func_data.get('file_path') or func_data.get('filePath') or ''
    p = str(path).lower()
    # the extension-less Ruby files too (a Rakefile carries no suffix; no
    # scanner admits them today, but a seed must never be dropped by a naming
    # accident if one ever does). No ``bin/`` directory rule: a nested bin/ of
    # any language (Cargo's src/bin/*.rs) would re-admit the comment over-seed.
    return (p.endswith(('.rb', '.rake', '.gemspec'))
            or p.rsplit('/', 1)[-1] in ('rakefile', 'gemfile', 'appraisals', 'berksfile',
                                         'thorfile', 'guardfile', 'podfile', 'fastfile'))


# Code patterns indicating direct user input sources
USER_INPUT_PATTERNS = [
    # Flask
    r'request\.(args|form|json|data|files|values|get_json)',
    r'request\.environ',
    # FastAPI
    r'request\.(query_params|body|json)',
    r'\b(Query|Body|Form|File|Header|Cookie)\s*\(',
    # Django
    r'request\.(GET|POST|data|FILES|body)',
    r'self\.request\.(GET|POST|data)',
    # Express.js
    r'req\.(body|query|params|cookies|headers)',
    r'req\.file[s]?',
    # CLI arguments
    r'sys\.argv',
    r'argparse\.',
    r'\bArgumentParser\s*\(',
    r'click\.(argument|option)',
    # Ruby CLI / stdin / env: a method that reads these IS a user-input entry
    # point, including the dominant `def run; ...ARGV...; end` behind an
    # `if __FILE__ == $0` guard (the sink lives in a `function` unit, so it must
    # be seeded by this check, not only the module_level check). Mirrors sys.argv.
    r'\bARGV\b',
    # #729 (leg 2): Ruby's bare Kernel#gets is seeded on RUBY units only (the
    # Ruby-only list below); everywhere else the C library call form
    # ``gets`` followed by ``(`` — a real stdin read — is the seed: the
    # designator, then any run of closing parentheses (a parenthesized
    # designator, nested or spaced), block comments (tempered) and line
    # comments, then the call parenthesis (the delta audits' C729-01, D03 and
    # D04 forms). The block body is tempered and the line body possessive, and
    # the iteration carries no trailing whitespace, so a run of comments —
    # separated or not, a slash banner included — cannot partition in
    # exponentially many ways (r13-F1/F2; the Swift declaration match has the
    # same shape). The bare word used to be
    # matched on every language's raw code, so the English verb in a comment
    # of any language seeded the unit (the documented accident; three live
    # comment-word hits in the swift-jpeg corpus).
    r'\bgets(?:\s*\)|\s*(?:(?s:/\*(?:(?!\*/).)*\*/)|//[^\n]*+))*\s*\(',
    r'\bSTDIN\b',
    r'\$stdin\b',
    r'\bENV\s*(\[|\.(fetch|values_at|dig|to_h|slice)\b)',
    # Standard input
    r'\binput\s*\(',
    r'sys\.stdin',
    r'fileinput\.',
    # Environment variables (often contain secrets/config)
    r'os\.environ\[',
    r'os\.getenv\s*\(',
    r'environ\.get\s*\(',
    # Streamlit (user input widgets)
    r'st\.(text_input|text_area|number_input|selectbox|multiselect)',
    r'st\.(slider|checkbox|radio|file_uploader|date_input|time_input)',
    r'st\.(color_picker|camera_input|data_editor)',
    # File reading (external data source)
    r'open\s*\([^)]*["\']r',
    r'Path\([^)]*\)\.read_',
    # WebSocket message handlers
    r'on_message|onmessage|message\.data',
    r'websocket\.receive',
    # PHP superglobals (request/server/file/cookie input)
    r'\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)\b',
    r'\$HTTP_RAW_POST_DATA\b',
    r'php://input',
    r'\bfile_get_contents\s*\(\s*["\']php://input',
    r'\bfilter_input\s*\(',
    # Symfony request reads, anchored to a $request / $req / $this->request
    # receiver so they read HTTP input, not an unrelated ->query->all() on an
    # ORM builder or a ->headers->get() on the app's own response object.
    #  - request bags:   $request->query->get(...) / ->request-> / ->cookies-> / ...
    #  - direct methods: $request->get(...) / ->getPayload() / ->getContent() /
    #                    ->toArray() / ->input(...) / ->all()
    r'(\$(request|req)\b|\$this\s*->\s*request\b)\s*->\s*(query|request|cookies|attributes|headers|files)\s*->\s*(get|all)\s*\(',
    r'(\$(request|req)\b|\$this\s*->\s*request\b)\s*->\s*(get|getPayload|getContent|toArray|input|all)\s*\(',
    # Swift daemon / CLI / stdin / XPC / network input surfaces. Apple's
    # security-pcc and similar frameworks expose their attack surface through
    # daemon request handling (XPC listeners, network listeners) and CLI/stdin —
    # not a web `main`. A method that reads one of these IS a user-input entry
    # point even when it is `internal` (so public-API seeding alone would miss it).
    r'CommandLine\.arguments',
    r'ProcessInfo\.processInfo\.(arguments|environment)',
    r'\breadLine\s*\(',
    r'FileHandle\.standardInput',
    r'\bNSXPCListener\b',
    r'\bshouldAcceptNewConnection\b',
    r'\bxpc_connection_',
    r'\bNWListener\b',
    # Rust CLI / stdin / env input surfaces: a function that reads these IS a
    # user-input entry point even when it carries no route/main marker of its
    # own (e.g. a helper called from `main` via `std::env::args()`).
    # #355: std::env::var — the ORDINARY env read — was missing (args was
    # listed; var was not), so a Rust config reader seeded through neither
    # route.
    r'std::env::args',
    r'\benv::args(?:_os)?\b',
    r'std::env::var',
    # wave r1 (fable): the trailing \b rejected env::var_os / env::vars —
    # after `use std::env;` (the idiomatic import) the short forms were
    # unseeded through BOTH routes while the fully-qualified form matched.
    r'\benv::var(?:s|_os)?\b',
    r'\bstd::io::stdin\b',
    r'\bio::stdin\b',
    r'\bstdin\(\)',
    # #355: JavaScript/TypeScript CLI / env / stdin — Node reads argv through
    # process.argv, configuration AND SECRETS through process.env, and stdin
    # through process.stdin; the argv-parse libraries and readline are the same
    # surface as Python's argparse/click block above. The JS parser assigns
    # these units unit_type=function (typescript_analyzer.js) with NO
    # cli_handler classifier, so without this block NEITHER check seeds them.
    r'process\.argv',
    r'process\.env',
    r'process\.stdin',
    r'\byargs\b',
    r'\bcommander\b',
    r'\bminimist\b',
    r'\breadline\b',
    # #355: Go env reads — os.Getenv / os.LookupEnv. argv needs no idiom (the
    # parser classifies os.Args code as cli_handler, extractor.go:344, so
    # Check 1 seeds it), but env had no route at all; flag. is the CLI-args
    # idiom for the flag package (flag.Parse/flag.String).
    r'\bos\.Getenv\s*\(',
    r'\bos\.LookupEnv\s*\(',
    r'\bflag\.',
    # #355: C CLI / env — getenv( and argc/argv: a non-`main` helper taking
    # argc/argv is seeded only under apps/ via the parser's cli_handler gate
    # (c/function_extractor.py:353-356), a property of the DIRECTORY, not of
    # the code; the idiom closes the gap for every directory. Over-seeding is
    # the safe direction (a false entry point costs analysis budget; a missing
    # one silently drops a unit and everything reachable only through it).
    # `\bgetenv\s*\(` also covers PHP's getenv() — the lists are not
    # language-scoped (the documented \bgets\b accident above).
    r'\bgetenv\s*\(',
    r'\bargv\b',
    r'\bargc\b',
    # #355: PHP CLI forms — the web-superglobal pattern covers
    # $_SERVER['argv'] and $_ENV by accident; the direct CLI forms matched
    # nothing.
    r'\$argv\b',
    # #355: Zig CLI / env — std.process args (one prefix covers args and
    # argsAlloc) and the env-var reader. The Zig parser assigns
    # unit_type=function with no cli route.
    r'std\.process\.args',
    r'getEnvVarOwned',
]

# Patterns that indicate module-level scripts with user input
MODULE_LEVEL_INPUT_PATTERNS = [
    r'if\s+__name__\s*==\s*["\']__main__["\']',
    r'sys\.argv',
    r'\binput\s*\(',
    r'argparse\.',
    # PHP file-scope scripts: superglobal reads and WordPress hook dispatch
    # (procedural plugins/themes register handlers at the top level).
    r'\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES|ENV|SESSION)\b',
    r'php://input',
    r'\badd_action\s*\(',
    r'\badd_filter\s*\(',
    r'\bdo_action\s*\(',
    r'\bapply_filters\s*\(',
    # Ruby file-scope scripts (bin/ executables, Rakefiles): CLI args, stdin and
    # env reads that run on load, so a module_level unit carrying them is a
    # user-input entry point.
    # (#729 leg 2 — the bare ``gets`` moved to the Ruby-only list: the
    # documented over-seed from comments of any language)
    r'\bARGV\b',
    r'\bSTDIN\b',
    r'\$stdin\b',
    r'\bENV\[',
    r'\bgets(?:\s*\)|\s*(?:(?s:/\*(?:(?!\*/).)*\*/)|//[^\n]*+))*\s*\(',
]


class EntryPointDetector:
    """
    Detects entry points in a codebase where user input enters the application.

    Entry points are the starting points for reachability filtering. What the
    filter computes today is call-graph reachability: a unit with no recorded
    call path from any entry point is dropped — a claim about the parsed
    call graph, not a proof of unexploitability (an edge the parser did not
    record produces the same result as dead code). "Taint analysis" is the
    roadmap framing, not a description of the current filter.

    Attributes:
        functions: Dict of func_id -> func_data from extractor
        call_graph: Forward call graph (func_id -> [called_func_ids])
        entry_points: Set of func_ids identified as entry points
        entry_point_details: Dict with details about why each is an entry point
    """

    def __init__(self, functions: Dict, call_graph: Dict):
        """
        Initialize the detector.

        Args:
            functions: Dict mapping func_id to function metadata
            call_graph: Forward call graph from CallGraphBuilder
        """
        self.functions = functions
        self.call_graph = call_graph
        self.entry_points: Set[str] = set()
        self.entry_point_details: Dict[str, Dict] = {}

        # Compile regex patterns for efficiency
        self._decorator_patterns = [
            re.compile(p, re.IGNORECASE) for p in ENTRY_POINT_DECORATORS
        ]
        self._route_attribute_patterns = [
            re.compile(p, re.IGNORECASE) for p in ROUTE_ATTRIBUTE_PATTERNS
        ]
        self._input_patterns = [
            re.compile(p) for p in USER_INPUT_PATTERNS
        ]
        # #729: the Ruby-only bare-gets heuristics, applied to Ruby units only
        self._ruby_only_input_patterns = [re.compile(p) for p in RUBY_ONLY_INPUT_PATTERNS]
        self._module_input_patterns = [
            re.compile(p) for p in MODULE_LEVEL_INPUT_PATTERNS
        ]

    def detect_entry_points(self) -> Set[str]:
        """
        Identify all entry points in the codebase.

        Returns:
            Set of func_ids that are entry points
        """
        for func_id, func_data in self.functions.items():
            reasons = self._get_entry_point_reasons(func_data)
            if reasons:
                self.entry_points.add(func_id)
                self.entry_point_details[func_id] = {
                    'reasons': reasons,
                    'unit_type': _unit_type(func_data),
                    'name': func_data.get('name'),
                    # A synthesized fuzz harness seeds the BFS (unit_type=main) but
                    # is NOT a real structural entry point; record the tag so the
                    # blackout advisory can exclude it from the structural count.
                    'synthetic_harness': bool(
                        func_data.get('synthetic_harness')
                        or func_data.get('syntheticHarness')),
                    # A build.rs / examples/ / benches/ `main` seeds the BFS
                    # (unit_type=main) but is NOT the crate's runtime entry point;
                    # tag it so the blackout advisory excludes it from the
                    # structural count (the seed is kept).
                    'non_runtime_main': _is_non_runtime_main(
                        func_data.get('file_path') or func_data.get('filePath') or ''),
                }

        return self.entry_points

    def _get_entry_point_reasons(self, func_data: Dict) -> List[str]:
        """
        Determine why a function is an entry point.

        Args:
            func_data: Function metadata from extractor

        Returns:
            List of reasons (empty if not an entry point)
        """
        reasons = []

        # Check 1: Unit type indicates entry point
        unit_type = _unit_type(func_data)
        if unit_type in ENTRY_POINT_TYPES:
            reasons.append(f'unit_type:{unit_type}')

        # Check 1b: A function named `main` is a program execution root by name,
        # even when the extractor classified its unit_type as something else
        # (defensive: covers language extractors that emit a generic unit_type
        # for main). A program's main is an entry point; over-approximating it
        # is reachability-safe.
        elif func_data.get('name') == 'main':
            reasons.append('name:main')

        # Check 1b-2 (#836): the AWS Lambda handler NAMING convention — the
        # platform's default configuration invokes
        # `def lambda_handler(event, context)` as the deployment's entry
        # point. A handler's body typically matches no user-input pattern
        # (the event-dict read is not one), so the name rule is the only
        # seed route. Idiom-set membership of the same kind Check-1b grants
        # `main` (also a naming convention, not a configured guarantee),
        # never a claim that every function with the name is externally
        # invoked. Exact-match on the row's bare `name` field: python/ruby/
        # php rows carry the bare name (a method named lambda_handler seeds
        # — defensible over-seed), while the JS/TS rows carry
        # `Class.method`, so the convention does not fire there (a
        # cross-language asymmetry of the name field, documented).
        if func_data.get('name') == 'lambda_handler':
            reasons.append('name:lambda_handler')

        # Check 1c: A PHP 8 routing attribute (#[Route]/#[Get]/#[Post]/...) marks
        # the method as a route handler INDEPENDENT of the class name. Symfony /
        # API-Platform endpoints live on classes not named *Controller, which the
        # PHP extractor's name/path-based classifier leaves as a plain `method`;
        # the attribute is the authoritative signal.
        decorators = func_data.get('decorators', [])
        decorators_str = ' '.join(decorators)
        for pattern in self._route_attribute_patterns:
            if pattern.search(decorators_str):
                reasons.append('unit_type:route_handler')
                break

        # Check 2: Decorators indicate entry point
        for pattern in self._decorator_patterns:
            if pattern.search(decorators_str):
                reasons.append(f'decorator:{pattern.pattern}')
                break  # One decorator match is enough

        # Check 3: Code contains user input patterns
        # #729 (leg 1): a Swift lifecycle hook is a STRUCTURAL entry point —
        # the framework invokes it, so it never depends on a tier-gated
        # LLM signal surviving a prompt change
        if is_swift_framework_hook(func_data):
            reasons.append('name:swift_framework_hook')
        code = func_data.get('code', '')
        # The general patterns read RAW code on every language (r16-F2): the
        # comment strip's over-strip residual (a ``#`` inside a regex, ``%w``,
        # ``?#`` or a nested interpolation quote) would otherwise turn a real
        # read after it on the same line into a lost seed — a prune, the one
        # direction this file forbids. The price is an over-seed: a Ruby
        # comment carrying a call form (``# gets() reads``) still seeds
        # through the C pattern (disclosed; never a prune).
        for pattern in self._input_patterns:
            match = pattern.search(code)
            if match:
                reasons.append(f'input_pattern:{match.group(0)[:30]}')
                break  # One input pattern is enough
        # #729 (leg 2): Ruby's bare Kernel#gets, on Ruby units only (r15-F3:
        # only when the general loop found nothing — one input reason a unit)
        if _is_ruby_unit(func_data) and not any(r.startswith('input_pattern:') for r in reasons):
            for pattern in self._ruby_only_input_patterns:
                match = pattern.search(_strip_ruby_comments(code))
                if match:
                    reasons.append(f'input_pattern:{match.group(0)[:30]}')
                    break

        # Check 4: Module-level code with input patterns
        if unit_type == 'module_level':
            for pattern in self._module_input_patterns:
                if pattern.search(code):
                    reasons.append('module_level_with_input')
                    break
            # #729 (leg 2): Ruby's bare gets at module level, Ruby units only
            if _is_ruby_unit(func_data):
                for pattern in self._ruby_only_input_patterns:
                    if pattern.search(_strip_ruby_comments(code)):
                        reasons.append('module_level_with_input')
                        break

        return reasons

    def is_entry_point(self, func_id: str) -> bool:
        """Check if a function is an entry point."""
        if not self.entry_points:
            self.detect_entry_points()
        return func_id in self.entry_points

    def get_entry_point_reason(self, func_id: str) -> str:
        """Get human-readable reason why func_id is an entry point."""
        if func_id not in self.entry_point_details:
            return ""
        details = self.entry_point_details[func_id]
        return "; ".join(details.get('reasons', []))

    def get_statistics(self) -> Dict:
        """Get statistics about detected entry points."""
        if not self.entry_points:
            self.detect_entry_points()

        by_type = {}
        by_reason = {}

        for func_id, details in self.entry_point_details.items():
            unit_type = details.get('unit_type', 'unknown')
            by_type[unit_type] = by_type.get(unit_type, 0) + 1

            for reason in details.get('reasons', []):
                reason_category = reason.split(':')[0]
                by_reason[reason_category] = by_reason.get(reason_category, 0) + 1

        return {
            'total_entry_points': len(self.entry_points),
            'total_functions': len(self.functions),
            'entry_point_percentage': round(
                len(self.entry_points) / len(self.functions) * 100, 1
            ) if self.functions else 0,
            'by_unit_type': by_type,
            'by_reason_category': by_reason,
        }


def library_seed_ids(functions):
    """Public-API seed set for library-mode reachability.

    A pure library exposes no main/route/CLI entry point, so the structural
    detector finds nothing and the whole library is filtered out (0 reachable).
    In library-mode the *public surface* IS the entry surface: seed every
    exported/public function and let the forward BFS pull in its callees.

    Public = exported AND not name-private. Honours ``is_exported``/``isExported``
    when the parser provides it (C/Go/JS exclude static/unexported); for parsers
    without the field (python/ruby/php) it defaults True and the leading-underscore
    name heuristic decides. Both key casings are accepted because the subprocess
    pipelines normalize to camelCase while the on-disk call_graph is snake_case.
    The bias is intentionally toward over-seeding (more reachable = more analysed),
    never under-seeding.
    """
    seeds = set()
    for func_id, fd in functions.items():
        name = (fd.get("name") or func_id.rsplit(":", 1)[-1]).split(".")[-1]
        exported = fd.get("is_exported", fd.get("isExported", True))
        if exported and not name.startswith("_"):
            seeds.add(func_id)
    return seeds


def real_entry_point_ids(entry_points, functions):
    """Entry-point ids that are REAL structural seeds — excludes synthesized
    fuzz harnesses.

    A libFuzzer ``fuzz_target!`` harness is lifted as an entry point with
    ``unit_type=main`` (so it seeds the BFS) but it is NOT a program root: it is
    tagged ``synthetic_harness=True``. When the ONLY seeds are synthetic
    harnesses — a pure-library-plus-fuzz target whose real public API is often
    macro-hidden from the call graph — the keep-all blackout net must still fire
    instead of trusting the harness-only reachable set, which would silently drop
    the un-reached exported surface. Shared by ``core.parser_adapter`` and the
    rust pipeline so the two nets cannot drift. Both key casings are accepted
    (subprocess pipelines normalize to camelCase while the on-disk call_graph is
    snake_case), matching ``library_seed_ids``.
    """
    return {
        ep for ep in entry_points
        if not (functions.get(ep, {}).get("synthetic_harness")
                or functions.get(ep, {}).get("syntheticHarness"))
    }


# Reason categories that indicate a STRUCTURAL entry point — a real route, program
# main, CLI command, framework handler, or decorator-marked endpoint — as opposed
# to an INCIDENTAL match (code merely contains an input-reading pattern). A result
# seeded ONLY by incidental matches is the library-blackout signature: the public
# API was never a seed, so the BFS dropped the core.
_STRUCTURAL_REASON_CATEGORIES = {"unit_type", "decorator", "name"}


def classify_seeds(entry_point_details):
    """(structural, incidental) counts over the real seeds.

    Shared by the blackout advisory and the reachability_filter metadata so
    the three pipeline call sites (core/parser_adapter, the rust and swift
    test_pipelines) cannot drift apart. Mirrors the advisory's rule exactly:
    synthetic harnesses and non-runtime mains are excluded from both counts.
    """
    structural = incidental = 0
    for d in (entry_point_details or {}).values():
        if d.get("synthetic_harness") or d.get("non_runtime_main"):
            continue
        if any(r.split(":", 1)[0] in _STRUCTURAL_REASON_CATEGORIES
               for r in d.get("reasons", [])):
            structural += 1
        else:
            incidental += 1
    return structural, incidental


def reachability_filter_record(detector, original_count, entry_point_count,
                                reachable_count, *, keep_all_why=None) -> dict:
    """#768: the ONE ``metadata.reachability_filter`` record shape every
    producing path writes — the core Python path's contract, so the record
    no longer diverges per producing path.

    Before #768 the paths diverged: the core Python path wrote ``warning``
    plus the seed-class counts (the #520 fold), five per-language pipelines
    (javascript/c/go/php/ruby) wrote a bare five-field record with neither,
    and rust and zig wrote NO record at all (their stderr was the only
    witness) — so a maintainer reading a keep-all report could not tell
    which shape produced it, and a record carrying neither key read as a
    completed 0.0%-reduction scan with nothing naming what happened.

    The shape (both branches): the five count fields + the seed-class counts
    (``classify_seeds`` — shared, so the pipeline sites cannot drift), plus
    on the keep-all branch (``keep_all_why`` names the net's own condition):
    the ``warning`` key stating that filtering was NOT applied. The keep-all
    reduction is the int 0 (matching core's hardcoded 0 on its keep-all
    branch, not ``round()``'s 0.0). ``blackout_advisory`` is stamped by the
    caller where it fires (its own key, never the reserved warning slot).
    """
    keep_all = keep_all_why is not None
    rec = {
        "original_units": original_count,
        "entry_points": entry_point_count,
        "reachable_units": original_count if keep_all else reachable_count,
        "filtered_out": 0 if keep_all else original_count - reachable_count,
        "reduction_percentage": 0 if keep_all else (
            round((1 - reachable_count / original_count) * 100, 1)
            if original_count > 0 else 0),
    }
    rec["structural_entry_points"], rec["incidental_entry_points"] = (
        classify_seeds(detector.entry_point_details))
    if keep_all:
        rec["warning"] = (
            f"{keep_all_why} — kept all units unfiltered to avoid a silent "
            "blackout; reachable filtering was NOT applied.")
    return rec


def _is_non_runtime_main(file_path: str) -> bool:
    """True when a `main` in this file runs at build/example/bench time rather
    than as the crate's deployed runtime entry point, so it must NOT count as a
    structural entry point for the blackout advisory. The main is still SEEDED
    (over-seeding is reachability-safe); only the advisory's structural count
    excludes it. Mirrors the ``synthetic_harness`` exclusion, path-based on Cargo
    conventions:

      * a crate-root ``build.rs`` (compile-time build script), and
      * ``examples/`` and ``benches/`` targets (auxiliary binaries that consume
        the public API rather than being it).

    A file UNDER ``src/`` is an ordinary module, never one of these targets, so
    it is left alone (a ``src/build.rs`` module or ``src/examples/`` submodule
    stays structural).

    Scope note: this is a purely path-based check applied to every language's
    functions (the detector is shared across all parsers), not gated to Rust.
    ``build.rs`` is Rust-specific, but ``examples/`` and ``benches/`` are a
    common cross-language layout for non-runtime auxiliary code, so treating a
    top-level ``examples/``/``benches/`` main as non-structural is intended for
    any language — a Go/Python ``examples/`` demo is a consumer of the API, not
    its structural entry point. The effect is confined to the advisory string
    (never seeding), so the worst case is the library-blackout advisory firing
    for a project whose only entry lives under ``examples/`` — which is itself a
    library-shaped project the advisory means to flag.

    Documented residual limits: a build script renamed via Cargo's
    ``build = "custom.rs"`` manifest key is not recognised; a non-crate-root file
    literally named ``build.rs`` (e.g. ``scripts/build.rs``) is over-tagged
    (advisory noise only); and — pre-existing, orthogonal to this change — the
    advisory itself is written only to ``metadata.reachability_filter.warning``
    and stderr, not the CLI JSON/exit envelope, so a correctly-fired warning is
    not yet surfaced to a CI consumer. This is a conservative check: an
    unknown/empty path returns False (counts structural, i.e. pre-fix
    behaviour), never dropping a real structural seed.
    """
    if not file_path:
        return False
    parts = file_path.replace("\\", "/").split("/")
    ancestors = parts[:-1]
    if "src" in ancestors:
        return False
    if parts[-1] == "build.rs":
        return True
    return "examples" in ancestors or "benches" in ancestors


def blackout_warning(entry_point_details, original_count, reachable_count,
                     library_mode=False, reduction_threshold=0.90,
                     extra_seed_count=0):
    """Advisory string when a reachability result looks like a silent library
    blackout, else None. This is ADVISORY ONLY — it never changes which units
    are kept.

    ``extra_seed_count`` (the fable+astra fold, #520): the number of
    ACCEPTED-EFFECTIVE caller-supplied seeds (deduplicated, resolved to graph
    nodes — never the raw list length). Empty detector details with extras
    present is no longer a mute (the old >=0.90 fire there was silently
    dropped — the #520 class re-created): the extras are NAMED as
    unclassified instead. Extras are never claimed structural or incidental.

    Two triggers (both off when ``library_mode`` is set, since then the public
    API was deliberately seeded and a high reduction is the intended result):
      * total blackout — 0 of N units kept (no seedable frontier); or
      * incidental-only seeding — NO STRUCTURAL entry point was found (every
        real seed is an incidental ``input_pattern`` match). #520: the old
        ``reduction >= threshold`` gate made this advisory provably silent for
        exactly the measured class (an 87.9% collapse sits under a 0.90 band)
        — the gate is dropped; the advisory fires at any reduction, with the
        wording scaled to what actually happened (a sub-threshold reduction
        kept most units and must not claim the core was dropped). This is the
        case that slips past the zero-seed net: a handful of incidental seeds
        yield a high reduction that looks like success while the real public
        API surface was never analysed (e.g. a C/JS parser library).
    """
    if original_count <= 0 or library_mode:
        return None
    if reachable_count == 0:
        return (f"Reachability kept 0 of {original_count} units — total blackout "
                f"(no entry point could seed the frontier). If this is a library, "
                f"re-run with --library-mode to seed the exported public API surface.")
    reduction = 1.0 - (reachable_count / original_count)
    structural, incidental = classify_seeds(entry_point_details)
    # #520 (the fable+astra fold): the ratio gate is dropped — the advisory
    # fires whenever NO seed is structural, at any reduction, with the wording
    # scaled to what actually happened. EMPTY details is no longer a mute
    # (the old gate fired there at >=90% — silencing it re-created the #520
    # class on the LLM path): the caller-supplied seeds are NAMED as
    # unclassified instead. The caller passes the accepted-effective seed
    # count (deduplicated, resolved to graph nodes) via extra_seed_count.
    if structural == 0:
        if not entry_point_details and extra_seed_count:
            # Caller-supplied roots only: describe them, never mute — the
            # provenance says "chosen by the caller", not "structural".
            if reduction >= reduction_threshold:
                return (f"Reachability kept {reachable_count} of {original_count} units "
                        f"({reduction * 100:.0f}% pruned) with NO structural entry point "
                        f"detected (route/main/CLI/handler) — the {extra_seed_count} "
                        f"caller-supplied root(s) that seeded this run are unclassified. "
                        "If this is a library, the public API surface may not have been "
                        "seeded — re-run with --library-mode to seed it explicitly.")
            return (f"Reachability found NO structural entry point "
                    f"(route/main/CLI/handler) — the {extra_seed_count} "
                    f"caller-supplied root(s) that seeded this run are unclassified "
                    f"({reachable_count} of {original_count} units kept, "
                    f"{reduction * 100:.0f}% pruned). If this is a library, "
                    "re-run with --library-mode to seed the public API explicitly.")
        if not entry_point_details and not extra_seed_count:
            # No detector details AND no caller seeds: the old code was silent
            # here below the threshold too — unchanged (nothing seeded the run
            # that the keep-all net did not already catch).
            return None
        if extra_seed_count:
            # Mixed: detector found incidental seeds AND caller supplied some.
            # Name both; never claim "only incidental" while extras exist.
            if reduction >= reduction_threshold:
                return (f"Reachability kept {reachable_count} of {original_count} units "
                        f"({reduction * 100:.0f}% pruned) but found NO structural entry point "
                        f"(route/main/CLI/handler) — {incidental} incidental code-pattern "
                        f"seed(s) and {extra_seed_count} caller-supplied unclassified "
                        f"root(s). This is the library-blackout pattern: the public API "
                        f"was not seeded, so the core may have been dropped. Re-run with "
                        f"--library-mode to seed the exported public API.")
            return (f"Reachability found NO structural entry point "
                    f"(route/main/CLI/handler) — {incidental} incidental code-pattern "
                    f"seed(s) and {extra_seed_count} caller-supplied unclassified "
                    f"root(s) ({reachable_count} of {original_count} units kept, "
                    f"{reduction * 100:.0f}% pruned). The public API surface was "
                    f"not seeded; if this is a library, re-run with "
                    f"--library-mode to seed it explicitly.")
        if reduction >= reduction_threshold:
            return (f"Reachability kept {reachable_count} of {original_count} units "
                    f"({reduction * 100:.0f}% pruned) but found NO structural entry point "
                    f"(route/main/CLI/handler) — only incidental code-pattern seeds. This is "
                    f"the library-blackout pattern: the public API was not seeded, so the core "
                    f"was dropped. Re-run with --library-mode to seed the exported public API.")
        return (f"Reachability found NO structural entry point (route/main/CLI/"
                f"handler) — only incidental code-pattern seeds ({reachable_count} "
                f"of {original_count} units kept, {reduction * 100:.0f}% pruned). "
                f"The public API surface was not seeded; if this is a library, "
                f"re-run with --library-mode to seed it explicitly.")
    return None
