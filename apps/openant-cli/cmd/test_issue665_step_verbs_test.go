package cmd

// #665 Finding 1 (the PR-889 deep-code review's BLOCKING catch): the
// isolation fix removed the leftover detached checkout but did not
// re-point the step verbs that read SOURCE from the project context.
// Pre-isolation those verbs read the PR head by that leftover checkout;
// after it they read the user's BASE tree while the dataset and
// project.json name the PR head — silently, exit 0 (a PR-ADDED file
// yields no context at all, a PR-MODIFIED file yields BASE content at the
// PR's line numbers).
//
// The executed differential that proves it is a REGRESSION and not a
// pre-existing gap (scratch binaries, offline fixture, fake interpreter
// recording the --repo-path the engine was handed):
//
//	OLD (merge-base 3ceb3ad2) enhance/verify/dynamic-test --repo-path
//	  = <userrepo>, tree HEAD = the PR head, pr_added_b.txt=yes
//	NEW (PR head 26c61535)    enhance/verify/dynamic-test --repo-path
//	  = <userrepo>, tree HEAD = the BASE,   pr_added_b.txt=NO, rc=0
//
// These witnesses pin the fix at BOTH levels the PR's own cycle-3 notes
// call for: the in-process helper (resolveStepRepoPath) and the real CLI
// wiring in each verb (the E1/E2 class — a helper-only battery leaves the
// three call sites and their exit arms unguarded).
//
// MUTATION RECEIPT (3 rounds, 22 mutants against the full ./cmd +
// ./internal/git suites). Killed: the tree assignment in each of the three
// verbs; every cleanupPR() arm (final and interrupted) in all three; the
// helper's explicit---repo-path guard, its Kind guard, its PR guard, its
// return value; the staleness warning; and the scan --pr manifest coupling
// (the review's M23). Two gaps the rounds FOUND and this file now closes:
// the `meta.PR <= 0` guard was reachable only through a diff-without-PR
// record (no test seeded one), and the interrupted arms of verify and
// dynamic-test were unpinned because the failure-arm driver ran enhance
// alone.
//
// KNOWN SURVIVOR, stated rather than hidden: removing cleanupPR() from the
// `python.Invoke` err != nil arm is not detected. That arm fires only on a
// Start/wait failure, which the pre-validated runtime makes unreachable
// through this harness — the engine-crash shape returns err == nil with
// Status:"error" and flows the FINAL arm instead. Same class as the PR's
// own acknowledged M17 survivor on parse.go's invoke-error arm.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/knostic/open-ant-cli/internal/config"
	"github.com/knostic/open-ant-cli/internal/git"
)

// issue665InitPRProject drives the REAL `init --pr 7` against the offline
// fixture and returns the project name plus its scan dir, with the
// artifacts the step verbs stat already in place. The PR head is the
// stamped commit; the user's clone stays on main at base.
func issue665InitPRProject(t *testing.T, repoDir, binDir, name string, prHead string) string {
	t.Helper()
	initPRDriveFlags(t, repoDir, name, "", 7)
	initPRPreflight(t, binDir)
	_ = captureStderr(t, func() { runInit(nil, []string{repoDir}) })
	if got := persistedCommitSHA(t, name); got != prHead {
		t.Fatalf("precondition: init stamped %s, want the PR head %s", got, prHead)
	}
	meta, err := config.LoadScanMeta(name, config.ShortSHA(prHead), "go")
	if err != nil {
		t.Fatalf("precondition: load init's meta: %v", err)
	}
	if meta.PR != 7 {
		t.Fatalf("precondition: init's meta carries PR=%d, want 7", meta.PR)
	}
	scanDir, err := config.ScanDir(name, config.ShortSHA(prHead), "go")
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		t.Fatalf("mkdir scan dir: %v", err)
	}
	// the files the verbs resolve/stat before reaching the engine
	for _, f := range []string{"dataset.json", "results.json", "analyzer_output.json", "pipeline_output.json"} {
		if err := os.WriteFile(filepath.Join(scanDir, f), []byte("{}"), 0o600); err != nil {
			t.Fatalf("seed %s: %v", f, err)
		}
	}
	return scanDir
}

// TestIssue665StepVerbsReadPRHead is the end-to-end wiring witness: after
// `init --pr 7`, each source-reading step verb must hand the engine the
// ISOLATED worktree carrying the PR head — never the user's BASE checkout
// — and must sweep the workspace on its way out. This is the test that
// fails on the PR-889 head (all three hand over <userrepo> at the base).
func TestIssue665StepVerbsReadPRHead(t *testing.T) {
	if os.Getenv(issue665RoleEnv) != "" {
		t.Skip("the helper roles must not run the witness drivers")
	}
	for _, verb := range []string{"enhance", "verify", "dynamic-test"} {
		t.Run(verb, func(t *testing.T) {
			repoDir, binDir, base, prHeads := issue665Env(t)
			issue665Preflight(t, binDir)
			issue665InitPRProject(t, repoDir, binDir, "p889-"+verb, prHeads[7])
			t.Setenv(issue665ShapeEnv, "success")

			rec, rc := issue665RunCLI(t, repoDir, verb)

			if rec.Verb != verb {
				t.Errorf("the engine verb = %q, want %s", rec.Verb, verb)
			}
			if rec.RepoPathFlag == "" {
				t.Fatalf("%s handed the engine NO --repo-path (rc=%d) — nothing to assert on", verb, rc)
			}
			if rec.RepoPathFlag == repoDir {
				t.Errorf("#665 Finding 1: %s handed the engine the USER's BASE checkout (%s) — the dataset is stamped at the PR head %s, so a PR-added file yields no context and a PR-modified file yields BASE content at the PR's line numbers",
					verb, rec.RepoPathFlag, prHeads[7])
			}
			if !strings.Contains(filepath.Base(rec.RepoPathFlag), "openant-pr-") {
				t.Errorf("%s's --repo-path is not an openant isolated worktree: %s", verb, rec.RepoPathFlag)
			}
			if !rec.PRFilePresent {
				t.Errorf("%s: the PR head's committed file is absent from the tree the engine was handed (%s)", verb, rec.RepoPathFlag)
			}
			// read DURING the run: the verb sweeps the workspace on its
			// way out, so the test cannot rev-parse it afterwards
			if rec.TreeHeadSHA != prHeads[7] {
				t.Errorf("%s: the tree handed to the engine is at %s, want the PR head %s", verb, rec.TreeHeadSHA, prHeads[7])
			}
			// the isolation guarantees the fix must preserve
			if got := issue665Rev(t, repoDir, "HEAD"); got != base {
				t.Errorf("%s moved the user's checkout: %s -> %s", verb, base, got)
			}
			if refs := issue665PRRefs(t, repoDir); len(refs) != 0 {
				t.Errorf("%s left the unique refs behind: %v", verb, refs)
			}
			issue665AssertNoScratchWorktrees(t, repoDir, verb)
			if rc != 0 {
				t.Errorf("%s exit code = %d, want 0", verb, rc)
			}
		})
	}
}

// TestIssue665StepVerbsSweepOnFailureArms pins the exit arms the success
// path cannot reach: for EVERY source-reading verb, an engine that fails
// (exit 2) and one that reports "interrupted" (exit 130) must each still
// hand over the PR head and sweep the workspace. Driving only one verb
// here left the other two verbs' interrupted arms unpinned (an executed
// mutant survived the battery), so the loop is over the full cross
// product.
func TestIssue665StepVerbsSweepOnFailureArms(t *testing.T) {
	if os.Getenv(issue665RoleEnv) != "" {
		t.Skip("the helper roles must not run the witness drivers")
	}
	for _, verb := range []string{"enhance", "verify", "dynamic-test"} {
		for _, shape := range []struct {
			name string
			env  string
			want int
		}{
			{name: "engine-crash", env: "engine-crash", want: 2},
			{name: "interrupted", env: "interrupted", want: 130},
		} {
			t.Run(verb+"/"+shape.name, func(t *testing.T) {
				repoDir, binDir, base, prHeads := issue665Env(t)
				issue665Preflight(t, binDir)
				issue665InitPRProject(t, repoDir, binDir, "p889-arm-"+verb+"-"+shape.name, prHeads[7])
				t.Setenv(issue665ShapeEnv, shape.env)

				rec, rc := issue665RunCLI(t, repoDir, verb)

				if rec.RepoPathFlag == repoDir {
					t.Errorf("the %s arm handed the engine the user's BASE checkout: %s", shape.name, rec.RepoPathFlag)
				}
				if rec.TreeHeadSHA != prHeads[7] {
					t.Errorf("the %s arm handed the engine a tree at %s, want the PR head %s", shape.name, rec.TreeHeadSHA, prHeads[7])
				}
				if rc != shape.want {
					t.Errorf("exit code = %d, want %d (the %s arm)", rc, shape.want, shape.name)
				}
				if refs := issue665PRRefs(t, repoDir); len(refs) != 0 {
					t.Errorf("the %s arm left the unique refs behind: %v", shape.name, refs)
				}
				issue665AssertNoScratchWorktrees(t, repoDir, verb+"/"+shape.name)
				if got := issue665Rev(t, repoDir, "HEAD"); got != base {
					t.Errorf("the %s arm moved the user's checkout: %s -> %s", shape.name, base, got)
				}
			})
		}
	}
}

// issue665AssertNoScratchWorktrees asserts no openant scratch worktree is
// still registered in the user's clone.
func issue665AssertNoScratchWorktrees(t *testing.T, repoDir, who string) {
	t.Helper()
	out, err := exec.Command("git", "-C", repoDir, "worktree", "list", "--porcelain").Output()
	if err != nil {
		t.Fatalf("worktree list: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if w, ok := strings.CutPrefix(line, "worktree "); ok {
			w = strings.TrimSpace(w)
			if strings.Contains(filepath.Base(w), "openant-pr-") {
				t.Errorf("%s left a scratch worktree registered: %s", who, w)
			}
		}
	}
}

// TestIssue665StepRepoPathAdoptsPRHead is the in-process helper witness:
// a project whose scan record names a PR resolves to a freshly fetched
// isolated worktree AT the PR head, and hands back the workspace for the
// caller's exit arms.
func TestIssue665StepRepoPathAdoptsPRHead(t *testing.T) {
	repoDir, binDir, base, prHeads := issue665Env(t)
	issue665Preflight(t, binDir)
	issue665InitPRProject(t, repoDir, binDir, "p889-helper", prHeads[7])

	ctx := &projectContext{
		Project:  &config.Project{Name: "p889-helper", CommitSHA: prHeads[7], CommitSHAShort: config.ShortSHA(prHeads[7]), Language: "go"},
		RepoPath: repoDir,
		Language: "go",
	}
	var tree string
	var prwt prWorkspace
	var err error
	warn := captureStderr(t, func() { tree, prwt, err = resolveStepRepoPath(ctx, false) })
	if err != nil {
		t.Fatalf("resolveStepRepoPath: %v", err)
	}
	defer git.CleanupPRWorktree(repoDir, prwt.Worktree, prwt.Ref)

	if tree == "" || prwt.Worktree == "" || prwt.Ref == "" {
		t.Fatalf("the helper did NOT materialize the PR head: tree=%q prwt=%+v — the verbs would read the user's BASE tree", tree, prwt)
	}
	if tree != prwt.Worktree {
		t.Errorf("the returned tree %q is not the returned workspace %q", tree, prwt.Worktree)
	}
	if tree == repoDir {
		t.Errorf("the helper returned the user's checkout: %s", tree)
	}
	if got := issue665Rev(t, tree, "HEAD"); got != prHeads[7] {
		t.Errorf("the materialized tree is at %s, want the PR head %s", got, prHeads[7])
	}
	if _, serr := os.Stat(filepath.Join(tree, "b.txt")); serr != nil {
		t.Errorf("the PR-added file is absent from the materialized tree: %v", serr)
	}
	if got := issue665Rev(t, repoDir, "HEAD"); got != base {
		t.Errorf("the helper moved the user's checkout: %s -> %s", base, got)
	}
	// the stamped SHA and the materialized head agree, so no staleness note
	if strings.Contains(warn, "has moved since") {
		t.Errorf("an unexpected staleness warning on a matching head: %s", warn)
	}
}

// TestIssue665StepRepoPathHonorsExplicitFlag: an explicit --repo-path is
// the user naming a tree — the helper must never override it, and must
// not fetch anything (no workspace to clean, no residue).
func TestIssue665StepRepoPathHonorsExplicitFlag(t *testing.T) {
	repoDir, binDir, _, prHeads := issue665Env(t)
	issue665Preflight(t, binDir)
	issue665InitPRProject(t, repoDir, binDir, "p889-explicit", prHeads[7])

	ctx := &projectContext{
		Project:  &config.Project{Name: "p889-explicit", CommitSHA: prHeads[7], CommitSHAShort: config.ShortSHA(prHeads[7]), Language: "go"},
		RepoPath: repoDir,
		Language: "go",
	}
	tree, prwt, err := resolveStepRepoPath(ctx, true)
	if err != nil {
		t.Fatalf("resolveStepRepoPath(explicit): %v", err)
	}
	if tree != "" || prwt.Worktree != "" || prwt.Ref != "" {
		t.Errorf("an explicit --repo-path was overridden: tree=%q prwt=%+v", tree, prwt)
	}
	if refs := issue665PRRefs(t, repoDir); len(refs) != 0 {
		t.Errorf("the explicit path still fetched: %v", refs)
	}
}

// TestIssue665StepRepoPathNonPRProjectKeepsUserTree pins the other side:
// a project with no PR in its record keeps the user's checkout — the
// isolated worktree is a --pr-only behaviour, never a default.
func TestIssue665StepRepoPathNonPRProjectKeepsUserTree(t *testing.T) {
	repoDir, binDir, _, _ := issue665Env(t)
	issue665Preflight(t, binDir)
	withTempHome(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	// a project with NO scan record at all
	ctx := &projectContext{
		Project:  &config.Project{Name: "p889-nopr", CommitSHA: "deadbeef", CommitSHAShort: "deadbeef", Language: "go"},
		RepoPath: repoDir,
		Language: "go",
	}
	tree, prwt, err := resolveStepRepoPath(ctx, false)
	if err != nil {
		t.Fatalf("resolveStepRepoPath (no record): %v", err)
	}
	if tree != "" || prwt.Worktree != "" {
		t.Errorf("a project with no scan record fetched a worktree: tree=%q prwt=%+v", tree, prwt)
	}

	// a project whose record is a FULL scan
	if err := config.SaveScanMeta("p889-nopr", "deadbeef", "go", &config.ScanMeta{
		Kind: config.ScanKindFull, Commit: "deadbeef", Language: "go", Status: config.ScanStatusSuccess,
	}); err != nil {
		t.Fatalf("seed the full-scan record: %v", err)
	}
	tree, prwt, err = resolveStepRepoPath(ctx, false)
	if err != nil {
		t.Fatalf("resolveStepRepoPath (full scan): %v", err)
	}
	if tree != "" || prwt.Worktree != "" {
		t.Errorf("a full-scan project fetched a worktree: tree=%q prwt=%+v", tree, prwt)
	}

	// a project whose record is a DIFF scan that is NOT a PR (the
	// `init --diff-base origin/main` shape). This is the ONLY shape that
	// reaches the PR guard itself — the full-scan case above short-circuits
	// one test earlier on Kind, so without this arm a mutant that drops the
	// `meta.PR <= 0` check survives the whole battery (it did).
	if err := config.SaveScanMeta("p889-nopr", "deadbeef", "go", &config.ScanMeta{
		Kind: config.ScanKindDiff, Commit: "deadbeef", Language: "go",
		Base: "origin/main", Scope: "changed_functions", Status: config.ScanStatusSuccess,
	}); err != nil {
		t.Fatalf("seed the diff-without-PR record: %v", err)
	}
	tree, prwt, err = resolveStepRepoPath(ctx, false)
	if err != nil {
		t.Fatalf("resolveStepRepoPath (diff, no PR): %v", err)
	}
	if tree != "" || prwt.Worktree != "" {
		t.Errorf("a --diff-base project (no PR) fetched a worktree: tree=%q prwt=%+v — the isolated worktree is a --pr-only behaviour", tree, prwt)
	}

	// defence in depth: a record carrying a PR number but NOT the diff kind
	// is not reachable through init/scan (both write PR only alongside
	// Kind=diff), but a hand-edited or truncated meta.json can produce it
	// and it must not be read as "fetch this PR".
	if err := config.SaveScanMeta("p889-nopr", "deadbeef", "go", &config.ScanMeta{
		Kind: config.ScanKindFull, Commit: "deadbeef", Language: "go",
		PR: 7, Status: config.ScanStatusSuccess,
	}); err != nil {
		t.Fatalf("seed the kind-full-with-PR record: %v", err)
	}
	tree, prwt, err = resolveStepRepoPath(ctx, false)
	if err != nil {
		t.Fatalf("resolveStepRepoPath (full kind carrying a PR): %v", err)
	}
	if tree != "" || prwt.Worktree != "" {
		t.Errorf("a Kind=full record carrying PR=7 fetched a worktree: tree=%q prwt=%+v", tree, prwt)
	}

	if refs := issue665PRRefs(t, repoDir); len(refs) != 0 {
		t.Errorf("the non-PR paths fetched: %v", refs)
	}
	// a nil context / nil project never fetches either
	if tree, prwt, err = resolveStepRepoPath(nil, false); tree != "" || prwt.Worktree != "" || err != nil {
		t.Errorf("a nil context fetched: tree=%q prwt=%+v err=%v", tree, prwt, err)
	}
}

// TestIssue665StepRepoPathWarnsWhenPRHeadMoved: the one hole the re-fetch
// itself opens — the dataset was stamped at the head init saw, so a PR
// that gained commits since makes the re-fetched head a DIFFERENT tree and
// the dataset's line numbers no longer index it. Loud, not fatal: the
// current head is still strictly closer than the base, and detaching the
// scratch at the stamped SHA cannot work after a force-push drops it.
func TestIssue665StepRepoPathWarnsWhenPRHeadMoved(t *testing.T) {
	repoDir, binDir, _, prHeads := issue665Env(t)
	issue665Preflight(t, binDir)
	issue665InitPRProject(t, repoDir, binDir, "p889-moved", prHeads[7])

	// the PR gains a commit AFTER init stamped its head, authored in a
	// throwaway worktree so the user's checkout is not involved
	newHead := issue665AdvancePRHead(t, repoDir, 7)
	if newHead == prHeads[7] {
		t.Fatalf("precondition: the PR head did not move")
	}

	ctx := &projectContext{
		Project:  &config.Project{Name: "p889-moved", CommitSHA: prHeads[7], CommitSHAShort: config.ShortSHA(prHeads[7]), Language: "go"},
		RepoPath: repoDir,
		Language: "go",
	}
	var tree string
	var prwt prWorkspace
	var err error
	warn := captureStderr(t, func() { tree, prwt, err = resolveStepRepoPath(ctx, false) })
	if err != nil {
		t.Fatalf("resolveStepRepoPath: %v", err)
	}
	defer git.CleanupPRWorktree(repoDir, prwt.Worktree, prwt.Ref)
	if tree == "" {
		t.Fatal("the helper did not materialize anything")
	}
	if got := issue665Rev(t, tree, "HEAD"); got != newHead {
		t.Errorf("the materialized tree is at %s, want the CURRENT PR head %s", got, newHead)
	}
	if !strings.Contains(warn, "has moved since") {
		t.Errorf("no staleness warning for a moved PR head (dataset %s, head now %s): %q", prHeads[7], newHead, warn)
	}
}

// issue665AdvancePRHead pushes one new commit onto origin's
// refs/pull/<n>/head, authored in a throwaway worktree of the user's clone
// (the user's own checkout is never touched), and returns the new head.
func issue665AdvancePRHead(t *testing.T, repoDir string, pr int) string {
	t.Helper()
	g := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v (in %s): %v: %s", args, dir, err, out)
		}
	}
	spec := fmt.Sprintf("pull/%d/head", pr)
	tip := filepath.Join(t.TempDir(), "prtip")
	g(repoDir, "fetch", "-q", "origin", spec+":refs/heads/p889tip", "--force")
	g(repoDir, "worktree", "add", "-q", "--detach", "--", tip, "refs/heads/p889tip")
	t.Cleanup(func() {
		_ = exec.Command("git", "-C", repoDir, "worktree", "remove", "--force", tip).Run()
		_ = exec.Command("git", "-C", repoDir, "branch", "-q", "-D", "p889tip").Run()
	})
	if err := os.WriteFile(filepath.Join(tip, "d.txt"), []byte("pr second commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g(tip, "config", "user.email", "test@example.com")
	g(tip, "config", "user.name", "Test")
	g(tip, "add", ".")
	g(tip, "commit", "-q", "-m", "pr second commit")
	newHead := issue665Rev(t, tip, "HEAD")
	g(tip, "push", "-q", "--force", "origin", "HEAD:refs/"+spec)
	return newHead
}
