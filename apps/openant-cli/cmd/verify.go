package cmd

import (
	"fmt"
	"os"

	"github.com/knostic/open-ant-cli/internal/checkpoint"
	"github.com/knostic/open-ant-cli/internal/git"
	"github.com/knostic/open-ant-cli/internal/output"
	"github.com/knostic/open-ant-cli/internal/python"
	"github.com/spf13/cobra"
)

var verifyCmd = &cobra.Command{
	Use:   "verify [results-path]",
	Short: "Run Stage 2 verification on analysis results",
	Long: `Verify runs Stage 2 attacker simulation on Stage 1 analysis results.

Only findings classified as vulnerable or bypassable are verified.
The model role-plays as an attacker with only a browser, attempting
to exploit each vulnerability step-by-step. This eliminates false
positives by surfacing roadblocks that make theoretical vulnerabilities
unexploitable.

If no results path is given, the active project's results.json is used.`,
	Args: cobra.MaximumNArgs(1),
	Run:  runVerify,
}

var (
	verifyOutput         string
	verifyAnalyzerOutput string
	verifyAppContext     string
	verifyRepoPath       string
	verifyWorkers        int
	verifyCheckpoint     string
	verifyBackoff        int
	verifyLLMConfig      string
)

func init() {
	verifyCmd.Flags().StringVarP(&verifyOutput, "output", "o", "", "Output directory")
	verifyCmd.Flags().StringVar(&verifyAnalyzerOutput, "analyzer-output", "", "Path to analyzer_output.json")
	verifyCmd.Flags().StringVar(&verifyAppContext, "app-context", "", "Path to application_context.json")
	verifyCmd.Flags().StringVar(&verifyRepoPath, "repo-path", "", "Path to the repository")
	verifyCmd.Flags().IntVar(&verifyWorkers, "workers", 8, "Number of parallel workers for LLM steps (default: 8)")
	verifyCmd.Flags().StringVar(&verifyCheckpoint, "checkpoint", "", "Path to checkpoint directory for save/resume")
	verifyCmd.Flags().IntVar(&verifyBackoff, "backoff", 30, "Seconds to wait when rate-limited (default: 30)")
	verifyCmd.Flags().StringVar(&verifyLLMConfig, "llm-config", "", "Name of the llm-config in ~/.config/openant/config.json (defaults to the file's default_llm, or the built-in 'openant-default' if no config file exists).")
}

func runVerify(cmd *cobra.Command, args []string) {
	resultsPath, ctx, err := resolveFileArg(args, "results.json")
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Apply project defaults
	if ctx != nil {
		if verifyOutput == "" {
			verifyOutput = ctx.ScanDir
		}
		if verifyAnalyzerOutput == "" {
			verifyAnalyzerOutput = ctx.scanFile("analyzer_output.json")
		}
		if verifyAppContext == "" {
			verifyAppContext = ctx.scanFile("application_context.json")
		}
		if verifyRepoPath == "" {
			verifyRepoPath = ctx.RepoPath
		}
	}
	if verifyAnalyzerOutput == "" {
		output.PrintError("--analyzer-output is required (or use openant init to set up a project)")
		os.Exit(2)
	}

	rt, err := ensurePython()
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Auto-detect checkpoints from a previous interrupted run
	if verifyCheckpoint == "" && ctx != nil {
		if cpInfo := checkpoint.DetectViaPython(rt.Path, ctx.ScanDir, "verify"); cpInfo != nil {
			if checkpoint.PromptResume(cpInfo, "verify", quiet) {
				verifyCheckpoint = cpInfo.Dir
			} else {
				_ = checkpoint.Clean(cpInfo.Dir)
			}
		}
	}

	// #665 cycle 3's F2 lesson: the API key is resolved BEFORE the PR
	// fetch below (requireAPIKey() os.Exit(2)s; as a python.Invoke
	// ARGUMENT it ran after the fetch and would strand the workspace).
	apiKey := requireAPIKey()

	// #665 Finding 1: on a PR-stamped project the Stage-2 verifier reads
	// the PR head in an ISOLATED worktree, never the user's BASE checkout
	// — it resolves the analyzer index's dataset-relative paths against
	// this root. Cleanup is EXPLICIT at every exit arm from here down.
	prTree, prwt, err := resolveStepRepoPath(ctx, cmd != nil && cmd.Flags().Changed("repo-path"))
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}
	cleanupPR := func() {
		if prwt.Worktree != "" {
			git.CleanupPRWorktree(ctx.RepoPath, prwt.Worktree, prwt.Ref)
		}
	}
	if prTree != "" {
		verifyRepoPath = prTree
	}

	pyArgs := []string{"verify", resultsPath, "--analyzer-output", verifyAnalyzerOutput}
	if verifyOutput != "" {
		pyArgs = append(pyArgs, "--output", verifyOutput)
	}
	if verifyAppContext != "" {
		pyArgs = append(pyArgs, "--app-context", verifyAppContext)
	}
	if verifyRepoPath != "" {
		pyArgs = append(pyArgs, "--repo-path", verifyRepoPath)
	}
	if verifyWorkers != 8 {
		pyArgs = append(pyArgs, "--workers", fmt.Sprintf("%d", verifyWorkers))
	}
	if verifyCheckpoint != "" {
		pyArgs = append(pyArgs, "--checkpoint", verifyCheckpoint)
	}
	if verifyBackoff != 30 {
		pyArgs = append(pyArgs, "--backoff", fmt.Sprintf("%d", verifyBackoff))
	}
	if verifyLLMConfig != "" {
		pyArgs = append(pyArgs, "--llm-config", verifyLLMConfig)
	}

	result, err := python.Invoke(rt.Path, pyArgs, "", quiet, apiKey, nil)
	if err != nil {
		output.PrintError(err.Error())
		cleanupPR()
		os.Exit(2)
	}

	if result.Envelope.Status == "interrupted" {
		cleanupPR()
		os.Exit(130)
	} else if jsonOutput {
		output.PrintJSON(result.Envelope)
	} else if result.Envelope.Status == "success" {
		if data, ok := result.Envelope.Data.(map[string]any); ok {
			output.PrintVerifySummary(data)
		}
	} else {
		output.PrintErrors(result.Envelope.Errors)
	}

	cleanupPR()
	os.Exit(result.ExitCode)
}
