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

var enhanceCmd = &cobra.Command{
	Use:   "enhance [dataset-path]",
	Short: "Enhance a dataset with security context",
	Long: `Enhance adds security context to each code unit in a parsed dataset.

Agentic mode (default) uses tool-use to examine call paths and classify
each unit's security relevance. Single-shot mode is faster and cheaper
but less thorough.

If no dataset path is given, the active project's scan directory is used.`,
	Args: cobra.MaximumNArgs(1),
	Run:  runEnhance,
}

var (
	enhanceOutput         string
	enhanceAnalyzerOutput string
	enhanceRepoPath       string
	enhanceMode           string
	enhanceCheckpoint     string
	enhanceWorkers        int
	enhanceBackoff        int
	enhanceLLMConfig      string
	enhanceLimit          int
)

func init() {
	enhanceCmd.Flags().StringVarP(&enhanceOutput, "output", "o", "", "Output path for enhanced dataset")
	enhanceCmd.Flags().StringVar(&enhanceAnalyzerOutput, "analyzer-output", "", "Path to analyzer_output.json (required for agentic mode)")
	enhanceCmd.Flags().StringVar(&enhanceRepoPath, "repo-path", "", "Path to the repository (required for agentic mode)")
	enhanceCmd.Flags().StringVar(&enhanceMode, "mode", "agentic", "Enhancement mode: agentic (thorough) or single-shot (fast)")
	enhanceCmd.Flags().StringVar(&enhanceCheckpoint, "checkpoint", "", "Path to save/resume checkpoint (agentic mode)")
	enhanceCmd.Flags().IntVar(&enhanceWorkers, "workers", 8, "Number of parallel workers for LLM steps (default: 8)")
	enhanceCmd.Flags().IntVar(&enhanceBackoff, "backoff", 30, "Seconds to wait when rate-limited (default: 30)")
	enhanceCmd.Flags().StringVar(&enhanceLLMConfig, "llm-config", "", "Name of the llm-config in ~/.config/openant/config.json (defaults to the file's default_llm, or the built-in 'openant-default' if no config file exists).")
	enhanceCmd.Flags().IntVar(&enhanceLimit, "limit", 0, "Max units to enhance (0 = no limit)")
}

func runEnhance(cmd *cobra.Command, args []string) {
	datasetPath, ctx, err := resolveFileArg(args, "dataset.json")
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Apply project defaults
	if ctx != nil {
		if enhanceOutput == "" {
			enhanceOutput = ctx.scanFile("dataset_enhanced.json")
		}
		if enhanceAnalyzerOutput == "" {
			enhanceAnalyzerOutput = ctx.scanFile("analyzer_output.json")
		}
		if enhanceRepoPath == "" {
			enhanceRepoPath = ctx.RepoPath
		}
	}

	rt, err := ensurePython()
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Auto-detect checkpoints from a previous interrupted run
	if enhanceCheckpoint == "" && ctx != nil {
		if cpInfo := checkpoint.DetectViaPython(rt.Path, ctx.ScanDir, "enhance"); cpInfo != nil {
			if checkpoint.PromptResume(cpInfo, "enhance", quiet) {
				enhanceCheckpoint = cpInfo.Dir
			} else {
				// User chose fresh start — remove old checkpoints
				_ = checkpoint.Clean(cpInfo.Dir)
			}
		}
	}

	// #665 cycle 3's F2 lesson, applied here: the API key is resolved
	// BEFORE the PR fetch below. requireAPIKey() os.Exit(2)s, and it was
	// previously evaluated as an ARGUMENT to python.Invoke — after the
	// fetch, before any cleanup — which would strand a full PR checkout in
	// $TMPDIR plus its ref and worktree entry. Positioned AFTER the
	// checkpoint prompt so the pre-existing fail-fast order is unchanged.
	apiKey := requireAPIKey()

	// #665 Finding 1: on a project whose scan record names a PR, the
	// engine must read the PR head in an ISOLATED worktree — never the
	// user's BASE checkout, which the dataset does not describe. os.Exit
	// bypasses defers, so the workspace cleanup is EXPLICIT at every exit
	// arm from here down (a no-op unless this run fetched).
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
		enhanceRepoPath = prTree
	}

	pyArgs := []string{"enhance", datasetPath}
	if enhanceOutput != "" {
		pyArgs = append(pyArgs, "--output", enhanceOutput)
	}
	if enhanceAnalyzerOutput != "" {
		pyArgs = append(pyArgs, "--analyzer-output", enhanceAnalyzerOutput)
	}
	if enhanceRepoPath != "" {
		pyArgs = append(pyArgs, "--repo-path", enhanceRepoPath)
	}
	if enhanceMode != "agentic" {
		pyArgs = append(pyArgs, "--mode", enhanceMode)
	}
	if enhanceCheckpoint != "" {
		pyArgs = append(pyArgs, "--checkpoint", enhanceCheckpoint)
	}
	if enhanceWorkers != 8 {
		pyArgs = append(pyArgs, "--workers", fmt.Sprintf("%d", enhanceWorkers))
	}
	if enhanceBackoff != 30 {
		pyArgs = append(pyArgs, "--backoff", fmt.Sprintf("%d", enhanceBackoff))
	}
	if enhanceLLMConfig != "" {
		pyArgs = append(pyArgs, "--llm-config", enhanceLLMConfig)
	}
	if enhanceLimit > 0 {
		pyArgs = append(pyArgs, "--limit", fmt.Sprintf("%d", enhanceLimit))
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
			output.PrintEnhanceSummary(data)
		}
	} else {
		output.PrintErrors(result.Envelope.Errors)
	}

	cleanupPR()
	os.Exit(result.ExitCode)
}
