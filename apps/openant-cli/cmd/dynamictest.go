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

var dynamicTestCmd = &cobra.Command{
	Use:   "dynamic-test [pipeline-output-path]",
	Short: "Run Docker-isolated dynamic exploit testing",
	Long: `Dynamic-test runs confirmed vulnerabilities through Docker-isolated
exploit testing. Each finding gets its own container where the exploit
is attempted in a real environment.

Requires Docker to be installed and running.
Requires pipeline_output.json from the build-output or scan command.

If no path is given, the active project's pipeline_output.json is used.`,
	Args: cobra.MaximumNArgs(1),
	Run:  runDynamicTest,
}

var (
	dynamicTestOutput     string
	dynamicTestMaxRetries int
	dynamicTestLLMConfig  string
)

func init() {
	dynamicTestCmd.Flags().StringVarP(&dynamicTestOutput, "output", "o", "", "Output directory")
	dynamicTestCmd.Flags().IntVar(&dynamicTestMaxRetries, "max-retries", 3, "Max retries per finding on error")
	dynamicTestCmd.Flags().StringVar(&dynamicTestLLMConfig, "llm-config", "", "Name of the llm-config in ~/.config/openant/config.json (defaults to the file's default_llm, or the built-in 'openant-default' if no config file exists).")
}

func runDynamicTest(cmd *cobra.Command, args []string) {
	pipelineOutputPath, ctx, err := resolveFileArg(args, "pipeline_output.json")
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Check pipeline_output.json exists before launching Python
	if _, err := os.Stat(pipelineOutputPath); err != nil {
		output.PrintError("pipeline_output.json not found. Run 'openant build-output' first.")
		os.Exit(2)
	}

	// Apply project defaults
	if ctx != nil {
		if dynamicTestOutput == "" {
			dynamicTestOutput = ctx.ScanDir
		}
	}

	rt, err := ensurePython()
	if err != nil {
		output.PrintError(err.Error())
		os.Exit(2)
	}

	// Auto-detect checkpoints from a previous interrupted run
	if ctx != nil {
		if cpInfo := checkpoint.DetectViaPython(rt.Path, ctx.ScanDir, "dynamic_test"); cpInfo != nil {
			if checkpoint.PromptResume(cpInfo, "dynamic-test", quiet) {
				// Resume — Python auto-detects checkpoint dir in output dir
			} else {
				_ = checkpoint.Clean(cpInfo.Dir)
			}
		}
	}

	// #665 cycle 3's F2 lesson: the API key is resolved BEFORE the PR
	// fetch below (requireAPIKey() os.Exit(2)s; as a python.Invoke
	// ARGUMENT it ran after the fetch and would strand the workspace).
	apiKey := requireAPIKey()

	// #665 Finding 1: the source pre-staged into the Docker build context
	// must be the SCANNED tree. On a PR-stamped project that is the PR
	// head in an ISOLATED worktree, not the user's BASE checkout. This
	// verb has no --repo-path flag, so there is no explicit override to
	// honour. Cleanup is EXPLICIT at every exit arm from here down.
	dynamicTestRepoPath := ""
	if ctx != nil && ctx.Project != nil && ctx.RepoPath != "" {
		dynamicTestRepoPath = ctx.RepoPath
	}
	prTree, prwt, err := resolveStepRepoPath(ctx, false)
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
		dynamicTestRepoPath = prTree
	}

	pyArgs := []string{"dynamic-test", pipelineOutputPath}
	if dynamicTestOutput != "" {
		pyArgs = append(pyArgs, "--output", dynamicTestOutput)
	}
	if dynamicTestMaxRetries != 3 {
		pyArgs = append(pyArgs, "--max-retries", fmt.Sprintf("%d", dynamicTestMaxRetries))
	}

	// Pass repo path so the dynamic tester can pre-stage source files into
	// the Docker build context (the PR head's source on a PR-stamped
	// project — see the resolution above).
	if dynamicTestRepoPath != "" {
		pyArgs = append(pyArgs, "--repo-path", dynamicTestRepoPath)
	}
	if dynamicTestLLMConfig != "" {
		pyArgs = append(pyArgs, "--llm-config", dynamicTestLLMConfig)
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
			output.PrintDynamicTestSummary(data)
		}
	} else {
		output.PrintErrors(result.Envelope.Errors)
	}

	cleanupPR()
	os.Exit(result.ExitCode)
}
