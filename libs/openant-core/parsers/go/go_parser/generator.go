package main

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// #721: the per-unit budget for assembled enhanced code. A LITERAL COPY of
// parsers/enhanced_code_budget.py (DEFAULT_MAX_ENHANCED_CODE_CHARS and the
// marker sentence); tests/parsers/go/test_issue721_inliner_budget_parity.py
// pins the two to each other so a change on one side cannot drift silently.
const DefaultMaxEnhancedCodeChars = 60000

const enhancedCodeMarkerRoom = 160

// enhancedCodeTruncationMarker is the one marker sentence every generator
// appends (the same text as the Python and JavaScript generators).
func enhancedCodeTruncationMarker(omitted, budget int, primaryTruncated bool) string {
	what := fmt.Sprintf("%d dependency part(s) omitted", omitted)
	if primaryTruncated {
		what = "the primary code was truncated"
	}
	return fmt.Sprintf("... [enhanced code truncated at %d chars: %s (#721)]", budget, what)
}

// truncateRunes returns the longest prefix of s that is at most maxRunes code
// points long (a prefix cut; it always ends on a rune boundary).
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	cut := 0
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
		cut = i
	}
	return s[:cut]
}

// truncateRunesBytes is the byte-budget form (kept for the boundary test).
func truncateRunesBytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		if maxBytes <= 0 {
			return ""
		}
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// budgetChunk is one (text, filePath) part of an assembly: the first is the
// primary (no leading boundary), every later chunk carries its boundary.
type budgetChunk struct {
	text     string
	filePath string
}

// budgetChunks is the shared selection (parsers/enhanced_code_budget.budget_chunks):
// the primary chunk is always kept (truncated only when it alone exceeds the
// budget); the remaining chunks are included in order while the whole fits; the
// first chunk that does not fit ends the selection and the marker is appended.
func budgetChunks(chunks []budgetChunk, maxChars int, boundary string) (included []budgetChunk, marker string, primaryTruncated bool) {
	if maxChars <= 0 || len(chunks) == 0 {
		return chunks, "", false
	}
	primary := chunks[0]
	// a "char" is a Unicode code point everywhere (the Python module measures code
	// points); len() counts bytes in Go, so the budget is measured in runes
	if utf8.RuneCountInString(primary.text) > maxChars {
		m := enhancedCodeTruncationMarker(0, maxChars, true)
		room := maxChars - utf8.RuneCountInString(boundary) - utf8.RuneCountInString(m)
		if room < 0 {
			room = 0
		}
		if room > maxChars {
			room = maxChars
		}
		// the prefix cut ends on a rune boundary: a byte cut could split a
		// multi-byte UTF-8 sequence and emit invalid UTF-8 as primary_code
		return []budgetChunk{{truncateRunes(primary.text, room), primary.filePath}}, boundary + m, true
	}
	// Pass 1: does everything fit the budget as stated? Then the assembly is
	// byte-identical to the unbudgeted render and carries no marker.
	totalAll := 0
	for _, chunk := range chunks {
		totalAll += utf8.RuneCountInString(chunk.text)
	}
	if totalAll <= maxChars {
		return chunks, "", false
	}
	// Pass 2: something must be omitted, so room is reserved for the marker line.
	limit := maxChars - enhancedCodeMarkerRoom
	included = []budgetChunk{primary}
	total := utf8.RuneCountInString(primary.text)
	omitted := 0
	for _, chunk := range chunks[1:] {
		if total+utf8.RuneCountInString(chunk.text) <= limit {
			included = append(included, chunk)
			total += utf8.RuneCountInString(chunk.text)
		} else {
			omitted = len(chunks) - len(included)
			break
		}
	}
	return included, boundary + enhancedCodeTruncationMarker(omitted, maxChars, false), false
}

// Generator creates OpenAnt-compatible dataset units
type Generator struct {
	repoPath         string
	maxDepth         int
	maxEnhancedChars int
	analyzer         *AnalyzerOutput
	callGraph        *CallGraph
}

// NewGenerator creates a new unit generator
func NewGenerator(repoPath string, analyzer *AnalyzerOutput, callGraph *CallGraph, maxDepth, maxEnhancedChars int) *Generator {
	return &Generator{
		repoPath:         repoPath,
		maxDepth:         maxDepth,
		maxEnhancedChars: maxEnhancedChars,
		analyzer:         analyzer,
		callGraph:        callGraph,
	}
}

// Generate creates the full dataset
func (g *Generator) Generate() *Dataset {
	units := make([]Unit, 0, len(g.analyzer.Functions))
	byType := make(map[string]int)
	unitsWithUpstream := 0
	unitsWithDownstream := 0
	unitsEnhanced := 0
	totalUpstream := 0
	totalDownstream := 0

	for funcID, funcInfo := range g.analyzer.Functions {
		unit := g.createUnit(funcID, funcInfo)
		units = append(units, unit)

		byType[unit.UnitType]++

		upstream := unit.Code.DependencyMetadata.TotalUpstream
		downstream := unit.Code.DependencyMetadata.TotalDownstream

		if upstream > 0 {
			unitsWithUpstream++
			totalUpstream += upstream
		}
		if downstream > 0 {
			unitsWithDownstream++
			totalDownstream += downstream
		}
		if unit.Code.PrimaryOrigin.DepsInlined {
			unitsEnhanced++
		}
	}

	// Sort units by ID for deterministic output
	sort.Slice(units, func(i, j int) bool {
		return units[i].ID < units[j].ID
	})

	avgUpstream := 0.0
	avgDownstream := 0.0
	if len(units) > 0 {
		avgUpstream = float64(totalUpstream) / float64(len(units))
		avgDownstream = float64(totalDownstream) / float64(len(units))
	}

	return &Dataset{
		Name:       filepath.Base(g.repoPath),
		Repository: g.repoPath,
		Units:      units,
		Statistics: DatasetStats{
			TotalUnits:          len(units),
			ByType:              byType,
			UnitsWithUpstream:   unitsWithUpstream,
			UnitsWithDownstream: unitsWithDownstream,
			UnitsEnhanced:       unitsEnhanced,
			AvgUpstream:         avgUpstream,
			AvgDownstream:       avgDownstream,
			CallGraph:           g.callGraph.Statistics,
		},
		Metadata: DatasetMetadata{
			Generator:       "go_parser",
			GeneratedAt:     time.Now().Format(time.RFC3339),
			DependencyDepth: g.maxDepth,
		},
	}
}

func (g *Generator) createUnit(funcID string, funcInfo FunctionInfo) Unit {
	// Get direct calls and callers
	directCalls := g.callGraph.CallGraph[funcID]
	directCallers := g.callGraph.ReverseCallGraph[funcID]

	// Get all upstream dependencies (BFS)
	upstream := g.getUpstream(funcID)

	// Get all downstream callers (BFS)
	downstream := g.getDownstream(funcID)

	primaryCode, filesIncluded, includedChunks := g.assembleEnhancedCode(funcInfo, upstream)
	originalLength := len(funcInfo.Code)
	enhancedLength := len(primaryCode)
	// #721: true only when dependency code is actually present after the budget
	depsInlined := includedChunks > 1

	return Unit{
		ID:       funcID,
		UnitType: funcInfo.UnitType,
		Code: CodeBlock{
			PrimaryCode: primaryCode,
			PrimaryOrigin: PrimaryOrigin{
				FilePath:       funcInfo.FilePath,
				StartLine:      funcInfo.StartLine,
				EndLine:        funcInfo.EndLine,
				FunctionName:   funcInfo.Name,
				ClassName:      funcInfo.ClassName,
				DepsInlined:    depsInlined,
				FilesIncluded:  filesIncluded,
				OriginalLength: originalLength,
				EnhancedLength: enhancedLength,
			},
			Dependencies: []Dependency{},
			DependencyMetadata: DependencyMetadata{
				Depth:           g.maxDepth,
				TotalUpstream:   len(upstream),
				TotalDownstream: len(downstream),
				DirectCalls:     len(directCalls),
				DirectCallers:   len(directCallers),
			},
		},
		GroundTruth: GroundTruth{
			Status:             "UNKNOWN",
			VulnerabilityTypes: []string{},
			Issues:             []string{},
		},
		Metadata: UnitMetadata{
			Generator:     "go_parser",
			DirectCalls:   directCalls,
			DirectCallers: directCallers,
			Package:       funcInfo.Package,
			Receiver:      funcInfo.Receiver,
			IsExported:    funcInfo.IsExported,
			Parameters:    funcInfo.Parameters,
			Returns:       funcInfo.Returns,
		},
	}
}

// getUpstream returns all functions called by this function (BFS)
func (g *Generator) getUpstream(funcID string) []string {
	visited := make(map[string]bool)
	visited[funcID] = true

	queue := []struct {
		id    string
		depth int
	}{{funcID, 0}}

	var result []string

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		if current.depth >= g.maxDepth {
			continue
		}

		// Get functions called by current
		called := g.callGraph.CallGraph[current.id]
		for _, calledID := range called {
			if !visited[calledID] {
				visited[calledID] = true
				result = append(result, calledID)
				queue = append(queue, struct {
					id    string
					depth int
				}{calledID, current.depth + 1})
			}
		}
	}

	return result
}

// getDownstream returns all functions that call this function (BFS)
func (g *Generator) getDownstream(funcID string) []string {
	visited := make(map[string]bool)
	visited[funcID] = true

	queue := []struct {
		id    string
		depth int
	}{{funcID, 0}}

	var result []string

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		if current.depth >= g.maxDepth {
			continue
		}

		// Get functions that call current
		callers := g.callGraph.ReverseCallGraph[current.id]
		for _, callerID := range callers {
			if !visited[callerID] {
				visited[callerID] = true
				result = append(result, callerID)
				queue = append(queue, struct {
					id    string
					depth int
				}{callerID, current.depth + 1})
			}
		}
	}

	return result
}

// assembleEnhancedCode combines primary code with upstream dependencies
func (g *Generator) assembleEnhancedCode(funcInfo FunctionInfo, upstream []string) (string, []string, int) {
	filesIncluded := []string{funcInfo.FilePath}
	seenFiles := map[string]bool{funcInfo.FilePath: true}

	// #721: (text, filePath) chunks — the primary first, every dependency
	// already carrying its leading boundary — so the shared budget can select
	// them and the file list can name only the dependencies actually present.
	chunks := []budgetChunk{{NeutralizeBoundaries(funcInfo.Code), funcInfo.FilePath}}

	// Add upstream dependencies
	for _, depID := range upstream {
		depInfo, ok := g.analyzer.Functions[depID]
		if !ok {
			continue
		}

		// Add dependency code with file boundary. Neutralize first: the code is
		// scanned-repository source and may forge the separator.
		chunks = append(chunks, budgetChunk{FileBoundary + NeutralizeBoundaries(depInfo.Code), depInfo.FilePath})
	}

	included, marker, _ := budgetChunks(chunks, g.maxEnhancedChars, FileBoundary)
	parts := make([]string, 0, len(included)+1)
	for _, chunk := range included {
		parts = append(parts, chunk.text)
		if !seenFiles[chunk.filePath] {
			seenFiles[chunk.filePath] = true
			filesIncluded = append(filesIncluded, chunk.filePath)
		}
	}
	if marker != "" {
		parts = append(parts, marker)
	}

	return strings.Join(parts, ""), filesIncluded, len(included)
}
