#!/usr/bin/env node
/**
 * Unit Generator
 *
 * Creates analysis units for ALL functions extracted from a repository.
 * Supports both static and LLM-enhanced dependency resolution.
 *
 * Usage:
 *   node unit_generator.js <typescript_analyzer_output.json> [--output <file>] [--depth <N>] [--llm]
 *
 * Input:
 *   - typescript_analyzer_output.json: Output from typescript_analyzer.js (batch mode)
 *
 * Output (JSON):
 *   {
 *     "name": "dataset_name",
 *     "repository": "/path/to/repo",
 *     "units": [
 *       {
 *         "id": "file.ts:functionName",
 *         "unit_type": "route_handler" | "middleware" | "model" | "utility" | "class_method" | "function",
 *         "code": {
 *           "primary_code": "...",
 *           "primary_origin": {...},
 *           "upstream_dependencies": [{ "id": "...", "code": "...", ... }],  // Functions this calls
 *           "downstream_callers": [{ "id": "...", "code": "...", ... }],     // Functions that call this
 *           "dependency_metadata": { "depth": 3, "total_upstream": 5, "total_downstream": 2 }
 *         },
 *         "data_flow": {                    // Optional: from LLM analysis
 *           "inputs": [...],
 *           "outputs": [...],
 *           "tainted_variables": [...],
 *           "security_relevant_flows": [...]
 *         },
 *         "route": null,  // Populated for route_handlers if route info available
 *         "ground_truth": { "status": "UNKNOWN" },
 *         "metadata": {...}
 *       }
 *     ],
 *     "statistics": {
 *       "total_units": 150,
 *       "by_type": { "route_handler": 20, "function": 100, ... },
 *       "call_graph": { "total_edges": 500, "avg_out_degree": 2.5, ... }
 *     }
 *   }
 */

const fs = require('fs');
const path = require('path');
const { DependencyResolver } = require('./dependency_resolver');

// File boundary marker for enhanced code (module-level for parity with the
// python/php/c/ruby parsers, so external consumers can import the canonical
// marker instead of re-defining it and risking silent drift).
const FILE_BOUNDARY = '\n\n// ========== File Boundary ==========\n\n';

// #721: the per-unit budget for assembled enhanced code. A LITERAL COPY of
// parsers/enhanced_code_budget.py (DEFAULT_MAX_ENHANCED_CODE_CHARS and the
// marker sentence) — tests/parsers/javascript/test_issue721_inliner_budget.js
// pins the two to each other, so a change on one side cannot drift silently.
const DEFAULT_MAX_ENHANCED_CODE_CHARS = 60000;

function enhancedCodeTruncationMarker(omitted, budget, primaryTruncated = false) {
    const what = primaryTruncated
        ? 'the primary code was truncated'
        : `${omitted} dependency part(s) omitted`;
    return `... [enhanced code truncated at ${budget} chars: ${what} (#721)]`;
}

// The shared selection (parsers/enhanced_code_budget.budget_chunks): the primary
// chunk is always kept (truncated only when it alone exceeds the budget); the
// remaining chunks are included in order while the whole fits; the first chunk
// that does not fit ends the selection and the marker is appended.
// A "char" is a Unicode code point everywhere (the Python module measures code
// points); String.length counts UTF-16 units, so the budget is measured with
// this helper on both sides.
function codePointLength(text) {
    return Array.from(text).length;
}

// The longest prefix of `text` that is at most `maxChars` code points long
// (a prefix cut: it stops at the first code point that does not fit).
function truncateCodePoints(text, maxChars) {
    let out = '';
    let count = 0;
    for (const ch of text) {
        if (count + 1 > maxChars) break;
        out += ch;
        count += 1;
    }
    return out;
}

function budgetChunks(chunks, maxChars, boundary) {
    if (!maxChars || maxChars <= 0 || chunks.length === 0) {
        return { included: chunks.slice(), omitted: 0, marker: null, primaryTruncated: false };
    }
    const [primary, primaryFile] = chunks[0];
    if (codePointLength(primary) > maxChars) {
        const marker = enhancedCodeTruncationMarker(0, maxChars, true);
        const room = Math.max(0, Math.min(maxChars - codePointLength(boundary) - codePointLength(marker), maxChars));
        // a prefix cut on code-point boundaries (a UTF-16 .slice could split a
        // surrogate pair and emit a lone surrogate)
        const cut = truncateCodePoints(primary, room);
        return { included: [[cut, primaryFile]], omitted: chunks.length - 1,
                 marker: boundary + marker, primaryTruncated: true };
    }
    // Pass 1: does everything fit the budget as stated? Then the assembly is
    // byte-identical to the unbudgeted render and carries no marker.
    const totalAll = chunks.reduce((acc, chunk) => acc + codePointLength(chunk[0]), 0);
    if (totalAll <= maxChars) {
        return { included: chunks.slice(), omitted: 0, marker: null, primaryTruncated: false };
    }
    // Pass 2: something must be omitted, so room is reserved for the marker line.
    const MARKER_ROOM = 160;
    const limit = maxChars - MARKER_ROOM;
    const included = [chunks[0]];
    let total = codePointLength(primary);
    let omitted = 0;
    for (const chunk of chunks.slice(1)) {
        const chunkLen = codePointLength(chunk[0]);
        if (total + chunkLen <= limit) {
            included.push(chunk);
            total += chunkLen;
        } else {
            omitted = chunks.length - included.length;
            break;
        }
    }
    return { included, omitted, marker: boundary + enhancedCodeTruncationMarker(omitted, maxChars), primaryTruncated: false };
}

// A whole boundary line, either comment style, anchored to line starts. Mirrors
// core/file_boundary.py's _BOUNDARY_LINE — the two must stay in step, which
// tests/test_hostile_repo.py enforces by requiring every producer to neutralize.
const BOUNDARY_LINE_RE = /^[ \t]*(?:#|\/\/)?[ \t]*={10} File Boundary ={10}[ \t]*$/gm;
// #959: the notice shapes the budget/section reader produce - as wide as the caps
// that keep them (over-neutralizing is the safe direction); forged in scanned source
const FORGED_NOTICE_LINE_RE = /^[ \t]*(?:#|\/\/)?[ \t]*\.\.\. \[(?:enhanced code truncated at \d+ chars: [^\n]*\(#721\)|section truncated at \d+ chars \(#731\))\][ \t]*$/gm;

/**
 * Defang boundary-shaped lines in untrusted source before concatenation.
 *
 * Scanned source can contain a line that mimics the separator. Once files are
 * joined, a forged marker is byte-identical to ours, so the split cuts the unit
 * there and everything after it is relabelled "do NOT analyze" in the prompt —
 * one comment line hides a vulnerability from both analysis stages. The consumer
 * cannot distinguish them after the fact, so this has to happen here.
 *
 * @param {string} source Untrusted source from the scanned repository.
 * @returns {string} Source with boundary-shaped lines replaced.
 */
function neutralizeBoundaries(source) {
    if (!source) return source;
    return source
        .replace(
            BOUNDARY_LINE_RE,
            '// [openant] boundary-shaped line from scanned source, neutralized')
        .replace(
            FORGED_NOTICE_LINE_RE,
            '// [openant] notice-shaped line from scanned source, neutralized');
}

class UnitGenerator {
    constructor(repoPath, datasetName = null, options = {}) {
        this.repoPath = repoPath;
        this.datasetName = datasetName || path.basename(repoPath);
        this.maxDepth = options.maxDepth || 3;
        // #721: the per-unit budget for the assembled enhanced code (0 or a
        // negative value disables it).
        // `??` not `||`: an explicit 0 DISABLES the budget (the Python generators'
        // semantics; the parity test pins it)
        this.maxEnhancedChars = options.maxEnhancedChars ?? DEFAULT_MAX_ENHANCED_CODE_CHARS;
        this.units = [];
        this.resolver = null;  // Initialized in generateUnits
        this.statistics = {
            totalUnits: 0,
            byType: Object.create(null),
            callGraph: {}
        };
    }

    /**
     * Generate analysis units from TypeScript analyzer output
     * @param {Object} analyzerOutput - Output from TypeScriptAnalyzer.analyzeFiles()
     * @param {Object} routeInfo - Optional route information to tag route handlers
     */
    generateUnits(analyzerOutput, routeInfo = null) {
        const { functions } = analyzerOutput;

        // Initialize DependencyResolver and build call graph
        this.resolver = new DependencyResolver(analyzerOutput, { maxDepth: this.maxDepth });
        this.resolver.buildCallGraph();

        // Store call graph statistics
        const resolverStats = this.resolver.getStatistics();
        this.statistics.callGraph = {
            totalEdges: resolverStats.totalEdges,
            avgOutDegree: resolverStats.avgOutDegree,
            avgInDegree: resolverStats.avgInDegree,
            maxOutDegree: resolverStats.maxOutDegree,
            maxInDegree: resolverStats.maxInDegree,
            isolatedFunctions: resolverStats.isolatedFunctions
        };

        // Track units with dependencies
        this.statistics.unitsWithUpstream = 0;
        this.statistics.unitsWithDownstream = 0;

        // Build a map of route handlers if route info is provided
        const routeHandlerMap = this._buildRouteHandlerMap(routeInfo);

        // Process all functions
        const functionIds = Object.keys(functions);
        for (const functionId of functionIds) {
            const funcData = functions[functionId];
            const unit = this._createUnit(functionId, funcData, routeHandlerMap);
            this.units.push(unit);
            this._updateStatistics(unit);
        }

        return {
            name: this.datasetName,
            repository: this.repoPath,
            units: this.units,
            statistics: this.statistics,
            metadata: {
                generator: 'unit_generator.js',
                generated_at: new Date().toISOString(),
                dependency_depth: this.maxDepth
            }
        };
    }

    /**
     * Update statistics for a unit
     */
    _updateStatistics(unit) {
        this.statistics.totalUnits++;
        const unitType = unit.unit_type;
        this.statistics.byType[unitType] = (this.statistics.byType[unitType] || 0) + 1;

        const depMeta = unit.code.dependency_metadata || {};
        if (depMeta.total_upstream > 0) {
            this.statistics.unitsWithUpstream++;
        }
        if (depMeta.total_downstream > 0) {
            this.statistics.unitsWithDownstream++;
        }
    }

    /**
     * Build a map of route handlers from route information
     */
    _buildRouteHandlerMap(routeInfo) {
        const map = new Map();
        if (!routeInfo || !routeInfo.routes) return map;

        for (const route of routeInfo.routes) {
            const handler = route.handler;
            const file = route.file;

            // Create keys for matching
            // Pattern: "file.ts:handlerName" or "file.ts:ClassName.methodName"
            if (handler && file) {
                const key = `${file}:${handler}`;
                map.set(key, route);

                // Also store just by handler name for simpler matching
                map.set(handler, route);
            }
        }

        return map;
    }

    /**
     * Assemble enhanced code with all dependencies using file boundary markers
     * Matches DVNA enhanced dataset format expected by experiment.py
     */
    _assembleEnhancedCodeBudgeted(funcData, upstreamDependencies, downstreamCallers) {
        const includedCode = new Set();
        includedCode.add(funcData.code);
        // #721: (text, filePath) chunks — the primary first, every later chunk
        // already carrying its leading boundary — so the shared budget can
        // select them and the file list can name only what is present.
        const chunks = [[neutralizeBoundaries(funcData.code), funcData.filePath || '']];
        const upstreamChunks = [];
        for (const dep of upstreamDependencies) {
            if (dep.code && !includedCode.has(dep.code)) {
                upstreamChunks.push([dep, FILE_BOUNDARY + neutralizeBoundaries(dep.code)]);
                includedCode.add(dep.code);
            }
        }
        const callerChunks = [];
        for (const caller of downstreamCallers) {
            if (caller.code && !includedCode.has(caller.code)) {
                callerChunks.push([caller, FILE_BOUNDARY + neutralizeBoundaries(caller.code)]);
                includedCode.add(caller.code);
            }
        }
        // Neutralize each part before joining — every one is scanned-repository
        // source and may forge the separator.
        const ordered = [chunks[0]];
        for (const [dep, text] of upstreamChunks) {
            ordered.push([text, dep.filePath || '']);
        }
        for (const [caller, text] of callerChunks) {
            ordered.push([text, caller.filePath || '']);
        }
        const result = budgetChunks(ordered, this.maxEnhancedChars, FILE_BOUNDARY);
        const kept = new Set(result.included.slice(1).map((c) => c[0]));
        const includedUpstream = upstreamChunks.filter(([, text]) => kept.has(text)).map(([dep]) => dep);
        const includedCallers = callerChunks.filter(([, text]) => kept.has(text)).map(([caller]) => caller);
        let text = result.included.map((c) => c[0]).join('');
        if (result.marker) {
            text += result.marker;
        }
        return { text, includedUpstream, includedCallers };
    }

    _assembleEnhancedCode(funcData, upstreamDependencies, downstreamCallers) {
        return this._assembleEnhancedCodeBudgeted(funcData, upstreamDependencies, downstreamCallers).text;
    }

    /**
     * Collect unique file paths from primary and all dependencies
     */
    _collectFilesIncluded(primaryFilePath, upstreamDependencies, downstreamCallers) {
        const files = new Set();
        files.add(primaryFilePath);

        // Separator is the FIRST colon (matches the dependency_resolver
        // contract); functionName may itself contain colons.
        for (const dep of upstreamDependencies) {
            if (dep.id) {
                const colonIndex = dep.id.indexOf(':');
                if (colonIndex > 0) {
                    files.add(dep.id.substring(0, colonIndex));
                }
            }
        }

        for (const caller of downstreamCallers) {
            if (caller.id) {
                const colonIndex = caller.id.indexOf(':');
                if (colonIndex > 0) {
                    files.add(caller.id.substring(0, colonIndex));
                }
            }
        }

        return Array.from(files);
    }

    /**
     * Create a single analysis unit
     */
    _createUnit(functionId, funcData, routeHandlerMap) {
        // Parse function ID: "relative/path/file.ts:functionName".
        // The separator is the FIRST colon: the functionName may itself contain
        // colons (e.g. an Express route id "src/r.ts:express(GET:/items/:id)").
        // This matches the dependency_resolver contract (`funcId.split(':')[0]`)
        // and recovers filePath/functionName correctly for multi-colon ids.
        const colonIndex = functionId.indexOf(':');
        const filePath = functionId.substring(0, colonIndex);
        const functionName = functionId.substring(colonIndex + 1);

        // Check if this is a route handler
        let routeData = null;
        let unitType = funcData.unitType || 'function';

        // Try to match against route info
        if (routeHandlerMap.has(functionId)) {
            routeData = routeHandlerMap.get(functionId);
            unitType = 'route_handler';
        } else if (routeHandlerMap.has(functionName)) {
            routeData = routeHandlerMap.get(functionName);
            unitType = 'route_handler';
        }

        // If the analyzer attached Express route metadata directly to the
        // function (anonymous arrow handler / middleware), surface it on the
        // unit's `route` field even when no external routes.json was given.
        if (!routeData && funcData.routeMetadata) {
            const meta = funcData.routeMetadata;
            routeData = {
                method: meta.http_method,
                path: meta.http_path,
                handler: funcData.name,
                middleware: meta.named_middleware || [],
            };
        }

        // Get upstream dependencies (functions this calls)
        const upstreamIds = this.resolver.getDependencies(functionId);
        const upstreamDependencies = [];

        for (const depId of upstreamIds) {
            const depFunc = this.resolver.functions[depId];
            if (depFunc) {
                upstreamDependencies.push({
                    id: depId,
                    name: depFunc.name,
                    code: depFunc.code,
                    unit_type: depFunc.unitType || 'function',
                    class_name: depFunc.className || null
                });
            }
        }

        // Get downstream callers (functions that call this)
        const callerIds = this.resolver.getCallers(functionId);
        const downstreamCallers = [];

        for (const callerId of callerIds) {
            const callerFunc = this.resolver.functions[callerId];
            if (callerFunc) {
                downstreamCallers.push({
                    id: callerId,
                    name: callerFunc.name,
                    code: callerFunc.code,
                    unit_type: callerFunc.unitType || 'function',
                    class_name: callerFunc.className || null
                });
            }
        }

        // Get direct calls from call graph
        const directCalls = this.resolver.callGraph[functionId] || [];
        const directCallers = this.resolver.reverseCallGraph[functionId] || [];

        // Assemble enhanced code with dependencies (OpenAnt standard format)
        const assembled = this._assembleEnhancedCodeBudgeted(funcData, upstreamDependencies, downstreamCallers);
        // #721: the file list names only the dependencies whose code is present
        const filesIncluded = this._collectFilesIncluded(filePath, assembled.includedUpstream, assembled.includedCallers);
        const hasDepsInlined = assembled.includedUpstream.length > 0 || assembled.includedCallers.length > 0;
        const assembledCode = assembled.text;

        const unit = {
            id: functionId,
            unit_type: unitType,
            code: {
                primary_code: assembledCode,
                primary_origin: {
                    file_path: filePath,
                    start_line: funcData.startLine || null,
                    end_line: funcData.endLine || null,
                    function_name: funcData.name,
                    class_name: funcData.className || null,
                    deps_inlined: hasDepsInlined,
                    files_included: filesIncluded,
                    original_length: funcData.code.length,
                    enhanced_length: assembledCode.length
                },
                dependencies: [],
                dependency_metadata: {
                    depth: this.maxDepth,
                    total_upstream: upstreamDependencies.length,
                    total_downstream: downstreamCallers.length,
                    direct_calls: directCalls.length,
                    direct_callers: directCallers.length
                }
            },
            route: routeData ? {
                method: routeData.method,
                path: routeData.path,
                handler: routeData.handler,
                middleware: routeData.middleware || []
            } : null,
            is_entry_point: funcData.isEntryPoint === true ? true : undefined,
            http_method: funcData.routeMetadata ? funcData.routeMetadata.http_method : undefined,
            http_path: funcData.routeMetadata ? funcData.routeMetadata.http_path : undefined,
            callback_index: funcData.routeMetadata ? funcData.routeMetadata.callback_index : undefined,
            ground_truth: {
                status: 'UNKNOWN',
                vulnerability_types: [],
                issues: [],
                annotation_source: null,
                annotation_key: null,
                notes: null
            },
            metadata: {
                is_exported: funcData.isExported || false,
                export_type: funcData.exportType || null,
                generator: 'unit_generator.js',
                direct_calls: directCalls,
                direct_callers: directCallers
            }
        };

        return unit;
    }
}

// CLI interface
if (require.main === module) {
    const args = process.argv.slice(2);

    if (args.length < 1) {
        console.error('Usage: node unit_generator.js <typescript_analyzer_output.json> [options]');
        console.error('');
        console.error('Options:');
        console.error('  --output <file>       Write results to file instead of stdout');
        console.error('  --depth <N>           Max dependency resolution depth (default: 3)');
        console.error('  --routes <routes.json> Route information from ast_parser.js');
        console.error('  --name <name>         Dataset name (default: derived from repo path)');
        console.error('');
        console.error('Examples:');
        console.error('  node unit_generator.js analyzer_output.json --output dataset.json --depth 2');
        process.exit(1);
    }

    const analyzerFile = args[0];
    let outputFile = null;
    let routesFile = null;
    let datasetName = null;
    let maxDepth = 3;
    let maxEnhancedChars = null; // #721: null = the default; 0 disables

    // Parse arguments
    for (let i = 1; i < args.length; i++) {
        if (args[i] === '--output' && args[i + 1]) {
            outputFile = args[i + 1];
            i++;
        } else if (args[i] === '--depth' && args[i + 1]) {
            maxDepth = parseInt(args[i + 1], 10);
            i++;
        } else if (args[i] === '--max-enhanced-chars' && args[i + 1]) {
            maxEnhancedChars = Number(args[i + 1]);
            if (!Number.isInteger(maxEnhancedChars)) {
                console.error('--max-enhanced-chars requires an integer (0 disables the budget)');
                process.exit(2);
            }
            i++;
        } else if (args[i] === '--routes' && args[i + 1]) {
            routesFile = args[i + 1];
            i++;
        } else if (args[i] === '--name' && args[i + 1]) {
            datasetName = args[i + 1];
            i++;
        }
    }

    try {
        // Load analyzer output
        if (!fs.existsSync(analyzerFile)) {
            console.error(`Analyzer output file not found: ${analyzerFile}`);
            process.exit(1);
        }
        const analyzerOutput = JSON.parse(fs.readFileSync(analyzerFile, 'utf-8'));

        // Load routes if provided
        let routeInfo = null;
        if (routesFile && fs.existsSync(routesFile)) {
            routeInfo = JSON.parse(fs.readFileSync(routesFile, 'utf-8'));
        }

        // Determine repo path from analyzer output or use current directory
        const repoPath = analyzerOutput.repoRoot || analyzerOutput.repository || process.cwd();

        // Generate units with dependency resolution
        console.error(`Processing ${Object.keys(analyzerOutput.functions || {}).length} functions...`);
        console.error(`Dependency resolution depth: ${maxDepth}`);

        const generator = new UnitGenerator(repoPath, datasetName, maxEnhancedChars === null ? { maxDepth } : { maxDepth, maxEnhancedChars });
        const result = generator.generateUnits(analyzerOutput, routeInfo);

        // Merge with existing dataset if present
        let finalResult = result;
        if (outputFile && fs.existsSync(outputFile)) {
            try {
                const existing = JSON.parse(fs.readFileSync(outputFile, 'utf-8'));
                const existingUnits = existing.units || [];
                const existingIds = new Set(existingUnits.map(u => u.id));

                // Find new units not already in existing dataset
                const newUnits = result.units.filter(u => !existingIds.has(u.id));
                const duplicateCount = result.units.length - newUnits.length;

                console.error(`Existing dataset found:`);
                console.error(`  Existing units: ${existingUnits.length}`);
                console.error(`  New units to add: ${newUnits.length}`);
                console.error(`  Duplicates skipped: ${duplicateCount}`);
                if (duplicateCount > 0) {
                    console.error(`  Note: ${duplicateCount} existing units kept as-is (use 'openant parse --fresh' to regenerate all units)`);
                }

                // Append new units to existing
                finalResult = {
                    ...existing,
                    units: [...existingUnits, ...newUnits],
                    statistics: {
                        totalUnits: existingUnits.length + newUnits.length,
                        byType: Object.create(null),
                        callGraph: existing.statistics?.callGraph || {}
                    },
                    metadata: {
                        ...existing.metadata,
                        lastMerged: new Date().toISOString(),
                        lastAddedUnits: newUnits.length
                    }
                };

                // Recalculate byType statistics
                for (const unit of finalResult.units) {
                    const t = unit.unit_type || 'function';
                    finalResult.statistics.byType[t] = (finalResult.statistics.byType[t] || 0) + 1;
                }
            } catch (e) {
                console.error(`Could not parse existing file, will overwrite: ${e.message}`);
            }
        }

        const output = JSON.stringify(finalResult, null, 2);

        if (outputFile) {
            fs.writeFileSync(outputFile, output);
            console.error(`Dataset generated. Results written to: ${outputFile}`);
            console.error(`Total units: ${result.statistics.totalUnits}`);
            console.error(`By type:`, result.statistics.byType);
            console.error(`Call graph: ${result.statistics.callGraph.totalEdges} edges, avg degree: ${result.statistics.callGraph.avgOutDegree}`);
        } else {
            console.log(output);
        }

        process.exit(0);
    } catch (error) {
        console.error(`Error: ${error.message}`);
        process.exit(1);
    }
}

// #721: exported so the parity test can execute the marker and budget
// functions against the Python module they copy.
module.exports = {
    UnitGenerator,
    FILE_BOUNDARY,
    neutralizeBoundaries,
    DEFAULT_MAX_ENHANCED_CODE_CHARS,
    enhancedCodeTruncationMarker,
    budgetChunks,
};
