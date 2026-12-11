using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.CommandLine;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using DotnetSecretsScan.Verification;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;

namespace DotnetSecretsScan;

/// <summary>
/// Entry point for the dotnet-secrets-scan console application.
/// </summary>
public static class Program
{
    private static readonly JsonSerializerOptions RuleConfigurationJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        // A misspelled key (e.g. "disabledRules") would otherwise be ignored and the rule would keep running.
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    /// <summary>
    /// Main entry point for the application.
    /// </summary>
    /// <param name="args">Command line arguments.</param>
    /// <returns>Exit code: 0 for success, 1 for findings, 2 for scan error.</returns>
    public static async Task<int> Main(string[] args)
    {
        var rootCommand = CreateRootCommand();

        // System.CommandLine reports parse errors with exit code 1, which collides with "findings".
        // Report them here instead so that every invalid invocation returns ExitCodes.ScanError.
        var parseResult = rootCommand.Parse(args);
        if (parseResult.Errors.Count > 0)
        {
            foreach (var error in parseResult.Errors)
            {
                Console.Error.WriteLine($"Error: {error.Message}");
            }

            return ExitCodes.ScanError;
        }

        return await rootCommand.InvokeAsync(args);
    }

    private static RootCommand CreateRootCommand()
    {
        var rootCommand = new RootCommand(
            "Scans a .NET solution for leaked secrets in appsettings, code and connection strings.")
        {
            TreatUnmatchedTokensAsErrors = true
        };

        var pathArgument = new Argument<string>(
            "path",
            "Path to scan (directory, solution file, or '-' for stdin)")
        {
            Arity = ArgumentArity.ExactlyOne
        };

        var outputOption = new Option<string>(
            new[] { "--output", "-o" },
            "Output file path (optional). If not specified, results are written to console.")
        {
            IsRequired = false
        };

        var formatOption = new Option<string>(
            new[] { "--format", "-f" },
            getDefaultValue: () => "console",
            "Output format: console, json, csv, sarif, junit. Default: console")
        {
            IsRequired = false
        };

        var verboseOption = new Option<bool>(
            new[] { "--verbose", "-v" },
            "Show detailed findings and diagnostic scan information")
        {
            IsRequired = false
        };

        var baselineOption = new Option<string>(
            new[] { "--baseline" },
            "Path to baseline file to filter findings")
        {
            IsRequired = false
        };

        var pruneBaselineOption = new Option<bool>(
            new[] { "--prune-baseline" },
            "Prune stale baseline entries and save the updated baseline")
        {
            IsRequired = false
        };

        var verifyOption = new Option<bool>(
            new[] { "--verify" },
            "Opt-in: make a live, read-only API call per AWS/GitHub/Slack finding to check whether the credential is still active")
        {
            IsRequired = false
        };

        var verifyConcurrencyOption = new Option<int>(
            new[] { "--verify-concurrency" },
            getDefaultValue: () => ScanOptionsValidator.DefaultVerifyConcurrency,
            $"Maximum number of distinct credentials verified in parallel with --verify, between {ScanOptionsValidator.MinVerifyConcurrency} and {ScanOptionsValidator.MaxVerifyConcurrency}. Default: {ScanOptionsValidator.DefaultVerifyConcurrency}")
        {
            IsRequired = false
        };

        var entropyThresholdOption = new Option<double>(
            new[] { "--entropy-threshold" },
            getDefaultValue: () => EntropyDetectionSettings.Default.Threshold,
            $"Shannon entropy threshold in bits per character, between {ScanOptionsValidator.MinEntropyThreshold} and {ScanOptionsValidator.MaxEntropyThreshold}. Default: {EntropyDetectionSettings.Default.Threshold}")
        {
            IsRequired = false
        };

        var minTokenLengthOption = new Option<int>(
            new[] { "--min-token-length" },
            getDefaultValue: () => EntropyDetectionSettings.Default.MinLength,
            $"Minimum token length considered by entropy detection, at least {ScanOptionsValidator.MinTokenLengthFloor}. Default: {EntropyDetectionSettings.Default.MinLength}")
        {
            IsRequired = false
        };

        var excludeOption = new Option<string[]>(
            new[] { "--exclude" },
            "Glob pattern for paths to skip (e.g. '**/*.min.js' or 'tests/fixtures'). Repeat to add more patterns")
        {
            IsRequired = false,
            AllowMultipleArgumentsPerToken = true
        };

        var configOption = new Option<string>(
            new[] { "--config" },
            "Path to a JSON file with custom rules and enabled/disabled rule ids")
        {
            IsRequired = false
        };

        var failOnUnreadableOption = new Option<bool>(
            new[] { "--fail-on-unreadable" },
            "Exit with code 2 when any candidate file could not be read (locked or no read permission), even if no secrets were found")
        {
            IsRequired = false
        };

        var enableRuleOption = new Option<string[]>(
            new[] { "--enable-rule" },
            "Rule id to enable (e.g. SS001). When any rule is enabled, only enabled rules run. Repeat to add more ids")
        {
            IsRequired = false,
            AllowMultipleArgumentsPerToken = true
        };

        var disableRuleOption = new Option<string[]>(
            new[] { "--disable-rule" },
            "Rule id to disable (e.g. SS009). Repeat to add more ids")
        {
            IsRequired = false,
            AllowMultipleArgumentsPerToken = true
        };

        rootCommand.AddArgument(pathArgument);
        rootCommand.AddOption(outputOption);
        rootCommand.AddOption(formatOption);
        rootCommand.AddOption(verboseOption);
        rootCommand.AddOption(baselineOption);
        rootCommand.AddOption(pruneBaselineOption);
        rootCommand.AddOption(verifyOption);
        rootCommand.AddOption(verifyConcurrencyOption);
        rootCommand.AddOption(entropyThresholdOption);
        rootCommand.AddOption(minTokenLengthOption);
        rootCommand.AddOption(excludeOption);
        rootCommand.AddOption(configOption);
        rootCommand.AddOption(enableRuleOption);
        rootCommand.AddOption(disableRuleOption);
        rootCommand.AddOption(failOnUnreadableOption);

        rootCommand.SetHandler(async context =>
        {
            var parseResult = context.ParseResult;
            var options = new ScanOptions(
                Root: parseResult.GetValueForArgument(pathArgument),
                OutputPath: parseResult.GetValueForOption(outputOption),
                EntropyThreshold: parseResult.GetValueForOption(entropyThresholdOption),
                MinTokenLength: parseResult.GetValueForOption(minTokenLengthOption),
                ExcludeGlobs: parseResult.GetValueForOption(excludeOption) ?? Array.Empty<string>(),
                VerifyConcurrency: parseResult.GetValueForOption(verifyConcurrencyOption));

            context.ExitCode = await RunScan(
                options,
                parseResult.GetValueForOption(formatOption) ?? "console",
                parseResult.GetValueForOption(verboseOption),
                parseResult.GetValueForOption(baselineOption),
                parseResult.GetValueForOption(pruneBaselineOption),
                parseResult.GetValueForOption(verifyOption),
                parseResult.GetValueForOption(configOption),
                parseResult.GetValueForOption(enableRuleOption) ?? Array.Empty<string>(),
                parseResult.GetValueForOption(disableRuleOption) ?? Array.Empty<string>(),
                parseResult.GetValueForOption(failOnUnreadableOption),
                context.GetCancellationToken());
        });

        return rootCommand;
    }

    private static async Task<int> RunScan(
        ScanOptions scanOptions,
        string format,
        bool verbose,
        string? baselinePath,
        bool pruneBaseline,
        bool verify,
        string? configPath,
        string[] enableRuleIds,
        string[] disableRuleIds,
        bool failOnUnreadable,
        CancellationToken cancellationToken)
    {
        var totalStopwatch = Stopwatch.StartNew();

        try
        {
            // Validate all options before any file is touched. Every violation is reported at once.
            var validationErrors = ScanOptionsValidator.Validate(scanOptions);
            if (validationErrors.Count > 0)
            {
                Console.Error.WriteLine("Error: invalid scan options:");
                foreach (var validationError in validationErrors)
                {
                    Console.Error.WriteLine($"  - {validationError}");
                }

                return ExitCodes.ScanError;
            }

            // Load and validate the rule configuration before any scan target is touched. Every violation is reported at once.
            var (ruleConfiguration, ruleConfigurationErrors) = await LoadRuleConfigurationAsync(
                configPath,
                enableRuleIds,
                disableRuleIds,
                cancellationToken);
            if (ruleConfigurationErrors.Count > 0)
            {
                Console.Error.WriteLine("Error: invalid rule configuration:");
                foreach (var ruleConfigurationError in ruleConfigurationErrors)
                {
                    Console.Error.WriteLine($"  - {ruleConfigurationError}");
                }

                return ExitCodes.ScanError;
            }

            var path = scanOptions.Root;
            var outputPath = scanOptions.OutputPath;
            var excludeGlobs = scanOptions.ExcludeGlobs ?? Array.Empty<string>();
            var entropySettings = EntropyDetectionSettings.Default with
            {
                Threshold = scanOptions.EntropyThreshold,
                MinLength = scanOptions.MinTokenLength
            };

            // Load baseline if specified
            BaselineFile? baseline = null;
            if (!string.IsNullOrWhiteSpace(baselinePath))
            {
                if (!File.Exists(baselinePath))
                {
                    Console.Error.WriteLine($"Error: Baseline file '{baselinePath}' does not exist.");
                    return ExitCodes.ScanError;
                }

                try
                {
                    baseline = BaselineFile.Load(baselinePath);

                    // Migrate old baseline format to new format (line-number independent)
                    if (pruneBaseline)
                    {
                        var migratedCount = baseline.MigrateFromLegacyFormat();
                        if (migratedCount > 0)
                        {
                            Console.WriteLine($"Migrated {migratedCount} baseline entries to new format.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log(verbose, $"phase=baseline status=error exception={ex}");
                    Console.Error.WriteLine($"Error: Failed to load baseline file: {ex.Message}");
                    return ExitCodes.ScanError;
                }
            }

            // Create scanner with built-in rules
            var rules = EffectiveRuleSet.Build(ruleConfiguration);
            ILoggerFactory? loggerFactory = verbose ? LoggerFactory.Create(builder => builder.AddConsole().SetMinimumLevel(LogLevel.Debug)) : null;
            ILogger<SolutionScanner>? scannerLogger = loggerFactory?.CreateLogger<SolutionScanner>();
            ILogger<FileWalker>? fileWalkerLogger = loggerFactory?.CreateLogger<FileWalker>();
            var scanner = new SolutionScanner(rules, scannerLogger, entropySettings, excludeGlobs);
            Log(verbose, $"event=scan_start root={path} ruleCount={rules.Count}");

            var filesSkipped = 0L;
            if (verbose && path != "-" && Directory.Exists(path))
            {
                var discoveryStopwatch = Stopwatch.StartNew();
                var diagnosticFileWalker = new FileWalker(fileWalkerLogger, excludeGlobs);
                _ = diagnosticFileWalker.EnumerateFiles(path).Count();
                discoveryStopwatch.Stop();
                filesSkipped = diagnosticFileWalker.SkippedFileCount
                    + diagnosticFileWalker.SkippedBinaryFileCount;
                Log(
                    verbose,
                    $"phase=discovery status=complete duration={discoveryStopwatch.Elapsed.TotalMilliseconds:F3}ms filesSkipped={filesSkipped}");
            }

            // Perform scan
            ScanResult scanResult;
            var scanStopwatch = Stopwatch.StartNew();
            try
            {
                scanResult = await scanner.ScanAsync(path, cancellationToken);
                scanStopwatch.Stop();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
            {
                scanStopwatch.Stop();
                Log(verbose, $"phase=scan status=error duration={scanStopwatch.Elapsed.TotalMilliseconds:F3}ms exception={ex}");
                Console.Error.WriteLine($"Error: Failed to scan path '{path}': {ex.Message}");
                return ExitCodes.ScanError;
            }

            Log(verbose, $"phase=scan status=complete duration={scanStopwatch.Elapsed.TotalMilliseconds:F3}ms");

            // Filter findings against baseline if provided
            var findings = scanResult.Findings;
            if (baseline != null)
            {
                findings = baseline.FilterNew(findings, ResolveBaselineScanRoot(path)).ToList();
            }

            // Create result with filtered findings
            var result = new ScanResult
            {
                Findings = findings,
                TotalFilesScanned = scanResult.TotalFilesScanned,
                TotalLinesScanned = scanResult.TotalLinesScanned,
                FilesFailed = scanResult.FilesFailed,
                FilesSkipped = scanResult.FilesSkipped,
                ScanTimestamp = scanResult.ScanTimestamp
            };

            var severityCountsForDiagnostics = result.FindingsBySeverity;
            var severityDiagnostics = string.Join(
                " ",
                new[] { "Critical", "High", "Medium", "Low", "Info" }
                    .Select(severity =>
                        $"findings{severity}={severityCountsForDiagnostics.GetValueOrDefault(severity)}"));
            Log(
                verbose,
                $"event=scan_counts filesScanned={result.TotalFilesScanned} filesSkipped={filesSkipped} findingsTotal={result.TotalFindings} {severityDiagnostics}");

            // Optionally verify findings against their issuing provider (live, opt-in, best-effort).
            if (verify)
            {
                using var verifier = new SecretVerifier();
                await VerifyFindingsAsync(result.Findings, verifier, scanOptions.VerifyConcurrency, cancellationToken);
            }

            // Determine exit code based on findings
            var exitCode = result.TotalFindings > 0 ? ExitCodes.Findings : ExitCodes.Success;
            if (failOnUnreadable && result.FilesFailed > 0)
            {
                exitCode = ExitCodes.ScanError;
            }

            // If prune-baseline is requested, update the baseline file
            if (pruneBaseline && baseline != null && !string.IsNullOrWhiteSpace(baselinePath))
            {
                try
                {
                    // Prune stale entries for each file that was scanned
                    var filesScanned = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var finding in scanResult.Findings)
                    {
                        filesScanned.Add(finding.FilePath);
                    }

                    var totalPruned = 0;
                    foreach (var filePath in filesScanned)
                    {
                        if (File.Exists(filePath))
                        {
                            var fileContent = await File.ReadAllTextAsync(filePath);
                            var prunedCount = baseline.PruneStaleEntries(filePath, fileContent);
                            totalPruned += prunedCount;
                        }
                    }

                    if (totalPruned > 0)
                    {
                        Console.WriteLine($"Pruned {totalPruned} stale baseline entries.");
                    }

                    // Save the updated baseline
                    baseline.Save(baselinePath);
                    Console.WriteLine($"Updated baseline saved to: {baselinePath}");
                }
                catch (Exception ex)
                {
                    Log(verbose, $"phase=baseline_prune status=error exception={ex}");
                    Console.Error.WriteLine($"Error: Failed to prune baseline: {ex.Message}");
                    return ExitCodes.ScanError;
                }
            }

            // Write output
            try
            {
                var reportWriters = new Dictionary<string, IReportWriter>(StringComparer.OrdinalIgnoreCase)
                {
                    ["console"] = new ConsoleReportWriter(verbose),
                    ["json"] = new JsonReportWriter(),
                    ["csv"] = new CsvReportWriter(),
                    ["sarif"] = new SarifReportWriter(),
                    ["junit"] = new JUnitReportWriter(),
                    ["html"] = new HtmlReportWriter()
                };

                if (string.IsNullOrWhiteSpace(outputPath) || string.Equals(format, "console", StringComparison.OrdinalIgnoreCase))
                {
                    // Write to console
                    reportWriters["console"].Write(result, Console.Out);
                }
                else if (reportWriters.TryGetValue(format, out var writer))
                {
                    // Write to file
                    using var stringWriter = new StringWriter();
                    writer.Write(result, stringWriter);
                    await File.WriteAllTextAsync(outputPath, stringWriter.ToString());
                    Console.WriteLine($"Scan results written to: {outputPath}");
                }
                else
                {
                    Console.Error.WriteLine($"Warning: Unsupported format '{format}'. Using console output.");
                    reportWriters["console"].Write(result, Console.Out);
                    return exitCode;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Log(verbose, $"phase=output status=error exception={ex}");
                Console.Error.WriteLine($"Error: Failed to write output: {ex.Message}");
                return ExitCodes.ScanError;
            }

            // Print summary line
            var severityCounts = result.FindingsBySeverity;
            var severityParts = new List<string>();
            foreach (var severity in new[] { "Critical", "High", "Medium", "Low", "Info" })
            {
                if (severityCounts.TryGetValue(severity, out var count) && count > 0)
                {
                    severityParts.Add($"{severity}: {count}");
                }
            }

            var severitySummary = severityParts.Count > 0
                ? string.Join(", ", severityParts)
                : "No findings";

            Console.WriteLine();
            Console.WriteLine($"Summary: {result.TotalFilesScanned} files, {result.TotalLinesScanned} lines scanned, {result.TotalFindings} findings ({severitySummary})");

            totalStopwatch.Stop();
            Log(verbose, $"event=scan_complete duration={totalStopwatch.Elapsed.TotalMilliseconds:F3}ms exitCode={exitCode}");
            return exitCode;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            totalStopwatch.Stop();
            Console.Error.WriteLine("Scan cancelled.");
            return ExitCodes.ScanError;
        }
        catch (Exception ex)
        {
            totalStopwatch.Stop();
            Log(verbose, $"event=scan_error duration={totalStopwatch.Elapsed.TotalMilliseconds:F3}ms exception={ex}");
            Console.Error.WriteLine($"Error: {ex.Message}");
            return ExitCodes.ScanError;
        }
    }

    /// <summary>
    /// Reads the optional JSON rule configuration file, merges the <c>--enable-rule</c> and <c>--disable-rule</c>
    /// values into it, and validates the result. A missing or unparsable file is reported as a single error, and the
    /// validator is not run on it.
    /// </summary>
    /// <param name="configPath">Path to the JSON file, or <see langword="null"/> when <c>--config</c> was not given.</param>
    /// <param name="enableRuleIds">Ids from <c>--enable-rule</c>. Empty when the flag was not given.</param>
    /// <param name="disableRuleIds">Ids from <c>--disable-rule</c>. Empty when the flag was not given.</param>
    /// <param name="cancellationToken">Token that stops reading the configuration file.</param>
    /// <returns>
    /// The merged configuration and the list of violations. The list is empty when the configuration is usable.
    /// The configuration is <see langword="null"/> only when the file could not be read or parsed.
    /// </returns>
    private static async Task<(RuleConfiguration? Configuration, IReadOnlyList<string> Errors)> LoadRuleConfigurationAsync(
        string? configPath,
        string[] enableRuleIds,
        string[] disableRuleIds,
        CancellationToken cancellationToken)
    {
        var fileConfiguration = new RuleConfiguration();
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            if (!File.Exists(configPath))
            {
                return (null, new[] { $"Rule configuration file '{configPath}' does not exist." });
            }

            try
            {
                var json = await File.ReadAllTextAsync(configPath, cancellationToken);
                fileConfiguration = JsonSerializer.Deserialize<RuleConfiguration>(json, RuleConfigurationJsonOptions)
                    ?? new RuleConfiguration();
            }
            catch (JsonException ex)
            {
                return (null, new[] { $"Rule configuration file '{configPath}' is not valid: {ex.Message}" });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return (null, new[] { $"Rule configuration file '{configPath}' cannot be read: {ex.Message}" });
            }
        }

        var configuration = fileConfiguration with
        {
            EnabledRuleIds = MergeIds(fileConfiguration.EnabledRuleIds, enableRuleIds),
            DisabledRuleIds = MergeIds(fileConfiguration.DisabledRuleIds, disableRuleIds)
        };

        return (configuration, RuleConfigurationValidator.Validate(configuration));
    }

    /// <summary>
    /// Appends command-line ids to the ids from the configuration file. Returns <see langword="null"/> when both are empty,
    /// so that an absent list keeps its meaning of "no filter".
    /// </summary>
    private static IReadOnlyList<string>? MergeIds(IReadOnlyList<string>? fromFile, IReadOnlyList<string> fromCommandLine)
    {
        var merged = (fromFile ?? Array.Empty<string>()).Concat(fromCommandLine).ToList();
        return merged.Count > 0 ? merged : null;
    }

    /// <summary>
    /// Resolves the directory that baseline fingerprints are made relative to: the scan path itself when it is a
    /// directory, or the containing directory when it is a file. Returns <see langword="null"/> for stdin ("-"),
    /// which has no directory.
    /// </summary>
    private static string? ResolveBaselineScanRoot(string path)
    {
        if (path == "-")
        {
            return null;
        }

        var fullPath = Path.GetFullPath(path);
        return Directory.Exists(fullPath) ? fullPath : Path.GetDirectoryName(fullPath);
    }

    private static void Log(bool verbose, string message)
    {
        if (verbose)
        {
            Console.Error.WriteLine($"{DateTimeOffset.UtcNow:O} {message}");
        }
    }

    /// <summary>
    /// Runs live, opt-in verification against every finding whose rule is eligible (AWS access
    /// keys, GitHub personal access tokens, Slack tokens) and stamps <see cref="SecretFinding.Verified"/>
    /// with the outcome. Verification is best-effort: any network or provider failure degrades a
    /// finding to "Unknown" rather than aborting the scan.
    /// </summary>
    /// <param name="findings">The findings to verify in place.</param>
    /// <param name="verifier">The verifier used for every distinct credential.</param>
    /// <param name="concurrency">Maximum number of distinct credentials verified in parallel, between 1 and 16.</param>
    /// <param name="cancellationToken">Token that stops verification before the next credential is checked.</param>
    /// <exception cref="ArgumentNullException"><paramref name="findings"/> or <paramref name="verifier"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="concurrency"/> is less than 1.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>
    /// Findings are keyed by (provider, secret), so a credential that appears in several files or under
    /// several rules is sent to the provider once and every matching finding receives the same status.
    /// </remarks>
    internal static async Task VerifyFindingsAsync(
        IReadOnlyList<SecretFinding> findings,
        SecretVerifier verifier,
        int concurrency,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentOutOfRangeException.ThrowIfLessThan(concurrency, 1);

        // One representative finding per distinct (provider, secret). Its verdict applies to all of them.
        var representatives = new Dictionary<(string Provider, string Secret), SecretFinding>();
        foreach (var finding in findings)
        {
            var provider = SecretVerifier.ResolveProvider(finding.Rule);
            if (provider is not null)
            {
                representatives.TryAdd((provider, finding.Secret), finding);
            }
        }

        var statuses = new ConcurrentDictionary<(string Provider, string Secret), VerificationStatus>();
        await Parallel.ForEachAsync(
            representatives,
            new ParallelOptions { MaxDegreeOfParallelism = concurrency, CancellationToken = cancellationToken },
            async (entry, token) =>
            {
                statuses[entry.Key] = await verifier.VerifyAsync(entry.Value, token);
            });

        foreach (var finding in findings)
        {
            var provider = SecretVerifier.ResolveProvider(finding.Rule);
            if (provider is not null)
            {
                finding.Verified = statuses[(provider, finding.Secret)].ToString();
            }
        }
    }
}
