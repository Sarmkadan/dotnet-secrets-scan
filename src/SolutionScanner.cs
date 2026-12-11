using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace DotnetSecretsScan;

/// <summary>
/// Scans .NET solution directories for secrets and sensitive information using configurable rules.
/// </summary>
/// <remarks>
/// This class implements a comprehensive secret scanning solution that detects various types of
/// sensitive information including API keys, connection strings, passwords, and other credentials
/// using configurable regex rules and entropy analysis. The scanner is designed to be used in
/// security scanning tools and pre-commit hooks to prevent accidental commitment of secrets to
/// version control systems.
/// </remarks>
public sealed class SolutionScanner
{
    private const string StdinPathSentinel = "-";
    private const string StdinPseudoFilePath = "<stdin>";
    private const char FileContentLineSeparator = '\n';
    private static readonly string[] StdinLineSeparators = { "\r\n", "\r", "\n" };
    private static readonly int MaxDegreeOfParallelism = Environment.ProcessorCount;

    /// <summary>
    /// The collection of secret detection rules to apply during scanning.
    /// </summary>
    private readonly IEnumerable<SecretRule> _rules;
    private readonly ILogger<SolutionScanner> _logger;
    private readonly EntropyDetectionSettings _entropySettings;
    private readonly IReadOnlyList<string> _excludeGlobs;

    /// <summary>
    /// Initializes a new instance of the <see cref="SolutionScanner"/> class.
    /// </summary>
    /// <param name="rules">The collection of secret detection rules to use for scanning.</param>
    /// <param name="logger">Optional logger for structured logging. Defaults to NullLogger.</param>
    /// <param name="entropySettings">Optional entropy detection settings. Defaults to <see cref="EntropyDetectionSettings.Default"/>.</param>
    /// <param name="excludeGlobs">Optional glob patterns for paths to skip. See <see cref="FileWalker"/>.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="rules"/> is null.</exception>
    public SolutionScanner(
        IEnumerable<SecretRule> rules,
        ILogger<SolutionScanner>? logger = null,
        EntropyDetectionSettings? entropySettings = null,
        IEnumerable<string>? excludeGlobs = null)
    {
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
        _logger = logger ?? NullLogger<SolutionScanner>.Instance;
        _entropySettings = entropySettings ?? EntropyDetectionSettings.Default;
        _excludeGlobs = excludeGlobs?.ToList() ?? new List<string>();
    }

    /// <summary>
    /// Scans the specified directory for secrets and sensitive information.
    /// </summary>
    /// <param name="rootPath">The root directory path to scan, or "-" to scan stdin.</param>
    /// <param name="cancellationToken">A cancellation token to observe while scanning.</param>
    /// <returns>A <see cref="ScanResult"/> containing all findings and statistics.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="rootPath"/> is null or whitespace.</exception>
    /// <exception cref="DirectoryNotFoundException">Thrown when the specified directory does not exist.</exception>
    /// <exception cref="OperationCanceledException">Thrown when the operation is cancelled.</exception>
    public ScanResult Scan(string rootPath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(rootPath))
        {
            throw new ArgumentException("Root path cannot be null or whitespace.", nameof(rootPath));
        }

        cancellationToken.ThrowIfCancellationRequested();

        if (rootPath == StdinPathSentinel)
        {
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var content = Console.In.ReadToEnd();
            cancellationToken.ThrowIfCancellationRequested();
            var lines = content.Split(StdinLineSeparators, StringSplitOptions.None);
            var findings = ProcessContent(content, lines, StdinPseudoFilePath);
            stopwatch.Stop();
            return new ScanResult
            {
                Findings = findings,
                TotalFilesScanned = 1,
                TotalLinesScanned = lines.Length,
                ScanTimestamp = DateTimeOffset.UtcNow
            };
        }

        if (!Directory.Exists(rootPath))
        {
            throw new DirectoryNotFoundException($"Directory not found: {rootPath}");
        }

        var stopwatch_ = System.Diagnostics.Stopwatch.StartNew();
        var findingsBag = new ConcurrentBag<SecretFinding>();
        var filesScanned = 0;
        long linesScanned = 0;
        var processingErrors = 0;
        var filesSkipped = 0;
        var filesUnreadable = 0;

        try
        {
            var fileWalker = new FileWalker(logger: null, excludeGlobs: _excludeGlobs);
            var files = fileWalker.EnumerateFiles(rootPath, cancellationToken).ToList();
            filesSkipped = (int)(fileWalker.SkippedFileCount + fileWalker.SkippedBinaryFileCount);
            filesUnreadable = (int)fileWalker.UnreadableFileCount;

            var parallelOptions = new ParallelOptions
            {
                MaxDegreeOfParallelism = MaxDegreeOfParallelism,
                CancellationToken = cancellationToken
            };

            Parallel.ForEachAsync(files, parallelOptions, async (filePath, _) =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    var fileFindings = ProcessFile(filePath, out var fileLines);
                    foreach (var finding in fileFindings)
                    {
                        findingsBag.Add(finding);
                    }
                    Interlocked.Increment(ref filesScanned);
                    Interlocked.Add(ref linesScanned, fileLines);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Skip files we can't read
                    Interlocked.Increment(ref processingErrors);
                }
            }).GetAwaiter().GetResult();
        }
        finally
        {
            stopwatch_.Stop();
        }

        var findingsList = findingsBag.ToList();

        // Sort findings deterministically by (FilePath, LineNumber, Rule) to ensure stable output
        // across multiple runs. This is critical for baseline file diffs and CI report diffs.
        findingsList.Sort((a, b) =>
        {
            var pathCompare = string.Compare(a.FilePath, b.FilePath, StringComparison.Ordinal);
            if (pathCompare != 0)
            {
                return pathCompare;
            }

            var lineCompare = a.LineNumber.CompareTo(b.LineNumber);
            if (lineCompare != 0)
            {
                return lineCompare;
            }

            return string.Compare(a.Rule, b.Rule, StringComparison.Ordinal);
        });

        var scanResult = new ScanResult
        {
            Findings = findingsList,
            TotalFilesScanned = filesScanned,
            TotalLinesScanned = linesScanned,
            FilesFailed = filesUnreadable + processingErrors,
            FilesSkipped = filesSkipped,
            ScanTimestamp = DateTimeOffset.UtcNow
        };

        return scanResult;
    }

    /// <summary>
    /// Asynchronously scans the specified directory for secrets and sensitive information.
    /// </summary>
    /// <param name="rootPath">The root directory path to scan, or "-" to scan stdin.</param>
    /// <param name="cancellationToken">A cancellation token to observe while scanning.</param>
    /// <returns>A <see cref="ScanResult"/> containing all findings and statistics.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="rootPath"/> is null or whitespace.</exception>
    /// <exception cref="DirectoryNotFoundException">Thrown when the specified directory does not exist.</exception>
    /// <exception cref="OperationCanceledException">Thrown when the operation is cancelled.</exception>
    public async Task<ScanResult> ScanAsync(string rootPath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);

        cancellationToken.ThrowIfCancellationRequested();

        if (rootPath == StdinPathSentinel)
        {
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            var content = await Console.In.ReadToEndAsync();
            cancellationToken.ThrowIfCancellationRequested();
            var lines = content.Split(StdinLineSeparators, StringSplitOptions.None);
            var findings = ProcessContent(content, lines, StdinPseudoFilePath);
            stopwatch.Stop();
            return new ScanResult
            {
                Findings = findings,
                TotalFilesScanned = 1,
                TotalLinesScanned = lines.Length,
                ScanTimestamp = DateTimeOffset.UtcNow
            };
        }

        if (!Directory.Exists(rootPath))
        {
            throw new DirectoryNotFoundException($"Directory not found: {rootPath}");
        }

        var stopwatch_ = System.Diagnostics.Stopwatch.StartNew();
        var findingsBag = new ConcurrentBag<SecretFinding>();
        var filesScanned = 0;
        long linesScanned = 0;
        var processingErrors = 0;
        var filesSkipped = 0;
        var filesUnreadable = 0;

        try
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fileWalker = new FileWalker(logger: null, excludeGlobs: _excludeGlobs);
            var files = fileWalker.EnumerateFiles(rootPath, cancellationToken).ToList();
            filesSkipped = (int)(fileWalker.SkippedFileCount + fileWalker.SkippedBinaryFileCount);
            filesUnreadable = (int)fileWalker.UnreadableFileCount;

            var parallelOptions = new ParallelOptions
            {
                MaxDegreeOfParallelism = MaxDegreeOfParallelism,
                CancellationToken = cancellationToken
            };

            await Parallel.ForEachAsync(files, parallelOptions, async (filePath, _) =>
            {
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    var (fileFindings, fileLineCount) = await ProcessFileAsync(filePath);
                    foreach (var finding in fileFindings)
                    {
                        findingsBag.Add(finding);
                    }
                    Interlocked.Increment(ref filesScanned);
                    Interlocked.Add(ref linesScanned, fileLineCount);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Skip files we can't read
                    Interlocked.Increment(ref processingErrors);
                }
            }).ConfigureAwait(false);
        }
        finally
        {
            stopwatch_.Stop();
        }

        var findingsList = findingsBag.ToList();

        // Sort findings deterministically by (FilePath, LineNumber, Rule) to ensure stable output
        // across multiple runs. This is critical for baseline file diffs and CI report diffs.
        findingsList.Sort((a, b) =>
        {
            var pathCompare = string.Compare(a.FilePath, b.FilePath, StringComparison.Ordinal);
            if (pathCompare != 0)
            {
                return pathCompare;
            }

            var lineCompare = a.LineNumber.CompareTo(b.LineNumber);
            if (lineCompare != 0)
            {
                return lineCompare;
            }

            return string.Compare(a.Rule, b.Rule, StringComparison.Ordinal);
        });

        var scanResult = new ScanResult
        {
            Findings = findingsList,
            TotalFilesScanned = filesScanned,
            TotalLinesScanned = linesScanned,
            FilesFailed = filesUnreadable + processingErrors,
            FilesSkipped = filesSkipped,
            ScanTimestamp = DateTimeOffset.UtcNow
        };

        return scanResult;
    }

    /// <summary>
    /// Processes a single file to detect secrets using the configured rules and entropy analysis.
    /// </summary>
    /// <param name="filePath">The path to the file to process.</param>
    /// <param name="lineCount">Output parameter containing the total number of lines in the file.</param>
    /// <returns>A list of <see cref="SecretFinding"/> objects representing detected secrets.</returns>
    private List<SecretFinding> ProcessFile(string filePath, out int lineCount)
    {
        var lines = new List<string>();
        var findings = new List<SecretFinding>();

        // IOException and UnauthorizedAccessException propagate to the caller (Scan), which skips the file.
        using var reader = new StreamReader(filePath);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            lines.Add(line);
            findings.AddRange(ScanLine(filePath, line, lines.Count));
        }

        lineCount = lines.Count;
        return FilterIgnoredFindings(findings, lines);
    }

    /// <summary>
    /// Reads a text file line-by-line via a single streamed pass rather than buffering the whole
    /// file twice (once for raw content, once for the line array), reducing peak memory usage
    /// for large files.
    /// </summary>
    /// <param name="filePath">The path to the file to read.</param>
    /// <returns>An array containing every line of the file.</returns>
    private static string[] ReadAllLinesStreaming(string filePath)
    {
        var lines = new List<string>();
        using var reader = new StreamReader(filePath);
        while (reader.ReadLine() is { } line)
        {
            lines.Add(line);
        }

        return lines.ToArray();
    }

    /// <summary>
    /// Asynchronously reads a text file line-by-line via a single streamed pass rather than
    /// buffering the whole file twice (once for raw content, once for the line array), reducing
    /// peak memory usage for large files.
    /// </summary>
    /// <param name="filePath">The path to the file to read.</param>
    /// <returns>An array containing every line of the file.</returns>
    private static async Task<string[]> ReadAllLinesStreamingAsync(string filePath)
    {
        var lines = new List<string>();
        using var reader = new StreamReader(filePath);
        while (await reader.ReadLineAsync() is { } line)
        {
            lines.Add(line);
        }

        return lines.ToArray();
    }

    /// <summary>
    /// Asynchronously processes a single file to detect secrets using the configured rules and entropy analysis.
    /// </summary>
    /// <param name="filePath">The path to the file to process.</param>
    /// <returns>
    /// A tuple containing the list of <see cref="SecretFinding"/> objects representing detected secrets
    /// and the number of lines read from the file.
    /// </returns>
    private async Task<(List<SecretFinding> Findings, int LineCount)> ProcessFileAsync(string filePath)
    {
        var lines = new List<string>();
        var findings = new List<SecretFinding>();

        // IOException and UnauthorizedAccessException propagate to the caller (ScanAsync), which skips the file.
        using var reader = new StreamReader(filePath);
        string? line;
        while ((line = await reader.ReadLineAsync()) != null)
        {
            lines.Add(line);
            findings.AddRange(ScanLine(filePath, line, lines.Count));
        }

        return (FilterIgnoredFindings(findings, lines), lines.Count);
    }

    /// <summary>
    /// Runs every rule and the entropy detector against one line of a file.
    /// </summary>
    /// <param name="filePath">The path to associate with the findings.</param>
    /// <param name="line">The line content, without its line terminator.</param>
    /// <param name="lineNumber">The 1-based number of <paramref name="line"/> in the file.</param>
    /// <returns>The findings for this line; empty when nothing matches.</returns>
    private List<SecretFinding> ScanLine(string filePath, string line, int lineNumber)
    {
        var findings = new List<SecretFinding>();
        var singleLine = new[] { line };
        var singleLineStarts = new[] { 0 };

        foreach (var rule in _rules)
        {
            foreach (var finding in rule.Match(line, singleLineStarts))
            {
                finding.LineNumber += lineNumber - 1;
                finding.FilePath = filePath;
                findings.Add(finding);
            }
        }

        foreach (var finding in EntropyDetector.Scan(filePath, singleLine, _entropySettings))
        {
            finding.LineNumber += lineNumber - 1;
            findings.Add(finding);
        }

        return findings;
    }

    /// <summary>
    /// Removes findings suppressed by a <c>secrets-scan:ignore</c> comment on the flagged line or the line above.
    /// </summary>
    /// <param name="findings">The findings produced for one file.</param>
    /// <param name="fileLines">Every line of that file, already read by the caller.</param>
    /// <returns>The findings that are not suppressed.</returns>
    private static List<SecretFinding> FilterIgnoredFindings(List<SecretFinding> findings, List<string> fileLines)
    {
        var lineArray = fileLines.ToArray();
        return IgnoreCommentParser.Filter(findings, _ => lineArray).ToList();
    }

    /// <summary>
    /// Processes content to detect secrets using the configured rules and entropy analysis.
    /// </summary>
    /// <param name="fileContent">The content to scan.</param>
    /// <param name="lines">The lines of the content.</param>
    /// <param name="filePath">The path to associate with the findings.</param>
    /// <returns>A list of <see cref="SecretFinding"/> objects representing detected secrets.</returns>
    private List<SecretFinding> ProcessContent(string fileContent, string[] lines, string filePath)
    {
        var findings = new List<SecretFinding>();
        var lineStarts = ComputeLineStarts(fileContent);

        foreach (var rule in _rules)
        {
            var matches = rule.Match(fileContent, lineStarts);
            foreach (var match in matches)
            {
                match.FilePath = filePath;
                findings.Add(match);
            }
        }

        var entropyFindings = EntropyDetector.Scan(filePath, lines, _entropySettings);
        findings.AddRange(entropyFindings);

        // Honor "secrets-scan:ignore" comments (on the flagged line or the line above).
        return IgnoreCommentParser.Filter(findings, _ => lines).ToList();
    }

    /// <summary>
    /// Computes the offset of the first character of every line in the content, using the same
    /// terminators as stdin splitting: <c>\r\n</c>, a lone <c>\r</c>, or a lone <c>\n</c>.
    /// </summary>
    /// <param name="content">The raw content to index.</param>
    /// <returns>
    /// Ascending character offsets into <paramref name="content"/>, one per line; the first entry is always 0.
    /// </returns>
    private static int[] ComputeLineStarts(string content)
    {
        var starts = new List<int> { 0 };
        for (var i = 0; i < content.Length; i++)
        {
            if (content[i] == '\r')
            {
                if (i + 1 < content.Length && content[i + 1] == '\n')
                {
                    i++;
                }

                starts.Add(i + 1);
            }
            else if (content[i] == '\n')
            {
                starts.Add(i + 1);
            }
        }

        return starts.ToArray();
    }
}

file static class SecretRuleExtensions
{
    /// <summary>
    /// Per-file, per-rule regex match timeout. Bounds the worst case where a pathological rule
    /// pattern exhibits catastrophic backtracking against a particular file's content, without
    /// letting it hang the whole scan.
    /// </summary>
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Cache of compiled regexes keyed by pattern, so each rule's pattern is compiled once for
    /// the lifetime of the process instead of once per file.
    /// </summary>
    private static readonly ConcurrentDictionary<string, Regex?> CompiledRegexCache = new();

    /// <summary>
    /// Matches the secret pattern defined by the rule against file content.
    /// </summary>
    /// <param name="rule">The secret rule containing the pattern to match.</param>
    /// <param name="fileContent">The content of the file to scan.</param>
    /// <param name="lineStarts">Offsets at which each line of <paramref name="fileContent"/> starts, ascending, first entry 0.</param>
    /// <returns>An enumerable of <see cref="SecretFinding"/> objects for each match found.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="rule"/> is null.</exception>
    public static IEnumerable<SecretFinding> Match(this SecretRule rule, string fileContent, int[] lineStarts)
    {
        if (rule == null)
        {
            throw new ArgumentNullException(nameof(rule));
        }

        if (string.IsNullOrEmpty(fileContent))
        {
            yield break;
        }

        var regex = GetCompiledRegex(rule.Pattern);
        if (regex is null)
        {
            // The pattern is invalid; skip this rule.
            yield break;
        }

        MatchCollection matches;
        try
        {
            matches = regex.Matches(fileContent);
        }
        catch (RegexMatchTimeoutException)
        {
            Console.Error.WriteLine(
                $"warning: rule '{rule.Id}' timed out after {MatchTimeout.TotalSeconds:0}s scanning content; skipping rule for this file.");
            yield break;
        }

        foreach (Match match in matches)
        {
            if (match.Success && match.Index >= 0)
            {
                var lineNumber = LineNumberAt(lineStarts, match.Index);
                var secret = match.Value.Trim();
                if (!string.IsNullOrEmpty(secret))
                {
                    yield return new SecretFinding
                    {
                        FilePath = "", // Will be set by caller
                        Rule = rule.Id,
                        Secret = secret,
                        LineNumber = lineNumber,
                        Severity = rule.Severity.ToString()
                    };
                }
            }
        }
    }

    /// <summary>
    /// Maps a character offset to the 1-based line that contains it.
    /// </summary>
    /// <param name="lineStarts">Ascending line start offsets, first entry 0.</param>
    /// <param name="index">A character offset into the content the offsets were computed from.</param>
    /// <returns>The 1-based line number; a newline character belongs to the line it terminates.</returns>
    private static int LineNumberAt(int[] lineStarts, int index)
    {
        var found = Array.BinarySearch(lineStarts, index);
        // Exact hit: index is a line start. Otherwise ~found is the insertion point, i.e. the line after the one containing index.
        return found >= 0 ? found + 1 : ~found;
    }

    /// <summary>
    /// Gets or compiles (and caches) the regex for the given pattern.
    /// </summary>
    /// <param name="pattern">The regular expression pattern to compile.</param>
    /// <returns>The compiled <see cref="Regex"/>, or <c>null</c> if the pattern is invalid.</returns>
    private static Regex? GetCompiledRegex(string pattern) =>
        CompiledRegexCache.GetOrAdd(pattern, static p =>
        {
            try
            {
                return new Regex(p, RegexOptions.Compiled, MatchTimeout);
            }
            catch (ArgumentException)
            {
                return null;
            }
        });
}
