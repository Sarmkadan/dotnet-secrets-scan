using System;
using System.IO;
using Xunit;

namespace DotnetSecretsScan.Tests;

// Changes the process working directory, so it shares the collection that serializes other process-state tests.
[Collection("ProcessConsole")]
public class BaselineFileTests : IDisposable
{
    private const string Rule = "SS001";
    private const string Secret = "AKIAEXAMPLEKEY123456";

    private readonly string _originalDirectory = Directory.GetCurrentDirectory();
    private readonly TempDirectory _temp = new();

    public void Dispose()
    {
        Directory.SetCurrentDirectory(_originalDirectory);
        _temp.Dispose();
    }

    [Fact]
    public void MigrateFromLegacyFormat_EntriesBecomingDuplicates_CollapsesToOneAndReturnsRemovedCount()
    {
        var root = Path.Combine(_temp.Path, "repo");
        var elsewhere = Path.Combine(_temp.Path, "elsewhere");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(elsewhere);

        // Recorded from another directory: the absolute path stays absolute and the relative path stays
        // relative to the working directory, so the two entries have different fingerprints.
        Directory.SetCurrentDirectory(elsewhere);
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(Path.Combine(root, "src", "Config.cs"), 3));
        baseline.Add(CreateFinding(Path.Combine("src", "Config.cs"), 10));
        Assert.Equal(2, baseline.Findings.Count);

        // Under the repo as working directory both paths resolve to src/Config.cs.
        Directory.SetCurrentDirectory(root);
        var removed = baseline.MigrateFromLegacyFormat();

        Assert.Equal(1, removed);
        Assert.Single(baseline.Findings);
    }

    [Fact]
    public void MigrateFromLegacyFormat_CleanBaseline_ReturnsZeroAndKeepsAllEntries()
    {
        var root = Path.Combine(_temp.Path, "repo");
        Directory.CreateDirectory(root);
        Directory.SetCurrentDirectory(root);

        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(Path.Combine(root, "src", "Config.cs"), 3));
        baseline.Add(CreateFinding(Path.Combine(root, "src", "Other.cs"), 3));

        var removed = baseline.MigrateFromLegacyFormat();

        Assert.Equal(0, removed);
        Assert.Equal(2, baseline.Findings.Count);
    }

    private static SecretFinding CreateFinding(string filePath, int lineNumber)
    {
        return new SecretFinding
        {
            FilePath = filePath,
            LineNumber = lineNumber,
            Rule = Rule,
            Secret = Secret,
            Severity = "High",
        };
    }
}
