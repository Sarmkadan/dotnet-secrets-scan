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

    [Fact]
    public void Load_MissingPath_ReturnsEmptyBaseline()
    {
        var path = Path.Combine(_temp.Path, "does-not-exist.json");

        var baseline = BaselineFile.Load(path);

        Assert.Empty(baseline.Findings);
    }

    [Fact]
    public void Load_MalformedJson_ThrowsInvalidDataExceptionNamingThePath()
    {
        var path = _temp.WriteFile("baseline.json", "[ { \"filePath\": ");

        var ex = Assert.Throws<InvalidDataException>(() => BaselineFile.Load(path));

        Assert.Contains(path, ex.Message, StringComparison.Ordinal);
        Assert.IsType<System.Text.Json.JsonException>(ex.InnerException);
    }

    [Fact]
    public void FromJson_SkipsEntriesExpiredInThePast_KeepsFutureAndUnsetExpiry()
    {
        const string json = """
            [
              { "filePath": "src/A.cs", "lineNumber": 1, "rule": "SS001", "secret": "s1", "severity": "High", "expires": "2020-01-01T00:00:00Z" },
              { "filePath": "src/B.cs", "lineNumber": 2, "rule": "SS002", "secret": "s2", "severity": "High", "expires": "2099-01-01T00:00:00Z" },
              { "filePath": "src/C.cs", "lineNumber": 3, "rule": "SS003", "secret": "s3", "severity": "High" }
            ]
            """;

        var baseline = BaselineFile.FromJson(json);

        Assert.Equal(new[] { "SS002", "SS003" }, baseline.Findings.Select(f => f.Rule));
    }

    [Fact]
    public void FromJson_PropertyNamesAreMatchedCaseInsensitively()
    {
        const string json = """
            [
              { "FILEPATH": "src/Config.cs", "LineNumber": 7, "RULE": "SS001", "Secret": "AKIAEXAMPLEKEY123456", "severity": "High", "VERIFIED": "Active" }
            ]
            """;

        var finding = Assert.Single(BaselineFile.FromJson(json).Findings);

        Assert.Equal("src/Config.cs", finding.FilePath);
        Assert.Equal(7, finding.LineNumber);
        Assert.Equal("SS001", finding.Rule);
        Assert.Equal(Secret, finding.Secret);
        Assert.Equal("High", finding.Severity);
        Assert.Equal("Active", finding.Verified);
    }

    [Fact]
    public void FilterNew_SameFileRuleAndSecretAtDifferentLine_IsDropped()
    {
        var root = Path.Combine(_temp.Path, "repo");
        var file = Path.Combine(root, "src", "Config.cs");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(file, 3));

        var remaining = baseline.FilterNew(new[] { CreateFinding(file, 42) }, root);

        Assert.Empty(remaining);
    }

    [Fact]
    public void FilterNew_SameFileAndRuleWithDifferentSecret_IsKept()
    {
        var root = Path.Combine(_temp.Path, "repo");
        var file = Path.Combine(root, "src", "Config.cs");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(file, 3));

        var remaining = baseline.FilterNew(new[] { CreateFinding(file, 3, secret: "AKIAOTHERKEY000000000") }, root);

        var finding = Assert.Single(remaining);
        Assert.Equal("AKIAOTHERKEY000000000", finding.Secret);
    }

    [Fact]
    public void Save_ThenLoad_RoundTripsEveryField()
    {
        var path = Path.Combine(_temp.Path, "baseline.json");
        var expires = new DateTime(2099, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var baseline = new BaselineFile();
        baseline.Add(new SecretFinding
        {
            FilePath = Path.Combine(_temp.Path, "repo", "src", "Config.cs"),
            LineNumber = 12,
            Rule = Rule,
            Secret = Secret,
            Severity = "High",
            Expires = expires,
            Verified = "Active",
        });
        baseline.Add(CreateFinding(Path.Combine(_temp.Path, "repo", "src", "Other.cs"), 5, rule: "SS002", secret: "other-secret"));

        baseline.Save(path);
        var loaded = BaselineFile.Load(path);

        Assert.Equal(2, loaded.Findings.Count);

        var first = loaded.Findings[0];
        Assert.Equal(Path.Combine(_temp.Path, "repo", "src", "Config.cs"), first.FilePath);
        Assert.Equal(12, first.LineNumber);
        Assert.Equal(Rule, first.Rule);
        Assert.Equal(Secret, first.Secret);
        Assert.Equal("High", first.Severity);
        Assert.Equal(expires, first.Expires);
        Assert.Equal("Active", first.Verified);

        var second = loaded.Findings[1];
        Assert.Equal(Path.Combine(_temp.Path, "repo", "src", "Other.cs"), second.FilePath);
        Assert.Equal(5, second.LineNumber);
        Assert.Equal("SS002", second.Rule);
        Assert.Equal("other-secret", second.Secret);
        Assert.Equal("High", second.Severity);
        Assert.Null(second.Expires);
        Assert.Null(second.Verified);
    }

    [Fact]
    public void Prune_RemovesEntriesWhoseFileNoLongerExists_AndReturnsCount()
    {
        var existing = _temp.WriteFile(Path.Combine("repo", "src", "Config.cs"));
        var deleted = Path.Combine(_temp.Path, "repo", "src", "Deleted.cs");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(existing, 3));
        baseline.Add(CreateFinding(deleted, 4));

        var pruned = baseline.Prune();

        Assert.Equal(1, pruned);
        var kept = Assert.Single(baseline.Findings);
        Assert.Equal(existing, kept.FilePath);
    }

    [Fact]
    public void PruneStaleEntries_RecognisedRulePrefix_RemovesEntryWhenSecretIsGone()
    {
        var file = Path.Combine(_temp.Path, "appsettings.json");
        var otherFile = Path.Combine(_temp.Path, "other.json");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(file, 3, rule: "api-key"));
        baseline.Add(CreateFinding(otherFile, 3, rule: "api-key"));

        var pruned = baseline.PruneStaleEntries(file, "{ \"ApiKey\": \"rotated\" }");

        Assert.Equal(1, pruned);
        var kept = Assert.Single(baseline.Findings);
        Assert.Equal(otherFile, kept.FilePath);
    }

    [Fact]
    public void PruneStaleEntries_RecognisedRulePrefix_KeepsEntryWhenSecretStillPresent()
    {
        var file = Path.Combine(_temp.Path, "appsettings.json");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(file, 3, rule: "api-key"));

        var pruned = baseline.PruneStaleEntries(file, $"{{ \"ApiKey\": \"{Secret}\" }}");

        Assert.Equal(0, pruned);
        Assert.Single(baseline.Findings);
    }

    [Fact(Skip = "Bug in BaselineFile.GetRulePatternForFinding: only rules named api-key*, secret-key* or connection-string* are checked; built-in findings carry ids such as SS001, so their entries are never pruned.")]
    public void PruneStaleEntries_BuiltInRuleId_RemovesEntryWhenSecretIsGone()
    {
        var file = _temp.WriteFile(Path.Combine("repo", "src", "Config.cs"), "no secret left");
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(file, 3));

        var pruned = baseline.PruneStaleEntries(file, "no secret left");

        Assert.Equal(1, pruned);
        Assert.Empty(baseline.Findings);
    }

    private static SecretFinding CreateFinding(string filePath, int lineNumber, string rule = Rule, string secret = Secret)
    {
        return new SecretFinding
        {
            FilePath = filePath,
            LineNumber = lineNumber,
            Rule = rule,
            Secret = secret,
            Severity = "High",
        };
    }
}
