using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace DotnetSecretsScan.Tests;

// Changes the process working directory, so it shares the collection that serializes other process-state tests.
[Collection("ProcessConsole")]
public class BaselineFingerprintTests : IDisposable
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
    public void ComputeFingerprint_WithScanRoot_IsSameFromDifferentWorkingDirectories()
    {
        var root = System.IO.Path.Combine(_temp.Path, "repo");
        var filePath = _temp.WriteFile(System.IO.Path.Combine("repo", "src", "Config.cs"));
        var finding = CreateFinding(filePath);
        var otherDirectory = System.IO.Path.Combine(_temp.Path, "elsewhere");
        Directory.CreateDirectory(otherDirectory);

        Directory.SetCurrentDirectory(root);
        var fromRoot = finding.ComputeFingerprint(root);

        Directory.SetCurrentDirectory(otherDirectory);
        var fromOtherDirectory = finding.ComputeFingerprint(root);

        Assert.Equal(fromRoot, fromOtherDirectory);
    }

    [Fact]
    public void FilterNew_WithScanRoot_MatchesBaselineRecordedFromAnotherWorkingDirectory()
    {
        var root = System.IO.Path.Combine(_temp.Path, "repo");
        var filePath = _temp.WriteFile(System.IO.Path.Combine("repo", "src", "Config.cs"));
        var otherDirectory = System.IO.Path.Combine(_temp.Path, "elsewhere");
        Directory.CreateDirectory(otherDirectory);

        Directory.SetCurrentDirectory(root);
        var baseline = new BaselineFile();
        baseline.Add(CreateFinding(filePath));

        Directory.SetCurrentDirectory(otherDirectory);
        var remaining = baseline.FilterNew(new[] { CreateFinding(filePath) }, root);

        Assert.Empty(remaining);
    }

    [Fact]
    public void ComputeFingerprint_WithScanRoot_RelativizesFileInsideRoot()
    {
        var root = System.IO.Path.Combine(_temp.Path, "repo");
        var filePath = System.IO.Path.Combine(root, "src", "Config.cs");

        var fingerprint = CreateFinding(filePath).ComputeFingerprint(root);

        Assert.Equal(Sha256Hex($"src/Config.cs|{Rule}|{Secret}"), fingerprint);
    }

    [Fact]
    public void ComputeFingerprint_WithScanRoot_DoesNotRelativizeSiblingSharingPrefix()
    {
        var root = System.IO.Path.Combine(_temp.Path, "repo");
        var siblingFile = System.IO.Path.Combine(_temp.Path, "repo-other", "Config.cs");

        var fingerprint = CreateFinding(siblingFile).ComputeFingerprint(root);

        // Outside the root, the path is hashed as given instead of being rewritten to "../repo-other/Config.cs".
        Assert.Equal(Sha256Hex($"{siblingFile.Replace('\\', '/')}|{Rule}|{Secret}"), fingerprint);
        Assert.NotEqual(Sha256Hex($"../repo-other/Config.cs|{Rule}|{Secret}"), fingerprint);
    }

    private static SecretFinding CreateFinding(string filePath) => new()
    {
        FilePath = filePath,
        LineNumber = 3,
        Rule = Rule,
        Secret = Secret,
        Severity = "High",
    };

    private static string Sha256Hex(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
