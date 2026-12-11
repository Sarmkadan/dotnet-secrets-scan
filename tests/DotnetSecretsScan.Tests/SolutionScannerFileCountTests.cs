using System.IO;
using System.Threading.Tasks;
using Xunit;

namespace DotnetSecretsScan.Tests;

public class SolutionScannerFileCountTests : System.IDisposable
{
    private readonly TempDirectory _temp = new();

    public void Dispose() => _temp.Dispose();

    [Fact]
    public async Task Scan_FileLargerThanOneMegabyte_CountedInFilesSkipped()
    {
        _temp.WriteFile("large.cs", new string('a', (int)FileWalker.DefaultMaxFileSizeBytes + 1));
        var scanner = new SolutionScanner(BuiltInRules.All);

        var syncResult = scanner.Scan(_temp.Path);
        var asyncResult = await scanner.ScanAsync(_temp.Path);

        Assert.Equal(1, syncResult.FilesSkipped);
        Assert.Equal(0, syncResult.FilesFailed);
        Assert.Equal(0, syncResult.TotalFilesScanned);
        Assert.Equal(1, asyncResult.FilesSkipped);
        Assert.Equal(0, asyncResult.FilesFailed);
    }

    [Fact]
    public async Task Scan_LockedFile_CountedInFilesFailed()
    {
        var lockedPath = _temp.WriteFile("locked.cs", "var value = 1;");
        using var locked = new FileStream(lockedPath, FileMode.Open, FileAccess.Read, FileShare.None);
        var scanner = new SolutionScanner(BuiltInRules.All);

        var syncResult = scanner.Scan(_temp.Path);
        var asyncResult = await scanner.ScanAsync(_temp.Path);

        Assert.Equal(1, syncResult.FilesFailed);
        Assert.Equal(0, syncResult.FilesSkipped);
        Assert.Equal(0, syncResult.TotalFilesScanned);
        Assert.Equal(1, asyncResult.FilesFailed);
        Assert.Equal(0, asyncResult.FilesSkipped);
    }
}
