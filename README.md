# dotnet-secrets-scan

Scans a .NET solution for leaked secrets in appsettings, code and connection strings.

## Getting Started

### Install as a global tool

Requires the .NET 10 SDK. From the repository root, pack the tool and install it globally:

```bash
dotnet pack -c Release -o ./nupkg
dotnet tool install -g --add-source ./nupkg DotnetSecretsScan
```

The installed command is `dotnet-secrets-scan`. Run `dotnet-secrets-scan --help` to see all options.

### Scan the current directory

```bash
cd /path/to/your/solution
dotnet-secrets-scan .
```

Exit codes: `0` clean, `1` findings, `2` scan error.

### Scan with SARIF output

```bash
dotnet-secrets-scan . --format sarif --output secrets.sarif
```

Short forms work too: `dotnet-secrets-scan . -f sarif -o secrets.sarif`. Findings contain the raw secret value, so treat the output file as sensitive and do not commit it.

Expected console output for the default format:

```text
Scan completed: 2 files, 7 lines, 4 findings
Timestamp: 2026-10-17 15:13:18 +00:00

High: 4 findings

Summary: 2 files, 7 lines scanned, 4 findings (High: 4)
```

Add `-v` (`--verbose`) to list each finding with its file, line, rule and secret, plus diagnostic output on stderr.

### Tuning entropy detection

| Option | Default | Accepted values |
|--------|---------|-----------------|
| `--entropy-threshold <bits>` | `4.5` | Between `0` and `8` bits per character |
| `--min-token-length <n>` | `20` | At least `8` |
| `--exclude <glob>` | none | Repeatable. Matches a path segment or a path prefix relative to the scan root |

Glob syntax for `--exclude`: `*` (any characters except `/`), `?` (one character except `/`), `**/` (any leading directories), a trailing `/**` (everything below a directory), and `[...]` character classes. Brace alternatives such as `{a,b}` are rejected; pass one `--exclude` per alternative. Example:

```bash
dotnet-secrets-scan ./src --exclude "**/*.min.js" --exclude tests/fixtures
```

Invalid options are checked before any file is read. Every problem is reported in one message and the tool exits with code `2`. Non-numeric values for numeric options also exit with `2`.

Other behavior:

- **File types:** only `.cs`, `.json`, `.config`, `.xml`, `.yml`, `.yaml` and `.env` files are scanned. Other extensions are ignored.
- **File size:** files larger than 1 MB are skipped.
- **Default directory exclusions:** `bin`, `obj`, `.git` and `node_modules` are skipped at any depth under the scan root.

### Custom rules

Use `--config <path>` to add in-house token patterns or to turn rules off. The file is JSON; property names are case-insensitive. Example `secrets-rules.json`:

```json
{
  "customRules": [
    {
      "id": "SS100",
      "name": "Contoso service token",
      "pattern": "contoso_[a-z0-9]{32}",
      "description": "Contoso internal service token",
      "severity": "High"
    }
  ],
  "enabledRuleIds": [],
  "disabledRuleIds": [ "SS009" ]
}
```

```bash
dotnet-secrets-scan ./src --config secrets-rules.json
```

| Key | Meaning |
|-----|---------|
| `customRules` | Extra rules. `id` must be unique and must not match a built-in rule (`SS001`-`SS018`, `JWT001`, or a cloud rule). `pattern` must be a valid regular expression. `severity` is `Low`, `Medium` or `High`. |
| `enabledRuleIds` | When this list is non-empty, only the listed rules run. An empty or missing list means no filter. |
| `disabledRuleIds` | Rules to skip. Applied after `enabledRuleIds`. |

Unknown keys are rejected, so a misspelled key cannot silently leave a rule running. The `--enable-rule <id>` and `--disable-rule <id>` options are repeatable and merge into the file's lists, so they also work without `--config`. Note that `--enable-rule` acts as an allow-list: `--enable-rule SS001` alone runs only `SS001`.

The configuration is validated before any file is scanned. Every problem is reported in one message (unknown or duplicate ids, invalid regex, unknown severity, a rule that is both enabled and disabled) and the tool exits with code `2`.

## CI integration

The examples install the tool from source because it is not published to NuGet. In real use, pin the checkout `ref` of the tool repository to a tag or commit SHA.

The exit code is what fails the build:

| Exit code | Meaning |
|-----------|---------|
| `0` | Scan completed, no findings |
| `1` | Findings detected |
| `2` | Scan error (path does not exist, baseline cannot be loaded, file or output write failed), or scan cancelled with Ctrl+C (`Scan cancelled.` on stderr; no report is written) |

`-f sarif` without `-o` prints the console report instead of SARIF, so always pass `--output`.

A clean exit (`0`) does not mean every file was read. Files larger than 1 MB and binary files are skipped, and files that are locked or have no read permission cannot be scanned. The summary line reports these as `(N skipped, M unreadable)` when they occur, and the JSON and SARIF reports carry the same counts (`filesSkipped` / `filesFailed`; SARIF lists them under `invocations[0].toolExecutionNotifications`). Add `--fail-on-unreadable` to exit with code `2` when any file could not be read, even if no secrets were found. The report is still written before the exit code is returned.

> **Warning:** SARIF output contains the raw secret value (`properties.secretValue`). Uploading it to code scanning makes the secret visible to anyone who can read that repository's alerts. Use this only for private repositories, and rotate any credential that the scan finds.

### GitHub Actions

Save as `.github/workflows/secrets-scan.yml`:

```yaml
name: Secrets scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write # required to upload SARIF to code scanning

jobs:
  secrets-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Check out the repository
        uses: actions/checkout@v4

      - name: Set up .NET 10 SDK
        uses: actions/setup-dotnet@v4
        with:
          dotnet-version: '10.0.x'

      # Check out the tool outside the workspace so that its own sources are not scanned.
      - name: Check out dotnet-secrets-scan
        uses: actions/checkout@v4
        with:
          repository: Sarmkadan/dotnet-secrets-scan
          path: ${{ runner.temp }}/dotnet-secrets-scan

      - name: Install dotnet-secrets-scan
        run: |
          dotnet pack "$RUNNER_TEMP/dotnet-secrets-scan" -c Release -o "$RUNNER_TEMP/nupkg"
          dotnet tool install --tool-path "$RUNNER_TEMP/tools" --add-source "$RUNNER_TEMP/nupkg" DotnetSecretsScan
          echo "$RUNNER_TEMP/tools" >> "$GITHUB_PATH"

      # Exit code 1 (findings) or 2 (scan error) fails this step and the job.
      # The report goes to RUNNER_TEMP so it is never left in the workspace.
      - name: Scan for secrets
        run: dotnet-secrets-scan . --format sarif --output "$RUNNER_TEMP/secrets.sarif"

      # Runs even when the scan failed, so findings still reach code scanning.
      # The scanner writes absolute paths; code scanning needs them relative to the repository root.
      - name: Make SARIF paths repository-relative
        id: paths
        if: always()
        run: |
          if [ -f "$RUNNER_TEMP/secrets.sarif" ]; then
            jq --arg root "$GITHUB_WORKSPACE/" \
              '.runs[].results[].locations[].physicalLocation.artifactLocation.uri |= ltrimstr($root)' \
              "$RUNNER_TEMP/secrets.sarif" > "$RUNNER_TEMP/secrets-repo.sarif"
            echo "ready=true" >> "$GITHUB_OUTPUT"
          fi

      - name: Upload SARIF to code scanning
        if: always() && steps.paths.outputs.ready == 'true'
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ runner.temp }}/secrets-repo.sarif
          category: secrets-scan
```

Uploads from `pull_request` events on forks are rejected because the token is read-only. Scan those PRs with the `push` trigger after merge, or run the scan without the upload step.

### Pre-commit hook

Install the tool locally first (see [Install as a global tool](#install-as-a-global-tool)). Save the script below as `.git/hooks/pre-commit` and make it executable with `chmod +x .git/hooks/pre-commit`:

```sh
#!/bin/sh
# Block the commit when the scanner reports findings (1) or fails (2).
dotnet-secrets-scan . --format console
status=$?
if [ "$status" -ne 0 ]; then
  echo "dotnet-secrets-scan exited with $status (1 = secrets found, 2 = scan error). Commit aborted." >&2
  exit 1
fi
```

The hook scans the whole working tree, not only the staged files. Add `--baseline .secrets-baseline.json` once you have a baseline file. Git does not version files in `.git/hooks`; to share the hook with the team, put it in a tracked directory and point `core.hooksPath` at it.

## Architecture

Class library combining regex rule sets (`BuiltInRules`, `CloudProviderRules`) with entropy-based detection, plus baselining, ignore comments, and console/JSON/SARIF/HTML report writers. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the component breakdown, data flow, and known limitations.

## SecretRule

Represents a rule for detecting secrets in code. It defines a pattern to match against and a severity level for the finding.

## SecretFinding

The `SecretFinding` type represents a single detected secret in a source file. It stores the file path, line number, the rule that matched, the secret value, and the severity level. It also provides helper methods for fingerprinting and equality comparison, and can be persisted via the `BaselineFile` helper.

## SecretRuleExtensions

Provides extension methods for `SecretRule` to enable common operations and enhance usability when working with secret detection rules in .NET applications.

Example usage:

## SecretFindingExtensions

Provides extension methods for `SecretFinding` to enable common operations and enhance usability when working with individual secret findings in .NET applications. These extensions allow you to check severity levels, group related findings, filter new secrets, format findings for display, and create modified copies of findings.

Example usage:

```csharp
using DotnetSecretsScan;
using System;
using System.Collections.Generic;

// Assume we have a collection of secret findings from scanning a solution
var findings = new List<SecretFinding>
{
    new SecretFinding
    {
        FilePath = "appsettings.json",
        LineNumber = 42,
        Rule = "AzureStorageAccountKey",
        Secret = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=abc123xyz789==;EndpointSuffix=core.windows.net",
        Severity = "High"
    },
    new SecretFinding
    {
        FilePath = "Program.cs",
        LineNumber = 15,
        Rule = "GitHubPersonalAccessToken",
        Secret = "ghp_abc123def456ghi789jkl012mno345pqr678",
        Severity = "Critical"
    }
};

// Check severity levels
bool hasHighSeverity = findings[0].IsHighSeverity(); // true
bool hasLowSeverity = findings[0].IsLowSeverity(); // false

// Group findings by fingerprint to identify duplicate secrets
var groupedFindings = findings.GroupByFingerprint();

// Filter new findings against a baseline
var baseline = new BaselineFile(); // Assume baseline is loaded
var newFindings = findings.FilterNew(baseline);

// Format findings for display
string displayString = findings[0].ToDisplayString();
// Output: "[High] appsettings.json:42 - AzureStorageAccountKey: ****789=="

// Format findings for machine parsing
string machineString = findings[0].ToMachineString();
// Output: "appsettings.json|42|AzureStorageAccountKey|DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=abc123xyz789==;EndpointSuffix=core.windows.net|High|...fingerprint..."

// Check if finding is in a test file
bool isTestFile = findings[0].IsInTestFile(); // false

// Get file extension
string extension = findings[0].GetFileExtension(); // ".json"

// Create modified copies of findings
var redactedFinding = findings[0].WithRedactedSecret();
var highSeverityFinding = findings[0].WithSeverity("Critical");
var customSecretFinding = findings[0].WithSecret("modified-secret-value");

// Check if finding matches a specific rule
bool matchesAzureRule = findings[0].MatchesRule("AzureStorageAccountKey"); // true
```

## SecretFindingValidationJsonExtensions

The `SecretFindingValidationJsonExtensions` class provides JSON serialization and deserialization extensions for secret finding validation results. It allows you to convert validation problems to and from JSON strings, and also supports serialization and deserialization of boolean validation results. Here's an example of how to use it:

## ScanResult

`ScanResult` aggregates the outcome of a secret scan. It contains the list of `SecretFinding` objects, counts of scanned files and lines, and the timestamp of the scan. The type is intended to be passed to the `ReportWriter` helpers to produce console, JSON, or SARIF output.

```csharp
using DotnetSecretsScan;
using System;
using System.Collections.Generic;

// Assume we have performed a scan and collected findings
var findings = new List<SecretFinding>
{
    new SecretFinding
    {
        FilePath = "appsettings.json",
        LineNumber = 10,
        Rule = "AzureStorageAccountKey",
        Secret = "AccountKey=abc123...",
        Severity = "High"
    }
};

var result = new ScanResult
{
    Findings = findings,
    TotalFilesScanned = 42,
    TotalLinesScanned = 1234,
    ScanTimestamp = DateTimeOffset.UtcNow
};

// Write a colour‑coded console report
ReportWriter.WriteConsole(result, verbose: true);

// Serialize to JSON
string json = ReportWriter.ToJson(result);

// Convert to SARIF for CI integration
string sarif = ReportWriter.ToSarif(result);
```

