using System;
using System.Collections.Generic;
using System.Linq;

namespace DotnetSecretsScan;

/// <summary>
/// Builds the rule list a scan runs with, from the shipped rules and an optional <see cref="RuleConfiguration"/>.
/// </summary>
/// <remarks>
/// <para>
/// The configuration must already have passed <see cref="RuleConfigurationValidator"/>; this type does not report
/// problems, so an invalid custom rule makes the construction of its <see cref="SecretRule"/> throw.
/// </para>
/// <para>
/// Order of application: built-in and cloud provider rules, then custom rules, then the enabled-id filter (only when
/// it is non-empty), then removal of the disabled ids.
/// </para>
/// </remarks>
public static class EffectiveRuleSet
{
    /// <summary>
    /// Builds the effective rule list.
    /// </summary>
    /// <param name="configuration">The configuration to apply. <see langword="null"/> returns the shipped rules unchanged.</param>
    /// <returns>The rules to run, in the order built-in, cloud provider, then custom.</returns>
    /// <exception cref="ArgumentException">A custom rule has an invalid pattern, severity, or empty id or name.</exception>
    public static IReadOnlyList<SecretRule> Build(RuleConfiguration? configuration)
    {
        var rules = BuiltInRules.All.Concat(CloudProviderRules.All);

        if (configuration is null)
        {
            return rules.ToList();
        }

        var customRules = (configuration.CustomRules ?? Array.Empty<RuleDefinition>())
            .Select(ToSecretRule);
        var effective = rules.Concat(customRules);

        var enabledIds = configuration.EnabledRuleIds ?? Array.Empty<string>();
        if (enabledIds.Count > 0)
        {
            var enabledSet = new HashSet<string>(enabledIds, StringComparer.Ordinal);
            effective = effective.Where(rule => enabledSet.Contains(rule.Id));
        }

        var disabledSet = new HashSet<string>(
            configuration.DisabledRuleIds ?? Array.Empty<string>(),
            StringComparer.Ordinal);

        return effective.Where(rule => !disabledSet.Contains(rule.Id)).ToList();
    }

    private static SecretRule ToSecretRule(RuleDefinition definition) =>
        new(
            definition.Id!,
            definition.Name!,
            definition.Pattern!,
            definition.Description!,
            Enum.Parse<SecretSeverity>(definition.Severity!, ignoreCase: true));
}
