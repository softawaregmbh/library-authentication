using System.Web;
using Microsoft.Extensions.Primitives;
using softaware.Authentication.SasToken.Generators;
using softaware.Authentication.SasToken.Models;

namespace softaware.Authentication.SasToken.Validators;

public class SasTokenSignatureValidator(SasTokenSignatureGenerator sasTokenSignatureGenerator)
{
    private static readonly HashSet<string> sasQueryParameters = ["sv", "st", "se", "sq", "sp", "sig"];

    public async Task<bool> ValidateAsync(
        string requestPath,
        IEnumerable<KeyValuePair<string, StringValues>> queryParameters,
        CancellationToken cancellationToken)
        => (await this.ValidateWithResultAsync(requestPath, queryParameters, cancellationToken)).IsValid;

    /// <summary>
    /// Validates the SAS token and returns the query parameters that are covered by the signature.
    /// </summary>
    public async Task<SasTokenValidationResult> ValidateWithResultAsync(
        string requestPath,
        IEnumerable<KeyValuePair<string, StringValues>> queryParameters,
        CancellationToken cancellationToken)
    {
        var queryParameterValuesByKey = queryParameters.ToDictionary(p => p.Key, p => p.Value);

        if (!queryParameterValuesByKey.TryGetValue("sv", out var sasTokenVersionQueryValue) ||
            !int.TryParse(sasTokenVersionQueryValue, out var sasTokenVersion) ||
            (sasTokenVersion != SasTokenVersion.Version1 && sasTokenVersion != SasTokenVersion.Version2))
        {
            return SasTokenValidationResult.Invalid;
        }

        if (!queryParameterValuesByKey.TryGetValue("st", out var startDateQueryValue) ||
            !DateTime.TryParse(startDateQueryValue, out var startDate) ||
            DateTime.UtcNow < startDate)
        {
            return SasTokenValidationResult.Invalid;
        }

        if (!queryParameterValuesByKey.TryGetValue("se", out var endDateQueryValue) ||
            !DateTime.TryParse(endDateQueryValue, out var endDate) ||
            DateTime.UtcNow > endDate)
        {
            return SasTokenValidationResult.Invalid;
        }

        if (!queryParameterValuesByKey.TryGetValue("sq", out var typeQueryValue))
        {
            return SasTokenValidationResult.Invalid;
        }

        if (!QueryParameterHandlingTypeExtensions.TryGetQueryParameterHandlingType(typeQueryValue.ToString(), out var queryParameterHandlingType))
        {
            return SasTokenValidationResult.Invalid;
        }

        HashSet<string> knownParameterKeys = new();
        if (queryParameterValuesByKey.TryGetValue("sp", out var spQueryValue))
        {
            var keys = spQueryValue.ToString().Split(',');

            // Version 2 encodes every key before joining them, so keys may contain ','. Version 1 lists the keys as they are.
            knownParameterKeys = sasTokenVersion == SasTokenVersion.Version2
                ? [.. keys.Select(k => HttpUtility.UrlDecode(k) ?? k)]
                : [.. keys];
        }

        if (!queryParameterValuesByKey.TryGetValue("sig", out var requestHash) ||
            !TryFromBase64String(requestHash.ToString().Replace(" ", "+"), out var requestHashBytes))
        {
            return SasTokenValidationResult.Invalid;
        }

        var parametersToSign = GetAdditionalQueryParametersDependingOnType(queryParameterValuesByKey, queryParameterHandlingType, knownParameterKeys);

        var generatedHash = await sasTokenSignatureGenerator.GenerateAsync(
            requestPath,
            startDate,
            endDate,
            queryParameterHandlingType,
            parametersToSign,
            sasTokenVersion,
            cancellationToken);

        if (!FixedTimeEquals(requestHashBytes, Convert.FromBase64String(generatedHash)))
        {
            return SasTokenValidationResult.Invalid;
        }

        // SAS metadata (e.g. "sv" listed in "sp") can be part of the signed data, but it is not a parameter of the request.
        var signedQueryParameters = parametersToSign
            .Where(p => !sasQueryParameters.Contains(p.Key))
            .ToDictionary(p => p.Key, p => p.Value);

        return new SasTokenValidationResult(true, signedQueryParameters);
    }

    private static Dictionary<string, StringValues> GetAdditionalQueryParametersDependingOnType(
        Dictionary<string, StringValues> queryParameterValuesByKey,
        QueryParameterHandlingType queryParameterHandlingType,
        ISet<string> knownParameterKeys)
    {
        return queryParameterHandlingType switch
        {
            // In Allow case we only consider the known query parameters when calculating the signature.
            QueryParameterHandlingType.AllowAdditionalQueryParameters => GetKnownQueryParameters(queryParameterValuesByKey, knownParameterKeys),

            // In Deny case, we need to get all query parameters when calculating the signature to ensure that no additional parameters are present.
            QueryParameterHandlingType.DenyAdditionalQueryParameters => GetAllQueryParameters(queryParameterValuesByKey),

            _ => throw new NotSupportedException($"{nameof(queryParameterHandlingType)} {queryParameterHandlingType} is not supported."),
        };
    }

    private static Dictionary<string, StringValues> GetAllQueryParameters(
        Dictionary<string, StringValues> queryParameterValuesByKey
    ) =>
        queryParameterValuesByKey
            .Where(s => !sasQueryParameters.Contains(s.Key))
            .ToDictionary(q => q.Key, q => q.Value);

    private static Dictionary<string, StringValues> GetKnownQueryParameters(
        Dictionary<string, StringValues> queryParameterValuesByKey,
        ISet<string> knownParameterKeys
    ) =>
        queryParameterValuesByKey
            .Where(s => knownParameterKeys.Contains(s.Key))
            .ToDictionary(q => q.Key, q => q.Value);

    private static bool TryFromBase64String(string value, out byte[] bytes)
    {
        try
        {
            bytes = Convert.FromBase64String(value);
            return true;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }

    /// <summary>
    /// Compares in time that depends only on the length, so the comparison does not reveal how many leading bytes match.
    /// (CryptographicOperations.FixedTimeEquals is not available for netstandard2.0.)
    /// </summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining | System.Runtime.CompilerServices.MethodImplOptions.NoOptimization)]
    private static bool FixedTimeEquals(byte[] left, byte[] right)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        var difference = 0;
        for (var i = 0; i < left.Length; i++)
        {
            difference |= left[i] ^ right[i];
        }

        return difference == 0;
    }
}
