using Microsoft.Extensions.Primitives;

namespace softaware.Authentication.SasToken.Validators;

/// <summary>
/// The result of validating a SAS token.
/// </summary>
public sealed class SasTokenValidationResult
{
    private static readonly IReadOnlyDictionary<string, StringValues> NoParameters = new Dictionary<string, StringValues>();

    public static SasTokenValidationResult Invalid { get; } = new(false, NoParameters);

    internal SasTokenValidationResult(bool isValid, IReadOnlyDictionary<string, StringValues> signedQueryParameters)
    {
        this.IsValid = isValid;
        this.SignedQueryParameters = signedQueryParameters;
    }

    public bool IsValid { get; }

    /// <summary>
    /// The query parameters that are covered by the signature (without the SAS parameters such as "sig").
    /// Only these values are protected against changes; use only them for authorization decisions.
    /// Empty if the token is invalid.
    /// </summary>
    public IReadOnlyDictionary<string, StringValues> SignedQueryParameters { get; }
}
