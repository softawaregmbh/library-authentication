using System;
using System.Net;
using System.Text.RegularExpressions;
using softaware.Authentication.Hmac.Client;

namespace softaware.Authentication.Hmac
{
    /// <summary>
    /// Builds the data that is signed with HMAC. Shared by the client and the server so both sides sign the same bytes.
    /// </summary>
    public static class HmacSignatureData
    {
        /// <summary>
        /// The value of the first header field that marks a signature version 2 header.
        /// </summary>
        public const string Version2HeaderPrefix = "V2";

        /// <summary>
        /// Returns the request URI in the form it is signed.
        /// </summary>
        /// <remarks>
        /// Version 1 lowercases the whole URI (kept for compatibility). Version 2 lowercases only the case-insensitive
        /// scheme and host, keeps path and query as they are (so "?file=Secret" and "?file=secret" sign differently),
        /// and writes the hex digits of percent-escapes in upper case so "%2f" and "%2F" sign the same.
        /// </remarks>
        public static string GetSignedRequestUri(string absoluteUri, HmacSignatureVersion signatureVersion) => signatureVersion switch
        {
            HmacSignatureVersion.V1 => WebUtility.UrlEncode(absoluteUri.ToLower()),
            HmacSignatureVersion.V2 => WebUtility.UrlEncode(NormalizeVersion2Uri(absoluteUri)),
            _ => throw new NotSupportedException($"Signature version {signatureVersion} is not supported."),
        };

        private static string NormalizeVersion2Uri(string absoluteUri)
        {
            var schemeEnd = absoluteUri.IndexOf("://", StringComparison.Ordinal);
            var authorityEnd = schemeEnd < 0 ? 0 : absoluteUri.IndexOfAny(new[] { '/', '?', '#' }, schemeEnd + 3);
            if (authorityEnd < 0)
            {
                authorityEnd = absoluteUri.Length;
            }

            var schemeAndAuthority = absoluteUri.Substring(0, authorityEnd).ToLowerInvariant();
            var pathAndQuery = PercentEscape.Replace(absoluteUri.Substring(authorityEnd), m => m.Value.ToUpperInvariant());

            return schemeAndAuthority + pathAndQuery;
        }

        private static readonly Regex PercentEscape = new("%[0-9a-fA-F]{2}", RegexOptions.CultureInvariant);

        /// Returns the string that is signed with HMAC.
        /// </summary>
        /// <remarks>
        /// Version 2 joins all values with a line feed. None of the values can contain a line feed
        /// (header values, an HTTP method token, a URL-encoded URI, digits and base64), so every request
        /// has exactly one representation.
        /// </remarks>
        public static string Create(
            HmacSignatureVersion signatureVersion,
            HmacHashingMethod hmacHashingMethod,
            RequestBodyHashingMethod requestBodyHashingMethod,
            string appId,
            string requestHttpMethod,
            string signedRequestUri,
            string requestTimeStamp,
            string nonce,
            string requestContentBase64String) => signatureVersion switch
            {
                HmacSignatureVersion.V1 => $"{appId}{requestHttpMethod}{signedRequestUri}{requestTimeStamp}{nonce}{requestContentBase64String}",
                HmacSignatureVersion.V2 => string.Join(
                    "\n",
                    Version2HeaderPrefix,
                    hmacHashingMethod.ToString(),
                    requestBodyHashingMethod.ToString(),
                    appId,
                    requestHttpMethod,
                    signedRequestUri,
                    requestTimeStamp,
                    nonce,
                    requestContentBase64String),
                _ => throw new NotSupportedException($"Signature version {signatureVersion} is not supported."),
            };
    }
}
