using System;
using System.Net;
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
        public static string GetSignedRequestUri(string absoluteUri, HmacSignatureVersion signatureVersion) => signatureVersion switch
        {
            HmacSignatureVersion.V1 => WebUtility.UrlEncode(absoluteUri.ToLower()),
            HmacSignatureVersion.V2 => WebUtility.UrlEncode(absoluteUri.ToLowerInvariant()),
            _ => throw new NotSupportedException($"Signature version {signatureVersion} is not supported."),
        };

        /// <summary>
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
