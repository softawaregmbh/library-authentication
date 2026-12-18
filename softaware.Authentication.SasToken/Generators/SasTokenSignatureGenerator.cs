using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Primitives;
using softaware.Authentication.SasToken.KeyProvider;
using softaware.Authentication.SasToken.Models;

namespace softaware.Authentication.SasToken.Generators
{
    public class SasTokenSignatureGenerator(IKeyProvider keyProvider)
    {
        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        public Task<string> GenerateAsync(
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType,
            IDictionary<string, StringValues> queryParameters,
            CancellationToken cancellationToken)
            => GenerateAsync(endpoint, startTime, endTime, queryParameterHandlingType, queryParameters, SasTokenVersion.Version1, cancellationToken);

        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        public async Task<string> GenerateAsync(
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType,
            IDictionary<string, StringValues> queryParameters,
            int sasTokenVersion,
            CancellationToken cancellationToken)
        {
            var stringToSign = sasTokenVersion switch
            {
                SasTokenVersion.Version1 => CreateVersion1StringToSign(endpoint, startTime, endTime, queryParameterHandlingType, queryParameters),
                SasTokenVersion.Version2 => CreateVersion2StringToSign(endpoint, startTime, endTime, queryParameterHandlingType, queryParameters),
                _ => throw new NotSupportedException($"SAS token version {sasTokenVersion} is not supported."),
            };

            var key = await keyProvider.GetKeyAsync(cancellationToken);
            using var hmacsha256 = new HMACSHA256(Encoding.UTF8.GetBytes(key));
            var hash = hmacsha256.ComputeHash(Encoding.UTF8.GetBytes(stringToSign));
            return Convert.ToBase64String(hash);
        }

        private static string CreateVersion1StringToSign(
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType,
            IDictionary<string, StringValues> queryParameters)
        {
            var stringToSign =
                $"rn{startTime.ToString("s", CultureInfo.InvariantCulture)}" +
                $"/n{endTime.ToString("s", CultureInfo.InvariantCulture)}" +
                $"/{queryParameterHandlingType}" +
                $"/{SasTokenVersion.Version1}" +
                $"/{endpoint}";

            if (queryParameters != null)
            {
                stringToSign += $"/{string.Join("/", queryParameters.Select(q => $"{q.Key}={q.Value}"))}/n";
            }

            return stringToSign;
        }

        /// <remarks>
        /// One line per value. Every value is percent-encoded, so it cannot contain a line feed, '=' or ','.
        /// The query parameters are sorted by key (ordinal), so their order in the URL does not matter.
        /// </remarks>
        private static string CreateVersion2StringToSign(
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType,
            IDictionary<string, StringValues> queryParameters)
        {
            var lines = new List<string>
            {
                $"sv={SasTokenVersion.Version2}",
                $"st={startTime.ToString("s", CultureInfo.InvariantCulture)}",
                $"se={endTime.ToString("s", CultureInfo.InvariantCulture)}",
                $"sq={queryParameterHandlingType}",
                $"path={Escape(endpoint)}",
            };

            if (queryParameters != null)
            {
                lines.AddRange(queryParameters
                    .OrderBy(q => q.Key, StringComparer.Ordinal)
                    .Select(q => $"{Escape(q.Key)}={string.Join(",", q.Value.Select(v => Escape(v ?? string.Empty)))}"));
            }

            return string.Join("\n", lines);
        }

        private static string Escape(string value) => Uri.EscapeDataString(value);
    }
}
