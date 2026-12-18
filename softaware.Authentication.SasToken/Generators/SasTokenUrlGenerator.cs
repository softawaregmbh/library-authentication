using System.Collections.Immutable;
using System.Globalization;
using System.Web;
using Microsoft.Extensions.Primitives;
using softaware.Authentication.SasToken.Models;

namespace softaware.Authentication.SasToken.Generators
{
    public class SasTokenUrlGenerator(SasTokenSignatureGenerator sasTokenSignatureGenerator)
    {
        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        public Task<string> GenerateSasTokenQueryStringAsync(
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType = QueryParameterHandlingType.DenyAdditionalQueryParameters,
            CancellationToken cancellationToken = default) => GenerateSasTokenQueryStringAsync(
                endpoint,
                ImmutableDictionary<string, StringValues>.Empty,
                startTime,
                endTime,
                queryParameterHandlingType,
                appendQueryParameters: false,
                cancellationToken);

        /// <param name="queryParameters">Additional query parameters. There is no need for the caller to URL encode the parameters. This is done here for you.</param>
        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        /// <param name="appendQueryParameters"><see langword="true"/>, if the provided query parameters should be appended to the query string.</param>
        public async Task<string> GenerateSasTokenQueryStringAsync(
            string endpoint,
            IDictionary<string, StringValues> queryParameters,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType = QueryParameterHandlingType.DenyAdditionalQueryParameters,
            bool appendQueryParameters = true,
            CancellationToken cancellationToken = default)
        {
            var signature = await sasTokenSignatureGenerator.GenerateAsync(endpoint, startTime, endTime, queryParameterHandlingType, queryParameters, SasTokenVersion.Version2, cancellationToken);

            var sasQueryString =
                $"?sv={SasTokenVersion.Version2}&" +
                $"st={startTime.ToString("s", CultureInfo.InvariantCulture)}&" +
                $"se={endTime.ToString("s", CultureInfo.InvariantCulture)}&" +
                $"sq={QueryParameterHandlingTypeExtensions.GetQueryParameterValue(queryParameterHandlingType)}&";

            if (queryParameterHandlingType == QueryParameterHandlingType.AllowAdditionalQueryParameters)
            {
                // The known query parameters are only needed if we allow additional query parameters to be appended so that we know
                // which query parameters need to be considered when calculating the signature.
                // Each key is encoded before joining and the list is encoded again, so keys may contain ',' (decoded per element by the validator for version 2).
                sasQueryString += $"sp={HttpUtility.UrlEncode(string.Join(",", queryParameters.Keys.Select(HttpUtility.UrlEncode)))}&";
            }

            sasQueryString += $"sig={HttpUtility.UrlEncode(signature)}";

            if (appendQueryParameters && queryParameters.Any())
            {
                // Every value is written as its own occurrence of the key, so multi-value parameters keep the values that were signed.
                var queryParametersString = string.Join("&", queryParameters.SelectMany(q =>
                    (q.Value.Count == 0 ? new StringValues(string.Empty) : q.Value)
                        .Select(v => $"{HttpUtility.UrlEncode(q.Key)}={HttpUtility.UrlEncode(v ?? string.Empty)}")));
                sasQueryString += $"&{queryParametersString}";
            }

            return sasQueryString;
        }

        /// <param name="baseUrl">The base url <strong>without</strong> trailing "/".</param>
        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        public Task<Uri> GenerateSasTokenUriAsync(
            string baseUrl,
            string endpoint,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType = QueryParameterHandlingType.DenyAdditionalQueryParameters,
            CancellationToken cancellationToken = default) => GenerateSasTokenUriAsync(
                baseUrl,
                endpoint,
                ImmutableDictionary<string, StringValues>.Empty,
                startTime,
                endTime,
                queryParameterHandlingType,
                appendQueryParameters: false,
                cancellationToken);

        /// <param name="baseUrl">The base url <strong>without</strong> trailing "/".</param>
        /// <param name="endpoint">The endpoint of the URI starting with a leading "/".</param>
        /// <param name="queryParameters">Additional query parameters. There is no need for the caller to URL encode the parameters. This is done here for you.</param>
        /// <param name="appendQueryParameters"><see langword="true"/>, if the provided query parameters should be appended to the query string.</param>
        public async Task<Uri> GenerateSasTokenUriAsync(
            string baseUrl,
            string endpoint,
            IDictionary<string, StringValues> queryParameters,
            DateTime startTime,
            DateTime endTime,
            QueryParameterHandlingType queryParameterHandlingType = QueryParameterHandlingType.DenyAdditionalQueryParameters,
            bool appendQueryParameters = true,
            CancellationToken cancellationToken = default) =>
            new($"{baseUrl}{endpoint}{await GenerateSasTokenQueryStringAsync(endpoint, queryParameters, startTime, endTime, queryParameterHandlingType, appendQueryParameters, cancellationToken)}");
    }
}
