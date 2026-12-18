namespace softaware.Authentication.SasToken.Models
{
    public static class SasTokenVersion
    {
        /// <summary>
        /// Original format. The signed values are joined without escaping, so different requests can share a signature.
        /// Still accepted by the validator so that tokens issued by earlier versions keep working.
        /// </summary>
        public const int Version1 = 1;

        /// <summary>
        /// Every signed value is escaped and the query parameters are sorted, so every token signs exactly one request.
        /// Used by <see cref="Generators.SasTokenUrlGenerator"/> for new tokens.
        /// </summary>
        public const int Version2 = 2;
    }
}
