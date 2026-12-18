namespace softaware.Authentication.Hmac.Client
{
    /// <summary>
    /// Defines how the data that is signed with HMAC is built.
    /// </summary>
    public enum HmacSignatureVersion
    {
        /// <summary>
        /// Original format: the request values are concatenated without delimiters.
        /// Supported for compatibility with existing clients and servers.
        /// </summary>
        V1,

        /// <summary>
        /// Delimited format that also signs the hashing algorithms, so the signed values cannot be shifted between fields.
        /// Requires a server that supports signature version 2 (softaware.Authentication.Hmac.AspNetCore 5.2.0 or later).
        /// </summary>
        V2,
    }
}
