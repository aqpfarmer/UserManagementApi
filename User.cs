namespace UserManagementApi
{
    using System.Collections.Concurrent;
    using System.Security.Cryptography;
    using System;

    public record User(string Username, string PasswordHash, string Email)
    {
        public static string HashPassword(string password)
        {
            using var deriveBytes = new Rfc2898DeriveBytes(password, 16, 10000, HashAlgorithmName.SHA256);
            var salt = deriveBytes.Salt;
            var hash = deriveBytes.GetBytes(32);
            return $"{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
        }
    }

    public static class UserStore {
        public static ConcurrentDictionary<string, User> Users = new();
    }
}
