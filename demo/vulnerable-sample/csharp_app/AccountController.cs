// Intentionally vulnerable ASP.NET controller used to test the scanner. Do not run.
using System.Data.SqlClient;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Mvc;

public class AccountController : Controller
{
    private const string ConnectionString = "Server=db;Database=app;User Id=sa;Password=P@ssw0rd2024!;";

    public IActionResult Find(string username)
    {
        using (var conn = new SqlConnection(ConnectionString))
        {
            conn.Open();
            // SQL injection
            var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = '" + username + "'", conn);
            var reader = cmd.ExecuteReader();
        }
        return View();
    }

    public byte[] Hash(byte[] data)
    {
        // Weak hashing algorithm
        using (var sha1 = SHA1.Create())
        {
            return sha1.ComputeHash(data);
        }
    }
}
