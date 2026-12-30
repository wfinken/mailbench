using System.Runtime.InteropServices;
using Windows.Security.Credentials;

namespace Mailbench;

/// <summary>SMTP passwords in Windows Credential Manager, one per server and user name.</summary>
internal static class Credentials
{
    private const int NotFound = unchecked((int)0x80070490);
    private static string Resource(Inputs inputs) => "Mailbench SMTP " + inputs.Host.Trim();

    public static void Save(Inputs inputs) => new PasswordVault().Add(new PasswordCredential(Resource(inputs), inputs.Username.Trim(), inputs.Password));
    public static string? Load(Inputs inputs) => Find(inputs)?.Password;
    public static void Remove(Inputs inputs)
    {
        if (Find(inputs) is { } credential) new PasswordVault().Remove(credential);
    }
    private static PasswordCredential? Find(Inputs inputs)
    {
        try { return new PasswordVault().Retrieve(Resource(inputs), inputs.Username.Trim()); }
        catch (COMException e) when (e.HResult == NotFound) { return null; }
    }
}
