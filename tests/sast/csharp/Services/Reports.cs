using System.Data.SqlClient;
using System.Diagnostics;

namespace Shop.Services;

public class Reports
{
    private const string Table = "reports";
    private readonly SqlConnection _connection;
    private readonly ISqlDialect _dialect;

    public void Archive(string region, int year)
    {
        // ruleid: csharp-sql-injection
        var cmd = new SqlCommand("DELETE FROM reports WHERE region = '" + region + "'", _connection);
        // ok: csharp-sql-injection
        var byYear = new SqlCommand("DELETE FROM reports WHERE year = " + year, _connection);
        // ok: csharp-sql-injection
        var constant = new SqlCommand("SELECT COUNT(*) FROM " + Table, _connection);
        var quoted = _dialect.QuoteForTableName(region);
        // ok: csharp-sql-injection
        var byTable = new SqlCommand($"SELECT COUNT(*) FROM {quoted}", _connection);
        // ok: csharp-sql-injection
        var inline = new SqlCommand($"SELECT COUNT(*) FROM {_dialect.QuoteForTableName(region)}", _connection);
        // ruleid: csharp-command-injection
        Process.Start("/bin/sh", "-c \"tar czf /backups/" + region + ".tgz /data\"");
        // ruleid: csharp-command-injection
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c del {region}.tmp"));
        // ok: csharp-command-injection
        Process.Start("/bin/sh", "-c \"tar czf /backups/all.tgz /data\"");
        // ok: csharp-command-injection
        Process.Start("tar", "czf /backups/" + region + ".tgz /data");
    }
}
