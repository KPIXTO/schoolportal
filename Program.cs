using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
var port = Environment.GetEnvironmentVariable("PORT");           // set by hosts like Render
if (port != null) builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
var app = builder.Build();

var cap = JsonSerializer.Deserialize<Cap>(
    File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "capabilities.json")),
    new JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
Db.Init();
const string Sem = "2026/2027-1";

static Sess S(HttpContext c) => (Sess)c.Items["s"]!;
static string Ip(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "";
static IEnumerable<string> Services(Cap cap, string role) =>
    cap.Services.Where(kv => kv.Value.Roles.Contains(role)).Select(kv => kv.Key);
void SetCookie(HttpContext c, string raw) => c.Response.Cookies.Append("sid", raw,
    new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/",
                        Secure = !app.Environment.IsDevelopment() });

app.UseDefaultFiles();
app.UseStaticFiles();

// ================= THE SECURITY CONTROL (runs on every /api call) =================
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "/";
    var m = ctx.Request.Method;
    if (!path.StartsWith("/api")) { await next(); return; }

    // CSRF: state-changing calls must carry a header a cross-site form cannot set.
    if (m != "GET" && ctx.Request.Headers["X-Requested-With"] != "fetch")
    { ctx.Response.StatusCode = 403; return; }

    if (path == "/api/auth/login" && m == "POST") { await next(); return; }

    // 1. Server-side session must be live (not revoked, expired, idle, or on another device)
    var s = Db.Get(ctx.Request.Cookies["sid"], Db.Ua(ctx));
    if (s == null)
    { ctx.Response.StatusCode = 401; await ctx.Response.WriteAsJsonAsync(new { error = "session_invalid" }); return; }

    // 2. Deny by default: request must be inside the ONE service this session is locked to
    var ok = cap.AlwaysAllowed.Any(r => r.Hit(m, path))
        || (s.Service == null
            ? cap.PendingAllowed.Any(r => r.Hit(m, path))
            : cap.Services.TryGetValue(s.Service, out var sv)
              && sv.Roles.Contains(s.Role) && sv.Endpoints.Any(r => r.Hit(m, path)));

    if (!ok)
    {
        var killed = Db.Deny(s, Ip(ctx), m, path);    // 3 denials in one session = session revoked
        ctx.Response.StatusCode = 403;
        await ctx.Response.WriteAsJsonAsync(new { error = killed ? "session_revoked" : "outside_service_scope" });
        return;
    }
    string[] quiet = { "/api/admin", "/api/session", "/api/services", "/api/auth" };
    if (!quiet.Any(q => path.StartsWith(q))) Db.Audit(s.UserId, s.Service, "request", $"{m} {path}", Ip(ctx));
    ctx.Items["s"] = s;
    await next();
});

// ================= Auth + session endpoints =================
app.MapPost("/api/auth/login", (Login req, HttpContext c) =>
{
    var u = Db.Q("SELECT *, (LockUntil > datetime('now')) AS Locked FROM Users WHERE Username=@p0", req.Username).FirstOrDefault();
    if (u != null && Convert.ToInt64(u["Locked"] ?? 0L) == 1)
        return Results.Json(new { error = "Too many attempts. Try again in 5 minutes." }, statusCode: 429);
    if (u == null || !BCrypt.Net.BCrypt.Verify(req.Password, (string)u["PasswordHash"]!))
    {
        if (u != null) Db.X("UPDATE Users SET Failed=Failed+1, LockUntil=CASE WHEN Failed+1>=5 THEN datetime('now','+5 minutes') ELSE LockUntil END WHERE Id=@p0", u["Id"]);
        Db.Audit(null, null, "login_fail", req.Username, Ip(c));
        return Results.Json(new { error = "Invalid username or password" }, statusCode: 401);
    }
    Db.X("UPDATE Users SET Failed=0, LockUntil=NULL WHERE Id=@p0", u["Id"]);
    var uid = (long)u["Id"]!; var role = (string)u["Role"]!;
    SetCookie(c, Db.NewSession(uid, role, null, Db.Ua(c)));   // pending: no service chosen yet
    Db.Audit(uid, null, "login_ok", null, Ip(c));
    return Results.Ok(new { services = Services(cap, role) });
});

app.MapGet("/api/services", (HttpContext c) => Services(cap, S(c).Role));

app.MapPost("/api/session/select", (Pick req, HttpContext c) =>
{
    var s = S(c);
    if (s.Service != null) return Results.Json(new { error = "already_locked" }, statusCode: 409);
    if (!cap.Services.TryGetValue(req.Service ?? "", out var sv) || !sv.Roles.Contains(s.Role))
        return Results.Json(new { error = "not_permitted" }, statusCode: 403);
    SetCookie(c, Db.NewSession(s.UserId, s.Role, req.Service, Db.Ua(c)));   // fresh session id, locked
    Db.Audit(s.UserId, req.Service, "service_selected", null, Ip(c));
    return Results.Ok(new { service = req.Service });
});

app.MapGet("/api/session/me", (HttpContext c) =>
{
    var s = S(c);
    var n = Db.Q("SELECT FullName FROM Users WHERE Id=@p0", s.UserId).First()["FullName"];
    return Results.Ok(new { name = n, s.Role, s.Service });
});

app.MapPost("/api/auth/logout", (HttpContext c) =>
{
    var s = S(c);
    Db.X("UPDATE Sessions SET Revoked=1 WHERE SessionHash=@p0", s.Hash);
    Db.Audit(s.UserId, s.Service, "logout", null, Ip(c));
    c.Response.Cookies.Delete("sid");
    return Results.Ok();
});

// ================= Service: dashboard (admin only) =================
app.MapGet("/api/admin/overview", () => Db.Q(@"SELECT
    (SELECT COUNT(*) FROM Users WHERE Role='student') AS Students,
    (SELECT COALESCE(SUM(Amount),0) FROM Invoices WHERE Status='Paid') AS Collected,
    (SELECT COALESCE(SUM(Amount),0) FROM Invoices WHERE Status='Unpaid') AS Outstanding,
    (SELECT COUNT(*) FROM Registrations) AS Registrations,
    (SELECT COUNT(*) FROM Exeat WHERE Status='Pending') AS PendingExeat"));
app.MapGet("/api/admin/students", () => Db.Q(@"SELECT u.Matric, u.FullName, u.Username,
    (SELECT COUNT(*) FROM Registrations g WHERE g.UserId=u.Id) AS Courses,
    (SELECT COALESCE(SUM(Amount),0) FROM Invoices i WHERE i.UserId=u.Id AND i.Status='Unpaid') AS Owing
    FROM Users u WHERE u.Role='student' ORDER BY u.Id"));
app.MapGet("/api/admin/exeat", () => Db.Q(@"SELECT e.Id, u.FullName AS Student, e.Reason, e.Destination, e.Depart, e.Back, e.Status
    FROM Exeat e JOIN Users u ON u.Id=e.UserId ORDER BY (e.Status='Pending') DESC, e.Id DESC"));
app.MapPost("/api/admin/exeat/{id:int}/{action}", (int id, string action, HttpContext c) =>
{
    if (action != "approve" && action != "reject") return Results.NotFound();
    var n = Db.X("UPDATE Exeat SET Status=@p1 WHERE Id=@p0 AND Status='Pending'", id, action == "approve" ? "Approved" : "Rejected");
    if (n == 0) return Results.NotFound();
    Db.Audit(S(c).UserId, S(c).Service, "exeat_" + action, $"exeat #{id}", Ip(c));
    return Results.Ok();
});

// ================= Service: audit (admin only) =================
app.MapGet("/api/admin/summary", () => Db.Q(@"SELECT
    (SELECT COUNT(*) FROM Audit WHERE Event='login_ok') AS Logins,
    (SELECT COUNT(*) FROM Audit WHERE Event='login_fail') AS FailedLogins,
    (SELECT COUNT(*) FROM Audit WHERE Event LIKE 'deny%') AS Blocked,
    (SELECT COUNT(*) FROM Audit WHERE Event='deny_session_revoked') AS Revoked,
    (SELECT COUNT(*) FROM Sessions WHERE Revoked=0 AND ExpiresAt>datetime('now')) AS ActiveSessions"));
app.MapGet("/api/admin/audit", () => Db.Q(@"SELECT a.At, COALESCE(u.Username,'-') AS User, COALESCE(a.Service,'-') AS Service,
    a.Event, COALESCE(a.Detail,'') AS Detail, COALESCE(a.Ip,'') AS Ip
    FROM Audit a LEFT JOIN Users u ON u.Id=a.UserId ORDER BY a.Id DESC LIMIT 200"));

// ================= Service: fees =================
app.MapGet("/api/fees/invoices", (HttpContext c) =>
    Db.Q("SELECT Id,Description,Amount,DueDate,Status FROM Invoices WHERE UserId=@p0", S(c).UserId));
app.MapGet("/api/fees/history", (HttpContext c) =>
    Db.Q("SELECT Description,Amount,PaidAt,Ref FROM Invoices WHERE UserId=@p0 AND Status='Paid'", S(c).UserId));
app.MapPost("/api/fees/pay/{id:int}", (int id, HttpContext c) =>
{   // ownership check inside the endpoint: another student's invoice id simply "does not exist"
    var n = Db.X("UPDATE Invoices SET Status='Paid', PaidAt=datetime('now'), Ref=@p2 WHERE Id=@p0 AND UserId=@p1 AND Status='Unpaid'",
                 id, S(c).UserId, "REF-" + Guid.NewGuid().ToString("N")[..10].ToUpper());
    return n == 0 ? Results.NotFound() : Results.Ok();
});

// ================= Service: results =================
app.MapGet("/api/results/transcript", (HttpContext c) =>
    Db.Q("SELECT c.Code,c.Title,r.Semester,r.Score,CASE WHEN r.Score>=70 THEN 'A' WHEN r.Score>=60 THEN 'B' WHEN r.Score>=50 THEN 'C' ELSE 'D' END AS Grade FROM Results r JOIN Courses c ON c.Id=r.CourseId WHERE r.UserId=@p0", S(c).UserId));

// ================= Service: courses =================
app.MapGet("/api/courses/available", (HttpContext c) =>
    Db.Q("SELECT Id,Code,Title,Units FROM Courses WHERE Id NOT IN (SELECT CourseId FROM Registrations WHERE UserId=@p0 AND Semester=@p1)", S(c).UserId, Sem));
app.MapGet("/api/courses/registered", (HttpContext c) =>
    Db.Q("SELECT c.Id,c.Code,c.Title,c.Units FROM Registrations g JOIN Courses c ON c.Id=g.CourseId WHERE g.UserId=@p0 AND g.Semester=@p1", S(c).UserId, Sem));
app.MapPost("/api/courses/register/{id:int}", (int id, HttpContext c) =>
{
    if (Db.Q("SELECT 1 FROM Courses WHERE Id=@p0", id).Count == 0) return Results.NotFound();
    Db.X("INSERT OR IGNORE INTO Registrations(UserId,CourseId,Semester) VALUES(@p0,@p1,@p2)", S(c).UserId, id, Sem);
    return Results.Ok();
});
app.MapDelete("/api/courses/register/{id:int}", (int id, HttpContext c) =>
{
    Db.X("DELETE FROM Registrations WHERE UserId=@p0 AND CourseId=@p1 AND Semester=@p2", S(c).UserId, id, Sem);
    return Results.Ok();
});

// ================= Service: exeat =================
app.MapGet("/api/exeat/requests", (HttpContext c) =>
    Db.Q("SELECT Id,Reason,Destination,Depart,Back,Status FROM Exeat WHERE UserId=@p0 ORDER BY Id DESC", S(c).UserId));
app.MapPost("/api/exeat/request", (ExeatIn e, HttpContext c) =>
{
    if (string.IsNullOrWhiteSpace(e.Reason) || string.IsNullOrWhiteSpace(e.Destination)
        || !DateTime.TryParse(e.Depart, out var d) || !DateTime.TryParse(e.Back, out var b) || b < d)
        return Results.Json(new { error = "Fill all fields; return date must be on or after departure." }, statusCode: 400);
    Db.X("INSERT INTO Exeat(UserId,Reason,Destination,Depart,Back) VALUES(@p0,@p1,@p2,@p3,@p4)",
         S(c).UserId, e.Reason.Trim(), e.Destination.Trim(), d.ToString("yyyy-MM-dd"), b.ToString("yyyy-MM-dd"));
    return Results.Ok();
});

app.Run();

// ================= Types =================
record Login(string Username, string Password);
record Pick(string? Service);
record ExeatIn(string? Reason, string? Destination, string? Depart, string? Back);
record Sess(string Hash, long UserId, string Role, string? Service, long Deny);
record Svc(string[] Roles, Rule[] Endpoints);
record Cap(Rule[] AlwaysAllowed, Rule[] PendingAllowed, Dictionary<string, Svc> Services);
record Rule(string Method, string Path)
{   // "{id}" matches exactly one path segment; anything else must match literally
    public bool Hit(string m, string p)
    {
        if (!Method.Equals(m, StringComparison.OrdinalIgnoreCase) || p.Contains("..")) return false;
        var a = Path.Trim('/').Split('/'); var b = p.Trim('/').Split('/');
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++)
            if (!a[i].StartsWith('{') && !a[i].Equals(b[i], StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }
}

// ================= Database (SQLite, created and seeded on first run) =================
static class Db
{
    const string Cs = "Data Source=portal.db";
    public static string Sha(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));
    public static string Ua(HttpContext c) => Sha(c.Request.Headers.UserAgent.ToString());

    static SqliteCommand Cmd(SqliteConnection c, string sql, object?[] p)
    {
        var m = c.CreateCommand(); m.CommandText = sql;
        for (int i = 0; i < p.Length; i++) m.Parameters.AddWithValue("@p" + i, p[i] ?? DBNull.Value);
        return m;
    }
    public static List<Dictionary<string, object?>> Q(string sql, params object?[] p)
    {
        using var c = new SqliteConnection(Cs); c.Open();
        using var r = Cmd(c, sql, p).ExecuteReader();
        var list = new List<Dictionary<string, object?>>();
        while (r.Read())
        {
            var d = new Dictionary<string, object?>();
            for (int i = 0; i < r.FieldCount; i++) d[r.GetName(i)] = r.IsDBNull(i) ? null : r.GetValue(i);
            list.Add(d);
        }
        return list;
    }
    public static int X(string sql, params object?[] p)
    {
        using var c = new SqliteConnection(Cs); c.Open();
        return Cmd(c, sql, p).ExecuteNonQuery();
    }

    public static void Audit(long? uid, string? svc, string ev, string? detail, string ip) =>
        X("INSERT INTO Audit(UserId,Service,Event,Detail,Ip) VALUES(@p0,@p1,@p2,@p3,@p4)", uid, svc, ev, detail, ip);

    // One active session per user: old ones are revoked, and a unique index backs this up.
    public static string NewSession(long uid, string role, string? service, string ua)
    {
        var raw = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        X("UPDATE Sessions SET Revoked=1 WHERE UserId=@p0 AND Revoked=0", uid);
        X("INSERT INTO Sessions(SessionHash,UserId,Role,Service,DeviceHash,LastSeen,ExpiresAt) VALUES(@p0,@p1,@p2,@p3,@p4,datetime('now'),datetime('now',@p5))",
          Sha(raw), uid, role, service, ua, service == null ? "+5 minutes" : "+20 minutes");
        return raw;                                    // only the HASH is stored
    }

    public static Sess? Get(string? raw, string ua)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        var h = Sha(raw);
        var r = Q("SELECT * FROM Sessions WHERE SessionHash=@p0 AND Revoked=0 AND ExpiresAt>datetime('now') AND LastSeen>datetime('now','-10 minutes')", h).FirstOrDefault();
        if (r == null) return null;
        if ((string)r["DeviceHash"]! != ua) { X("UPDATE Sessions SET Revoked=1 WHERE SessionHash=@p0", h); return null; }
        X("UPDATE Sessions SET LastSeen=datetime('now') WHERE SessionHash=@p0", h);
        return new Sess(h, (long)r["UserId"]!, (string)r["Role"]!, r["Service"] as string, (long)r["DenyCount"]!);
    }

    public static bool Deny(Sess s, string ip, string m, string p)
    {
        X("UPDATE Sessions SET DenyCount=DenyCount+1, Revoked=CASE WHEN DenyCount+1>=3 THEN 1 ELSE 0 END WHERE SessionHash=@p0", s.Hash);
        var killed = s.Deny + 1 >= 3;
        Audit(s.UserId, s.Service, killed ? "deny_session_revoked" : "deny", $"{m} {p}", ip);
        return killed;
    }

    public static void Init()
    {
        X(@"CREATE TABLE IF NOT EXISTS Users(Id INTEGER PRIMARY KEY, Username TEXT UNIQUE, PasswordHash TEXT, Role TEXT, FullName TEXT, Matric TEXT, Failed INT DEFAULT 0, LockUntil TEXT);
            CREATE TABLE IF NOT EXISTS Invoices(Id INTEGER PRIMARY KEY, UserId INT, Description TEXT, Amount REAL, DueDate TEXT, Status TEXT DEFAULT 'Unpaid', PaidAt TEXT, Ref TEXT);
            CREATE TABLE IF NOT EXISTS Courses(Id INTEGER PRIMARY KEY, Code TEXT, Title TEXT, Units INT);
            CREATE TABLE IF NOT EXISTS Registrations(Id INTEGER PRIMARY KEY, UserId INT, CourseId INT, Semester TEXT, UNIQUE(UserId,CourseId,Semester));
            CREATE TABLE IF NOT EXISTS Results(Id INTEGER PRIMARY KEY, UserId INT, CourseId INT, Semester TEXT, Score INT, Grade TEXT);
            CREATE TABLE IF NOT EXISTS Exeat(Id INTEGER PRIMARY KEY, UserId INT, Reason TEXT, Destination TEXT, Depart TEXT, Back TEXT, Status TEXT DEFAULT 'Pending');
            CREATE TABLE IF NOT EXISTS Sessions(SessionHash TEXT PRIMARY KEY, UserId INT, Role TEXT, Service TEXT, DeviceHash TEXT, LastSeen TEXT, ExpiresAt TEXT, Revoked INT DEFAULT 0, DenyCount INT DEFAULT 0);
            CREATE UNIQUE INDEX IF NOT EXISTS UX_OneActive ON Sessions(UserId) WHERE Revoked=0;
            CREATE TABLE IF NOT EXISTS Audit(Id INTEGER PRIMARY KEY, At TEXT DEFAULT CURRENT_TIMESTAMP, UserId INT, Service TEXT, Event TEXT, Detail TEXT, Ip TEXT);");
        if (Q("SELECT 1 FROM Users WHERE Role='student'").Count > 0) { EnsureAdmin(); return; }

        var h = BCrypt.Net.BCrypt.HashPassword("Pass@123");
        string[] names = { "Adaeze Okafor", "Tunde Bakare", "Fatima Bello" };
        for (int i = 0; i < names.Length; i++)
            X("INSERT INTO Users(Username,PasswordHash,Role,FullName,Matric) VALUES(@p0,@p1,'student',@p2,@p3)",
              $"student{i + 1}", h, names[i], $"CSC/22/00{i + 1}");
        X("INSERT INTO Invoices(UserId,Description,Amount,DueDate) SELECT Id,'Tuition 2026/2027',250000,'2026-12-31' FROM Users");
        X("INSERT INTO Invoices(UserId,Description,Amount,DueDate) SELECT Id,'Department dues',15000,'2026-12-31' FROM Users");
        X(@"INSERT INTO Courses(Code,Title,Units) VALUES ('CSC301','Operating Systems',3),('CSC302','Database Management',3),
            ('CSC303','Computer Networks',3),('CSC304','Software Engineering',3),('CSC305','Information Security',2),('MTH301','Numerical Analysis',2)");
        X(@"INSERT INTO Results(UserId,CourseId,Semester,Score,Grade)
            SELECT UserId,CourseId,Sem,Score, CASE WHEN Score>=70 THEN 'A' WHEN Score>=60 THEN 'B' WHEN Score>=50 THEN 'C' ELSE 'D' END
            FROM (SELECT u.Id UserId, c.Id CourseId, '2025/2026-2' Sem, abs(random())%41+50 Score FROM Users u, Courses c WHERE c.Id<=4)");
        EnsureAdmin();
    }

    static void EnsureAdmin()
    {
        if (Q("SELECT 1 FROM Users WHERE Username='admin1'").Count == 0)
            X("INSERT INTO Users(Username,PasswordHash,Role,FullName,Matric) VALUES('admin1',@p0,'admin','System Admin','ADMIN')",
              BCrypt.Net.BCrypt.HashPassword("Admin@123"));
    }
}
