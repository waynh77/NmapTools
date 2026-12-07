using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using Document = QuestPDF.Fluent.Document;

namespace NmapTools;

// ============================================================================
// MODEL DATA HASIL PEMINDAIAN & KERENTANAN
// ============================================================================
public class PortFinding
{
    public int Port { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string Service { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public List<VulnerabilityInfo> Vulnerabilities { get; set; } = [];
}

public class VulnerabilityInfo
{
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "INFO";
    public string Description { get; set; } = string.Empty;
    public string Remediation { get; set; } = string.Empty;
    public string Source { get; set; } = string.Empty;
}

public class ScanSessionResult
{
    public string Target { get; set; } = string.Empty;
    public string ResolvedIp { get; set; } = "-";
    public string ScanProfile { get; set; } = string.Empty;
    public string CommandExecuted { get; set; } = string.Empty;
    public DateTime ScanTime { get; set; } = DateTime.Now;
    public string HostStatus { get; set; } = "Unknown";
    public string OsGuess { get; set; } = "Tidak terdeteksi";
    public List<PortFinding> Ports { get; set; } = [];
    public string RawOutput { get; set; } = string.Empty;
}

internal sealed record VulnerabilityReportItem(int Port, string Protocol, string Service, VulnerabilityInfo Vuln);

// ============================================================================
// PROGRAM UTAMA
// ============================================================================
static class Program
{
    private const string SeverityCritical = "CRITICAL";
    private const string SeverityHigh = "HIGH";
    private const string SeverityMedium = "MEDIUM";
    private const string SeverityLow = "LOW";
    private const string SourceSecurityAudit = "Security Audit";

    private static readonly Regex HttpSchemeRegex = new(@"^https?://", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex InvalidFileNameCharsRegex = new(@"[^a-zA-Z0-9\-_]", RegexOptions.Compiled);

    private static ScanSessionResult? _lastScanResult;

    private static readonly Dictionary<int, (string Title, string Severity, string Description, string Remediation)> StaticPortRules = new()
    {
        [21] = (
            "Layanan FTP (Plaintext) Terbuka",
            SeverityHigh,
            "Port 21 (FTP) mentransmisikan kredensial username dan password tanpa enkripsi sehingga rentan penyadapan (sniffing).",
            "Nonaktifkan FTP dan gunakan SFTP (SSH File Transfer Protocol) atau FTPS."
        ),
        [22] = (
            "Port Administrasi SSH Terbuka ke Publik",
            SeverityMedium,
            "Port 22 (SSH) dapat diakses publik dan menjadi target utama serangan brute force kredensial.",
            "Batasi akses IP melalui firewall, nonaktifkan login root & password, gunakan autentikasi SSH Key serta Fail2Ban."
        ),
        [23] = (
            "Layanan Telnet Tidak Terenkripsi Aktif",
            SeverityCritical,
            "Telnet mengirimkan seluruh sesi remote terminal dalam teks polos (plaintext).",
            "Segera matikan layanan Telnet dan migrasikan ke SSH."
        ),
        [445] = (
            "Port SMB (445) Terbuka ke Publik",
            SeverityCritical,
            "Eksposur layanan SMB ke internet sangat berisiko terhadap eksploitasi jarak jauh (seperti EternalBlue) dan ransomware.",
            "Blokir port 445 pada firewall perimeter/internet dan hanya izinkan melalui VPN internal."
        ),
        [3389] = (
            "Remote Desktop Protocol (RDP - 3389) Terbuka",
            SeverityHigh,
            "RDP yang terbuka langsung ke internet sering diserang menggunakan brute force maupun eksploitasi kerentanan Windows.",
            "Sembunyikan RDP di balik VPN, aktifkan Network Level Authentication (NLA), dan batasi IP sumber."
        )
    };

    private static readonly HashSet<int> DatabasePorts = [1433, 3306, 5432, 27017];
    private static readonly HashSet<int> AlternativeWebPorts = [8080, 8443, 9000];

    static async Task Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        QuestPDF.Settings.License = LicenseType.Community;

        if (!CheckNmapInstalled())
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("[ERROR] Nmap tidak ditemukan di sistem PATH!");
            Console.WriteLine("Pastikan Nmap sudah diinstal di Windows 11 (winget install Insecure.Nmap) dan terminal dibuka ulang.");
            Console.ResetColor();
            return;
        }

        while (true)
        {
            ShowBanner();
            Console.WriteLine("Pilih Menu Operasi:");
            Console.WriteLine(" [1] Quick Scan (100 Port Umum + Deteksi Layanan)");
            Console.WriteLine(" [2] Vulnerability Audit Scan (Deteksi Versi + NSE --script vuln)");
            Console.WriteLine(" [3] Web Server Security Scan (Port 80, 443 + HTTP/SSL Audit)");
            Console.WriteLine(" [4] Custom Nmap Arguments");
            Console.WriteLine(" [5] Lihat Detail Hasil & Analisis Kerentanan Terakhir");
            Console.WriteLine(" [6] Export Laporan Keamanan ke PDF");
            Console.WriteLine(" [0] Keluar");
            Console.Write("\nMasukkan pilihan [0-6]: ");

            string? choice = Console.ReadLine()?.Trim();

            switch (choice)
            {
                case "1":
                    await RunScanWorkflow("Quick Scan", "-F -sV -Pn");
                    break;
                case "2":
                    await RunScanWorkflow("Vulnerability Audit Scan", "-sV -Pn --script vuln");
                    break;
                case "3":
                    await RunScanWorkflow("Web Server Security Scan", "-p 80,443,8080,8443 -sV -Pn --script http-methods,http-enum,ssl-enum-ciphers");
                    break;
                case "4":
                    Console.Write("Masukkan argumen Nmap (contoh: -p 1-1000 -sV -O -Pn): ");
                    string customArgs = Console.ReadLine()?.Trim() ?? "-sV -Pn";
                    await RunScanWorkflow("Custom Scan", customArgs);
                    break;
                case "5":
                    DisplayDetailedAnalysis(_lastScanResult);
                    Pause();
                    break;
                case "6":
                    ExportToPdfMenu(_lastScanResult);
                    Pause();
                    break;
                case "0":
                    Console.WriteLine("Keluar dari aplikasi...");
                    return;
                default:
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.WriteLine("Pilihan tidak valid!");
                    Console.ResetColor();
                    Pause();
                    break;
            }
        }
    }

    private static void ShowBanner()
    {
        Console.Clear();
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("=====================================================================");
        Console.WriteLine("       NMAP SECURITY SCANNER & VULNERABILITY REPORTER (.NET)         ");
        Console.WriteLine("=====================================================================");
        Console.ResetColor();

        if (_lastScanResult != null)
        {
            int totalVulns = _lastScanResult.Ports.Sum(p => p.Vulnerabilities.Count);
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($" Target Terakhir : {_lastScanResult.Target} ({_lastScanResult.ResolvedIp}) | Port Terbuka: {_lastScanResult.Ports.Count} | Temuan Risiko: {totalVulns}");
            Console.ResetColor();
            Console.WriteLine("---------------------------------------------------------------------");
        }
    }

    private static bool CheckNmapInstalled()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "nmap",
                Arguments = "--version",
                RedirectStandardOutput = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            proc?.WaitForExit(3000);
            return proc?.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    // ========================================================================
    // EKSEKUSI NMAP & PARSING XML OUTPUT
    // ========================================================================
    private static async Task RunScanWorkflow(string profileName, string baseArgs)
    {
        Console.Write("\nMasukkan Target (Domain atau IP, misal: Example.com): ");
        string? target = Console.ReadLine()?.Trim();

        if (string.IsNullOrWhiteSpace(target))
        {
            Console.WriteLine("Target tidak boleh kosong.");
            Pause();
            return;
        }

        target = HttpSchemeRegex.Replace(target, string.Empty).TrimEnd('/');

        string tempXmlFile = Path.Combine(Path.GetTempPath(), $"nmap_scan_{Guid.NewGuid():N}.xml");
        string fullArgs = $"{baseArgs} -oX \"{tempXmlFile}\" {target}";

        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine($"\n[*] Menjalankan: nmap {fullArgs}");
        Console.WriteLine("[*] Harap tunggu, proses pemindaian sedang berlangsung...\n");
        Console.ResetColor();

        var outputBuilder = new StringBuilder();

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "nmap",
                Arguments = fullArgs,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = new Process { StartInfo = psi };
            process.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    Console.WriteLine($"  {e.Data}");
                    outputBuilder.AppendLine(e.Data);
                }
            };
            process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    Console.ForegroundColor = ConsoleColor.DarkYellow;
                    Console.WriteLine($"  [STDERR] {e.Data}");
                    Console.ResetColor();
                }
            };

            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            await process.WaitForExitAsync();

            if (!File.Exists(tempXmlFile))
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("\n[ERROR] Gagal membaca output XML dari Nmap.");
                Console.ResetColor();
                Pause();
                return;
            }

            var result = ParseNmapXml(tempXmlFile, target, profileName, $"nmap {baseArgs} {target}", outputBuilder.ToString());
            AnalyzeHeuristicVulnerabilities(result);
            _lastScanResult = result;

            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("\n[OK] Pemindaian dan analisis kerentanan selesai!");
            Console.ResetColor();

            DisplayDetailedAnalysis(_lastScanResult);
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"\n[EXCEPTION] Terjadi kesalahan: {ex.Message}");
            Console.ResetColor();
        }
        finally
        {
            if (File.Exists(tempXmlFile))
                File.Delete(tempXmlFile);
        }

        Pause();
    }

    private static ScanSessionResult ParseNmapXml(string xmlPath, string target, string profile, string command, string rawText)
    {
        var result = new ScanSessionResult
        {
            Target = target,
            ScanProfile = profile,
            CommandExecuted = command,
            ScanTime = DateTime.Now,
            RawOutput = rawText
        };

        XDocument doc = XDocument.Load(xmlPath);
        var host = doc.Descendants("host").FirstOrDefault();
        if (host == null) return result;

        result.HostStatus = host.Element("status")?.Attribute("state")?.Value ?? "down";
        result.ResolvedIp = host.Elements("address")
            .FirstOrDefault(a => a.Attribute("addrtype")?.Value == "ipv4")?.Attribute("addr")?.Value ?? target;

        var osMatch = host.Descendants("osmatch").FirstOrDefault();
        if (osMatch != null)
        {
            result.OsGuess = $"{osMatch.Attribute("name")?.Value} (Akurasi: {osMatch.Attribute("accuracy")?.Value}%)";
        }

        foreach (var portEl in host.Descendants("port"))
        {
            var finding = ParsePortElement(portEl);
            if (finding != null)
            {
                result.Ports.Add(finding);
            }
        }

        return result;
    }

    private static PortFinding? ParsePortElement(XElement portEl)
    {
        string state = portEl.Element("state")?.Attribute("state")?.Value ?? "unknown";
        if (state != "open") return null;

        int portId = int.Parse(portEl.Attribute("portid")?.Value ?? "0");
        string protocol = portEl.Attribute("protocol")?.Value ?? "tcp";
        var serviceEl = portEl.Element("service");

        string serviceName = serviceEl?.Attribute("name")?.Value ?? "unknown";
        string product = serviceEl?.Attribute("product")?.Value ?? string.Empty;
        string version = serviceEl?.Attribute("version")?.Value ?? string.Empty;
        string extra = serviceEl?.Attribute("extrainfo")?.Value ?? string.Empty;
        string fullVersion = $"{product} {version} {extra}".Trim();

        var finding = new PortFinding
        {
            Port = portId,
            Protocol = protocol,
            State = state,
            Service = serviceName,
            Version = string.IsNullOrWhiteSpace(fullVersion) ? "Tidak teridentifikasi" : fullVersion
        };

        foreach (var scriptEl in portEl.Elements("script"))
        {
            var vuln = ParseScriptVulnerability(scriptEl);
            if (vuln != null)
            {
                finding.Vulnerabilities.Add(vuln);
            }
        }

        return finding;
    }

    private static VulnerabilityInfo? ParseScriptVulnerability(XElement scriptEl)
    {
        string scriptId = scriptEl.Attribute("id")?.Value ?? "nse-script";
        string scriptOut = scriptEl.Attribute("output")?.Value ?? string.Empty;

        bool isRelevantFinding =
            scriptOut.Contains("VULNERABLE", StringComparison.OrdinalIgnoreCase) ||
            scriptOut.Contains("CVE-", StringComparison.OrdinalIgnoreCase) ||
            scriptOut.Contains("TLSv1.0", StringComparison.OrdinalIgnoreCase) ||
            scriptOut.Contains("TLSv1.1", StringComparison.OrdinalIgnoreCase) ||
            scriptId.Contains("http-enum", StringComparison.OrdinalIgnoreCase);

        if (!isRelevantFinding) return null;

        string severity = scriptOut.Contains("VULNERABLE", StringComparison.OrdinalIgnoreCase)
            ? SeverityHigh
            : SeverityMedium;

        return new VulnerabilityInfo
        {
            Title = $"Temuan Skrip NSE: {scriptId}",
            Severity = severity,
            Description = scriptOut.Trim(),
            Remediation = "Perbarui versi layanan terkait, tutup direktori sensitif, atau nonaktifkan protokol/cipher yang sudah usang.",
            Source = "Nmap NSE"
        };
    }

    // ========================================================================
    // ANALISIS KERENTANAN BERDASARKAN KONFIGURASI PORT & LAYANAN
    // ========================================================================
    private static void AnalyzeHeuristicVulnerabilities(ScanSessionResult result)
    {
        bool hasHttps = result.Ports.Any(x => x.Port == 443);

        foreach (var portFinding in result.Ports)
        {
            EvaluatePortRisk(portFinding, hasHttps);
        }
    }

    private static void EvaluatePortRisk(PortFinding portFinding, bool hasHttps)
    {
        if (StaticPortRules.TryGetValue(portFinding.Port, out var rule))
        {
            portFinding.Vulnerabilities.Add(new VulnerabilityInfo
            {
                Title = rule.Title,
                Severity = rule.Severity,
                Description = rule.Description,
                Remediation = rule.Remediation,
                Source = SourceSecurityAudit
            });
            return;
        }

        if (portFinding.Port == 80)
        {
            portFinding.Vulnerabilities.Add(new VulnerabilityInfo
            {
                Title = hasHttps ? "Port HTTP (80) Terbuka (Pastikan Redirect ke HTTPS)" : "Website Hanya Menggunakan HTTP Tanpa HTTPS",
                Severity = hasHttps ? SeverityLow : SeverityHigh,
                Description = hasHttps
                    ? "Port 80 terbuka; perlu dipastikan seluruh trafik otomatis diarahkan (301 Redirect) ke HTTPS (443)."
                    : "Layanan web berjalan tanpa enkripsi TLS/SSL sehingga data login dan sesi pengguna rentan intersepsi.",
                Remediation = "Pasang sertifikat SSL/TLS valid dan aktifkan HSTS serta redirect otomatis dari HTTP ke HTTPS.",
                Source = SourceSecurityAudit
            });
            return;
        }

        if (DatabasePorts.Contains(portFinding.Port))
        {
            portFinding.Vulnerabilities.Add(new VulnerabilityInfo
            {
                Title = $"Port Database ({portFinding.Service.ToUpper()} - {portFinding.Port}) Terekspos ke Publik",
                Severity = SeverityCritical,
                Description = "Server database dapat dijangkau langsung dari luar, meningkatkan risiko brute force, eksploitasi celah DBMS, dan kebocoran data.",
                Remediation = "Bind layanan database hanya ke localhost (127.0.0.1) atau jaringan privat internal, serta tutup port di firewall publik.",
                Source = SourceSecurityAudit
            });
            return;
        }

        if (AlternativeWebPorts.Contains(portFinding.Port))
        {
            portFinding.Vulnerabilities.Add(new VulnerabilityInfo
            {
                Title = $"Port Layanan Alternatif / Panel Admin ({portFinding.Port}) Terbuka",
                Severity = SeverityMedium,
                Description = "Port non-standar sering digunakan untuk dashboard manajemen, staging app, atau API internal yang lupa dibatasi.",
                Remediation = "Verifikasi apakah layanan ini memang harus publik; jika tidak, tutup aksesnya dari internet.",
                Source = SourceSecurityAudit
            });
        }
    }

    // ========================================================================
    // TAMPILAN HASIL DI KONSOL
    // ========================================================================
    private static void DisplayDetailedAnalysis(ScanSessionResult? result)
    {
        if (result == null)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("\nBelum ada data pemindaian. Silakan jalankan menu scan [1-4] terlebih dahulu.");
            Console.ResetColor();
            return;
        }

        Console.WriteLine("\n=====================================================================");
        Console.WriteLine($" RINGKASAN PEMINDAIAN : {result.Target} ({result.ResolvedIp})");
        Console.WriteLine($" Waktu                : {result.ScanTime:dd MMM yyyy HH:mm:ss}");
        Console.WriteLine($" Profil               : {result.ScanProfile}");
        Console.WriteLine($" Status Host          : {result.HostStatus.ToUpper()} | Estimasi OS: {result.OsGuess}");
        Console.WriteLine("=====================================================================");

        if (result.Ports.Count == 0)
        {
            Console.WriteLine("Tidak ditemukan port terbuka (open) pada target.");
            return;
        }

        Console.WriteLine("\n[A] DAFTAR PORT TERBUKA & LAYANAN:");
        Console.WriteLine($"{"PORT",-10} {"STATE",-10} {"SERVICE",-15} {"VERSION"}");
        Console.WriteLine(new string('-', 69));

        foreach (var p in result.Ports)
        {
            Console.WriteLine($"{p.Port}/{p.Protocol,-6} {p.State,-10} {p.Service,-15} {p.Version}");
        }

        Console.WriteLine("\n[B] ANALISIS KERENTANAN & REKOMENDASI:");
        bool anyVuln = false;

        foreach (var p in result.Ports)
        {
            foreach (var v in p.Vulnerabilities)
            {
                anyVuln = true;
                Console.ForegroundColor = v.Severity switch
                {
                    SeverityCritical => ConsoleColor.Red,
                    SeverityHigh => ConsoleColor.DarkRed,
                    SeverityMedium => ConsoleColor.Yellow,
                    _ => ConsoleColor.Cyan
                };
                Console.WriteLine($"\n  [{v.Severity}] Port {p.Port}/{p.Protocol} - {v.Title} ({v.Source})");
                Console.ResetColor();
                Console.WriteLine($"   Deskripsi : {v.Description}");
                Console.WriteLine($"   Solusi    : {v.Remediation}");
            }
        }

        if (!anyVuln)
        {
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine("  Tidak terdeteksi kerentanan kritis dari port yang dipindai.");
            Console.ResetColor();
        }
    }

    // ========================================================================
    // GENERATOR LAPORAN PDF (QUESTPDF) - MODULAR & LOW COMPLEXITY
    // ========================================================================
    private static void ExportToPdfMenu(ScanSessionResult? result)
    {
        if (result == null)
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine("\nBelum ada hasil pemindaian untuk diekspor ke PDF.");
            Console.ResetColor();
            return;
        }

        string safeTargetName = InvalidFileNameCharsRegex.Replace(result.Target, "_");
        string defaultFileName = $"Laporan_Nmap_{safeTargetName}_{DateTime.Now:yyyyMMdd_HHmmss}.pdf";
        string fullPath = Path.Combine(Directory.GetCurrentDirectory(), defaultFileName);

        Console.WriteLine($"\n[*] Membuat laporan PDF di: {fullPath}");

        try
        {
            GeneratePdfReport(result, fullPath);
            Console.ForegroundColor = ConsoleColor.Green;
            Console.WriteLine($"[SUKSES] Laporan PDF berhasil dibuat:\n{fullPath}");
            Console.ResetColor();
        }
        catch (Exception ex)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine($"[ERROR] Gagal membuat PDF: {ex.Message}");
            Console.ResetColor();
        }
    }

    private static void GeneratePdfReport(ScanSessionResult data, string filePath)
    {
        var allVulns = data.Ports
            .SelectMany(p => p.Vulnerabilities.Select(v => new VulnerabilityReportItem(p.Port, p.Protocol, p.Service, v)))
            .ToList();

        Document.Create(container =>
        {
            container.Page(page =>
            {
                page.Size(PageSizes.A4);
                page.Margin(1.8f, Unit.Centimetre);
                page.PageColor(Colors.White);
                page.DefaultTextStyle(x => x.FontSize(10).FontFamily("Lato").FontColor(Colors.Grey.Darken4));

                page.Header().Element(c => BuildPdfHeader(c, data));
                page.Content().PaddingVertical(12).Column(col =>
                {
                    col.Spacing(12);
                    col.Item().Element(c => BuildPdfMetadataSection(c, data));
                    col.Item().Element(c => BuildPdfRiskSummarySection(c, allVulns));
                    col.Item().Element(c => BuildPdfPortsSection(c, data.Ports));
                    col.Item().Element(c => BuildPdfVulnerabilitiesSection(c, allVulns));
                });
                page.Footer().Element(BuildPdfFooter);
            });
        }).GeneratePdf(filePath);
    }

    private static void BuildPdfHeader(IContainer container, ScanSessionResult data)
    {
        container.Column(col =>
        {
            col.Item().Row(row =>
            {
                row.RelativeItem().Column(left =>
                {
                    left.Item().Text("LAPORAN PEMINDAIAN KEAMANAN JARINGAN & KERENTANAN")
                        .FontSize(15).Bold().FontColor(Colors.Blue.Darken3);
                    left.Item().Text($"Target Sistem: {data.Target} ({data.ResolvedIp})")
                        .FontSize(10).SemiBold().FontColor(Colors.Grey.Darken2);
                });
                row.ConstantItem(130).AlignRight().Column(right =>
                {
                    right.Item().Text($"{data.ScanTime:dd MMMM yyyy}").FontSize(9).FontColor(Colors.Grey.Darken1);
                    right.Item().Text($"Pukul {data.ScanTime:HH:mm} WIB").FontSize(9).FontColor(Colors.Grey.Darken1);
                });
            });
            col.Item().PaddingTop(6).LineHorizontal(1.5f).LineColor(Colors.Blue.Darken3);
        });
    }

    private static void BuildPdfMetadataSection(IContainer container, ScanSessionResult data)
    {
        container.Background(Colors.Grey.Lighten4).Padding(10).Column(meta =>
        {
            meta.Spacing(4);
            meta.Item().Text("1. INFORMASI EKSEKUSI PEMINDAIAN").Bold().FontSize(11).FontColor(Colors.Blue.Darken3);
            meta.Item().Text($"• Profil Pemindaian : {data.ScanProfile}");
            meta.Item().Text($"• Perintah Nmap     : {data.CommandExecuted}");
            meta.Item().Text($"• Status Host       : {data.HostStatus.ToUpper()} | Estimasi OS: {data.OsGuess}");
        });
    }

    private static void BuildPdfRiskSummarySection(IContainer container, List<VulnerabilityReportItem> allVulns)
    {
        int criticalCount = allVulns.Count(x => x.Vuln.Severity == SeverityCritical);
        int highCount = allVulns.Count(x => x.Vuln.Severity == SeverityHigh);
        int mediumCount = allVulns.Count(x => x.Vuln.Severity == SeverityMedium);
        int lowCount = allVulns.Count(x => x.Vuln.Severity == SeverityLow);

        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("2. RINGKASAN TEMUAN RISIKO").Bold().FontSize(11).FontColor(Colors.Blue.Darken3);
            col.Item().Row(row =>
            {
                row.Spacing(8);
                row.RelativeItem().Background(Colors.Red.Lighten4).Padding(8).AlignCenter()
                    .Text($"{SeverityCritical}\n{criticalCount}").Bold().FontColor(Colors.Red.Darken3);
                row.RelativeItem().Background(Colors.Orange.Lighten4).Padding(8).AlignCenter()
                    .Text($"{SeverityHigh}\n{highCount}").Bold().FontColor(Colors.Orange.Darken4);
                row.RelativeItem().Background(Colors.Yellow.Lighten4).Padding(8).AlignCenter()
                    .Text($"{SeverityMedium}\n{mediumCount}").Bold().FontColor(Colors.Amber.Darken4);
                row.RelativeItem().Background(Colors.Blue.Lighten4).Padding(8).AlignCenter()
                    .Text($"{SeverityLow}\n{lowCount}").Bold().FontColor(Colors.Blue.Darken3);
            });
        });
    }

    private static void BuildPdfPortsSection(IContainer container, List<PortFinding> ports)
    {
        container.Column(col =>
        {
            col.Spacing(6);
            col.Item().Text("3. INVENTARIS PORT TERBUKA & LAYANAN").Bold().FontSize(11).FontColor(Colors.Blue.Darken3);

            if (ports.Count == 0)
            {
                col.Item().Text("Tidak ada port terbuka yang terdeteksi pada pemindaian ini.").Italic();
                return;
            }

            col.Item().Table(table =>
            {
                table.ColumnsDefinition(columns =>
                {
                    columns.ConstantColumn(75);
                    columns.ConstantColumn(65);
                    columns.ConstantColumn(110);
                    columns.RelativeColumn();
                });

                table.Header(header =>
                {
                    header.Cell().Background(Colors.Blue.Darken3).Padding(5).Text("Port").Bold().FontColor(Colors.White);
                    header.Cell().Background(Colors.Blue.Darken3).Padding(5).Text("Status").Bold().FontColor(Colors.White);
                    header.Cell().Background(Colors.Blue.Darken3).Padding(5).Text("Layanan").Bold().FontColor(Colors.White);
                    header.Cell().Background(Colors.Blue.Darken3).Padding(5).Text("Versi / Detail").Bold().FontColor(Colors.White);
                });

                foreach (var p in ports)
                {
                    table.Cell().BorderBottom(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(5).Text($"{p.Port}/{p.Protocol}");
                    table.Cell().BorderBottom(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(5).Text(p.State);
                    table.Cell().BorderBottom(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(5).Text(p.Service);
                    table.Cell().BorderBottom(0.5f).BorderColor(Colors.Grey.Lighten2).Padding(5).Text(p.Version);
                }
            });
        });
    }

    private static void BuildPdfVulnerabilitiesSection(IContainer container, List<VulnerabilityReportItem> allVulns)
    {
        container.Column(col =>
        {
            col.Spacing(8);
            col.Item().Text("4. ANALISIS KERENTANAN & REKOMENDASI PERBAIKAN").Bold().FontSize(11).FontColor(Colors.Blue.Darken3);

            if (allVulns.Count == 0)
            {
                col.Item().Text("Tidak ditemukan indikasi kerentanan pada layanan yang terdeteksi.").Italic();
                return;
            }

            int idx = 1;
            foreach (var item in allVulns)
            {
                string badgeColor = GetSeverityColor(item.Vuln.Severity);
                col.Item().Border(0.75f).BorderColor(Colors.Grey.Lighten1).Padding(8).Column(card =>
                {
                    card.Spacing(3);
                    card.Item().Text($"{idx++}. [{item.Vuln.Severity}] Port {item.Port}/{item.Protocol} ({item.Service}) - {item.Vuln.Title}")
                        .Bold().FontColor(badgeColor);
                    card.Item().Text($"Sumber Deteksi : {item.Vuln.Source}").FontSize(9).FontColor(Colors.Grey.Darken2);
                    card.Item().Text($"Analisis Risiko: {item.Vuln.Description}");
                    card.Item().Text($"Solusi Teknis  : {item.Vuln.Remediation}").SemiBold();
                });
            }
        });
    }

    private static string GetSeverityColor(string severity) => severity switch
    {
        SeverityCritical => Colors.Red.Darken3,
        SeverityHigh => Colors.Orange.Darken4,
        SeverityMedium => Colors.Amber.Darken4,
        _ => Colors.Blue.Darken3
    };

    private static void BuildPdfFooter(IContainer container)
    {
        container.AlignCenter().Text(x =>
        {
            x.Span("Dokumen Audit Keamanan Otomatis - Halaman ");
            x.CurrentPageNumber();
            x.Span(" dari ");
            x.TotalPages();
        });
    }

    private static void Pause()
    {
        Console.WriteLine("\nTekan ENTER untuk kembali ke menu utama...");
        Console.ReadLine();
    }
}