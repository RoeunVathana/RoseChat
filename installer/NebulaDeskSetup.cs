using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NebulaDeskSetup
{
    public class InstallerForm : Form
    {
        private readonly Label _titleLabel;
        private readonly Label _subLabel;
        private readonly Label _statusLabel;
        private readonly ProgressBar _progressBar;
        private readonly TextBox _logBox;
        private readonly Button _actionBtn;
        private readonly Button _closeBtn;
        private readonly string _installDir;
        private bool _installed = false;

        public InstallerForm()
        {
            _installDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NebulaDesk"
            );

            Text = "NebulaDesk Setup v1.0.0";
            Size = new Size(540, 400);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(13, 14, 18);
            ForeColor = Color.FromArgb(244, 245, 248);
            Font = new Font("Segoe UI", 9.5f);

            try
            {
                Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            }
            catch { }

            var headerPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 92,
                BackColor = Color.FromArgb(20, 22, 31),
                Padding = new Padding(24, 18, 24, 14)
            };

            _titleLabel = new Label
            {
                Text = "Install NebulaDesk AI Studio",
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(24, 18)
            };

            _subLabel = new Label
            {
                Text = "Install path: " + _installDir,
                Font = new Font("Segoe UI", 9f),
                ForeColor = Color.FromArgb(166, 172, 188),
                AutoSize = true,
                Location = new Point(26, 54)
            };

            headerPanel.Controls.Add(_titleLabel);
            headerPanel.Controls.Add(_subLabel);
            Controls.Add(headerPanel);

            _statusLabel = new Label
            {
                Text = "Ready to install NebulaDesk and create your Desktop shortcut.",
                ForeColor = Color.FromArgb(210, 214, 226),
                Location = new Point(24, 110),
                Size = new Size(476, 22)
            };
            Controls.Add(_statusLabel);

            _progressBar = new ProgressBar
            {
                Location = new Point(24, 138),
                Size = new Size(476, 18),
                Minimum = 0,
                Maximum = 100,
                Value = 0
            };
            Controls.Add(_progressBar);

            _logBox = new TextBox
            {
                Location = new Point(24, 168),
                Size = new Size(476, 128),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(18, 19, 26),
                ForeColor = Color.FromArgb(180, 190, 212),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f),
                Text = "NebulaDesk v1.0.0 — Local-first AI coding studio.\r\n" +
                       "Includes FastAPI backend, PostgreSQL schema, Desktop icon, and standalone launcher.\r\n"
            };
            Controls.Add(_logBox);

            _actionBtn = new Button
            {
                Text = "Install NebulaDesk",
                Location = new Point(24, 312),
                Size = new Size(190, 38),
                BackColor = Color.FromArgb(29, 108, 224),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _actionBtn.FlatAppearance.BorderSize = 0;
            _actionBtn.Click += OnActionClick;
            Controls.Add(_actionBtn);

            _closeBtn = new Button
            {
                Text = "Close",
                Location = new Point(400, 312),
                Size = new Size(100, 38),
                BackColor = Color.FromArgb(30, 32, 44),
                ForeColor = Color.FromArgb(220, 224, 236),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _closeBtn.FlatAppearance.BorderColor = Color.FromArgb(60, 64, 84);
            _closeBtn.Click += (s, e) => Close();
            Controls.Add(_closeBtn);
        }

        private void Log(string msg)
        {
            if (InvokeRequired)
            {
                Invoke(new Action<string>(Log), msg);
                return;
            }
            _logBox.AppendText(msg + "\r\n");
        }

        private void SetProgress(int pct, string status)
        {
            if (InvokeRequired)
            {
                Invoke(new Action<int, string>(SetProgress), pct, status);
                return;
            }
            _progressBar.Value = Math.Max(0, Math.Min(100, pct));
            _statusLabel.Text = status;
        }

        private async void OnActionClick(object sender, EventArgs e)
        {
            if (_installed)
            {
                LaunchApp();
                Close();
                return;
            }

            _actionBtn.Enabled = false;
            _closeBtn.Enabled = false;

            try
            {
                await Task.Run(() => RunInstallation());
                _installed = true;
                SetProgress(100, "Installation complete! NebulaDesk shortcut added to Desktop.");
                _actionBtn.Text = "Launch NebulaDesk";
                _actionBtn.BackColor = Color.FromArgb(22, 163, 74);
                _actionBtn.Enabled = true;
                _closeBtn.Enabled = true;
            }
            catch (Exception ex)
            {
                SetProgress(0, "Installation failed.");
                Log("[ERROR] " + ex.Message);
                MessageBox.Show(
                    "Installation encountered an issue:\n\n" + ex.Message,
                    "NebulaDesk Setup",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                _actionBtn.Enabled = true;
                _closeBtn.Enabled = true;
            }
        }

        private void RunInstallation()
        {
            SetProgress(15, "Extracting application files...");
            Log("[1/4] Extracting NebulaDesk files to " + _installDir);
            Directory.CreateDirectory(_installDir);

            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("NebulaDeskPayload.zip"))
            {
                if (stream == null)
                    throw new InvalidOperationException("Embedded payload archive was not found.");

                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (var entry in archive.Entries)
                    {
                        if (string.IsNullOrEmpty(entry.Name)) continue;
                        var destPath = Path.Combine(_installDir, entry.FullName.Replace('/', Path.DirectorySeparatorChar));
                        var parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                        entry.ExtractToFile(destPath, true);
                    }
                }
            }
            Log("      Extracted all source files, icon, and launchers.");

            // Generate .env if not already present
            var envPath = Path.Combine(_installDir, ".env");
            var examplePath = Path.Combine(_installDir, ".env.example");
            if (!File.Exists(envPath) && File.Exists(examplePath))
            {
                SetProgress(30, "Generating secure .env configuration...");
                var bytes = new byte[48];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
                var secret = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
                var tpl = File.ReadAllText(examplePath, Encoding.UTF8)
                    .Replace("replace-with-a-long-random-secret-key-at-least-32-chars", secret);
                File.WriteAllText(envPath, tpl, Encoding.UTF8);
                Log("      Created .env with fresh JWT_SECRET_KEY.");
            }

            // Setup Python venv & dependencies
            SetProgress(45, "Creating Python virtual environment...");
            var venvPython = Path.Combine(_installDir, ".venv", "Scripts", "python.exe");
            if (!File.Exists(venvPython))
            {
                Log("[2/4] Creating Python virtual environment (.venv)...");
                RunProcess("python", "-m venv .venv", _installDir);
            }
            else
            {
                Log("[2/4] Existing .venv detected.");
            }

            SetProgress(68, "Installing Python dependencies (this may take a moment)...");
            Log("[3/4] Installing FastAPI, psycopg2, pyjwt, slowapi, openai...");
            RunProcess(venvPython, "-m pip install --upgrade pip -q", _installDir);
            RunProcess(venvPython, "-m pip install -r requirements.txt -q", _installDir);
            Log("      Dependencies installed cleanly.");

            // Create Desktop & Start Menu shortcuts via PowerShell WScript.Shell
            SetProgress(90, "Creating Desktop & Start Menu icons...");
            Log("[4/4] Creating NebulaDesk Desktop & Start Menu shortcuts...");
            var psScript =
                "$Wsh = New-Object -ComObject WScript.Shell; " +
                "$paths = @(" +
                "(Join-Path ([Environment]::GetFolderPath('Desktop')) 'NebulaDesk.lnk'), " +
                "(Join-Path ([Environment]::GetFolderPath('Programs')) 'NebulaDesk.lnk')" +
                "); " +
                "foreach ($p in $paths) { " +
                "  $s = $Wsh.CreateShortcut($p); " +
                "  $s.TargetPath = Join-Path $env:WINDIR 'System32\\wscript.exe'; " +
                "  $s.Arguments = '\"' + (Join-Path '" + _installDir.Replace("'", "''") + "' 'launch-nebuladesk.vbs') + '\"'; " +
                "  $s.WorkingDirectory = '" + _installDir.Replace("'", "''") + "'; " +
                "  $s.IconLocation = (Join-Path '" + _installDir.Replace("'", "''") + "' 'nebuladesk.ico') + ',0'; " +
                "  $s.Description = 'NebulaDesk — Local AI Coding Studio'; " +
                "  $s.Save(); " +
                "}";
            RunProcess("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"" + psScript.Replace("\"", "\\\"") + "\"", _installDir);
            Log("      Desktop & Start Menu shortcuts created successfully!");
        }

        private void RunProcess(string fileName, string arguments, string workingDir)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var proc = Process.Start(psi))
            {
                var err = proc.StandardError.ReadToEnd();
                proc.WaitForExit();
                if (proc.ExitCode != 0)
                {
                    throw new InvalidOperationException(
                        string.Format("Command failed ({0} {1}): {2}", fileName, arguments, err.Trim())
                    );
                }
            }
        }

        private void LaunchApp()
        {
            var vbs = Path.Combine(_installDir, "launch-nebuladesk.vbs");
            var wscript = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wscript.exe");
            if (File.Exists(vbs))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = wscript,
                    Arguments = "\"" + vbs + "\"",
                    WorkingDirectory = _installDir,
                    UseShellExecute = false
                });
            }
        }

        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new InstallerForm());
        }
    }
}

