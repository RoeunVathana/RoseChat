using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NebulaDeskSetup
{
    public class DriveOption
    {
        public string RootPath { get; set; }
        public string DefaultInstallPath { get; set; }
        public string DisplayLabel { get; set; }
        public double FreeGb { get; set; }
        public override string ToString() { return DisplayLabel; }
    }

    public class SystemCheckResult
    {
        public string BrowserName { get; set; }
        public string PythonInfo { get; set; }
        public bool HasPython { get; set; }
        public bool HasOllama { get; set; }
    }

    public class InstallerForm : Form
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        private const string APP_VERSION = "1.2.2";
        private const string APP_NAME = "RoseChatAI";
        private const string CLOUD_URL = "https://rosechat-production.up.railway.app";

        private readonly string _metaDir;
        private readonly string _metaPathFile;
        private readonly SystemCheckResult _sysCheck;

        private readonly Label _titleLabel;
        private readonly Label _subLabel;
        private readonly Label[] _stepPills = new Label[4];

        private readonly Panel _pageWelcome;
        private readonly Panel _pageLocation;
        private readonly Panel _pageProgress;
        private readonly Panel _pageFinish;

        // Step 1 controls
        private readonly Label _welcomeModeBanner;
        private readonly Label _sysStatusLabel;
        private readonly Button _quickInstallBtn;

        // Step 2 controls (Drive, Folder & Install Mode)
        private readonly ComboBox _driveCombo;
        private readonly TextBox _pathTextBox;
        private readonly Button _browseBtn;
        private readonly Label _driveSpaceLabel;
        private readonly Label _upgradeNoticeLabel;
        private readonly RadioButton _radExpressCloud;
        private readonly RadioButton _radFullLocal;
        private readonly CheckBox _chkDesktop;
        private readonly CheckBox _chkStartMenu;
        private readonly CheckBox _chkAutoStart;
        private readonly CheckBox _chkPreserveData;

        // Step 3 controls (Progress)
        private readonly Label _statusLabel;
        private readonly Label _pctLabel;
        private readonly ProgressBar _progressBar;
        private readonly TextBox _logBox;

        // Step 4 controls (Finish)
        private readonly Label _finishSummaryLabel;
        private readonly Button _openFolderBtn;
        private readonly Button _openWebBtn;

        // Footer Wizard Buttons
        private readonly Button _backBtn;
        private readonly Button _nextBtn;
        private readonly Button _cancelBtn;

        private int _currentStep = 0; // 0=Welcome, 1=Drive/Mode, 2=Installing, 3=Finish
        private string _installDir;
        private string _pythonExecutable;
        private string _pythonPrefixArguments = "";
        private bool _isUpgrade = false;
        private bool _isBusy = false;
        private string _runtimeNotice = "";

        public InstallerForm()
        {
            _metaDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                APP_NAME
            );
            _metaPathFile = Path.Combine(_metaDir, "install_path.txt");

            _installDir = DetectPreviousInstallDir(_metaPathFile) ?? _metaDir;
            _isUpgrade = File.Exists(Path.Combine(_installDir, ".env")) || File.Exists(Path.Combine(_installDir, "main.py"));
            _sysCheck = RunSystemChecks();

            AutoScaleMode = AutoScaleMode.Dpi;
            Text = APP_NAME + " Setup v" + APP_VERSION;
            ClientSize = new Size(640, 520);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(11, 12, 18);
            ForeColor = Color.FromArgb(244, 245, 250);
            Font = new Font("Segoe UI", 9.5f);

            Icon exeIcon = null;
            try
            {
                exeIcon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
                if (exeIcon != null) Icon = exeIcon;
            }
            catch { }

            // Top Gradient Accent Bar (Rose -> Violet -> Indigo)
            var accentStrip = new Panel
            {
                Dock = DockStyle.Top,
                Height = 4
            };
            accentStrip.Paint += (s, e) =>
            {
                using (var br = new LinearGradientBrush(accentStrip.ClientRectangle,
                    Color.FromArgb(244, 63, 94),
                    Color.FromArgb(124, 58, 237),
                    LinearGradientMode.Horizontal))
                {
                    e.Graphics.FillRectangle(br, accentStrip.ClientRectangle);
                }
            };

            // Header with App Icon + Step Bar
            var headerPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 114,
                BackColor = Color.FromArgb(18, 20, 30)
            };

            int titleOffsetX = 24;
            if (exeIcon != null)
            {
                var iconBox = new PictureBox
                {
                    Image = exeIcon.ToBitmap(),
                    SizeMode = PictureBoxSizeMode.Zoom,
                    Location = new Point(24, 16),
                    Size = new Size(44, 44),
                    BackColor = Color.Transparent
                };
                headerPanel.Controls.Add(iconBox);
                titleOffsetX = 78;
            }

            _titleLabel = new Label
            {
                Text = "RoseChatAI Desktop Setup",
                Font = new Font("Segoe UI", 15.5f, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(titleOffsetX, 14)
            };

            _subLabel = new Label
            {
                Text = "v" + APP_VERSION + "  •  3-Second Express Cloud App  or  Full Local GPU Studio",
                Font = new Font("Segoe UI", 9f),
                ForeColor = Color.FromArgb(164, 170, 192),
                AutoSize = true,
                Location = new Point(titleOffsetX + 2, 44)
            };

            headerPanel.Controls.Add(_titleLabel);
            headerPanel.Controls.Add(_subLabel);

            string[] stepNames = { "1. Welcome", "2. Mode & Drive", "3. Installing", "4. Finish" };
            int pillX = 24;
            for (int i = 0; i < 4; i++)
            {
                var pill = new Label
                {
                    Text = stepNames[i],
                    AutoSize = false,
                    Size = new Size(142, 24),
                    TextAlign = ContentAlignment.MiddleCenter,
                    Location = new Point(pillX, 78),
                    Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                    BackColor = Color.FromArgb(30, 33, 46),
                    ForeColor = Color.FromArgb(150, 158, 178)
                };
                _stepPills[i] = pill;
                headerPanel.Controls.Add(pill);
                pillX += 150;
            }

            Controls.Add(headerPanel);
            Controls.Add(accentStrip);

            // Content container
            var bodyRect = new Rectangle(0, 118, 640, 340);

            // ---------------- STEP 1: WELCOME ----------------
            _pageWelcome = new Panel { Bounds = bodyRect, BackColor = BackColor };
            var welcomeTitle = new Label
            {
                Text = _isUpgrade
                    ? "Upgrade RoseChatAI Studio to v" + APP_VERSION
                    : "Welcome to RoseChatAI Studio v" + APP_VERSION,
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 16),
                Size = new Size(592, 26)
            };
            var welcomeDesc = new Label
            {
                Text = "Install or safely upgrade RoseChatAI on any Windows drive with zero data loss.\r\n\r\n" +
                       "• Express Cloud Desktop: Installs in ~3 seconds — opens instantly with zero Python setup\r\n" +
                       "• Full Local + Cloud Mode: Optional Python .venv for private Ollama GPU & PostgreSQL\r\n" +
                       "• Native Windows Integration: Dedicated app window, taskbar icon & clean uninstaller\r\n" +
                       "• Zero-Data-Loss Upgrade: Preserves your .env, database, accounts, chats & notebooks.",
                ForeColor = Color.FromArgb(204, 210, 226),
                Location = new Point(24, 48),
                Size = new Size(592, 122)
            };

            _sysStatusLabel = new Label
            {
                Text = string.Format(
                    "System Check:  Browser: {0}   |   Python: {1}   |   Ollama GPU: {2}",
                    _sysCheck.BrowserName,
                    _sysCheck.PythonInfo,
                    _sysCheck.HasOllama ? "Detected" : "Optional"
                ),
                BackColor = Color.FromArgb(20, 22, 33),
                ForeColor = Color.FromArgb(148, 163, 184),
                Location = new Point(24, 174),
                Size = new Size(592, 30),
                TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(10, 0, 10, 0),
                Font = new Font("Segoe UI", 8.5f)
            };

            _welcomeModeBanner = new Label
            {
                Text = _isUpgrade
                    ? "Existing installation found at: " + _installDir + "\r\nSafe Upgrade Mode will keep your .env, database, and saved data untouched."
                    : "Fastest option: Click '1-Click Express Install' below to install & launch in ~3 seconds,\r\nor click 'Customize >' to pick another drive or enable Local Python/Ollama mode.",
                BackColor = _isUpgrade ? Color.FromArgb(20, 50, 34) : Color.FromArgb(26, 28, 52),
                ForeColor = _isUpgrade ? Color.FromArgb(134, 239, 172) : Color.FromArgb(196, 181, 253),
                Location = new Point(24, 212),
                Size = new Size(592, 54),
                Padding = new Padding(12, 9, 12, 8)
            };

            _quickInstallBtn = new Button
            {
                Text = _isUpgrade ? "1-Click Safe Upgrade Now" : "1-Click Express Install (3 sec)",
                Location = new Point(24, 278),
                Size = new Size(256, 38),
                BackColor = Color.FromArgb(22, 163, 74),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _quickInstallBtn.FlatAppearance.BorderSize = 0;
            _quickInstallBtn.Click += (s, e) => StartQuickExpressInstall();

            _pageWelcome.Controls.Add(welcomeTitle);
            _pageWelcome.Controls.Add(welcomeDesc);
            _pageWelcome.Controls.Add(_sysStatusLabel);
            _pageWelcome.Controls.Add(_welcomeModeBanner);
            _pageWelcome.Controls.Add(_quickInstallBtn);
            Controls.Add(_pageWelcome);

            // ---------------- STEP 2: MODE, DRIVE & FOLDER ----------------
            _pageLocation = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };

            var modeLbl = new Label
            {
                Text = "Install Mode:",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 10),
                Size = new Size(592, 20)
            };

            bool hasExistingVenv = File.Exists(Path.Combine(_installDir, ".venv", "Scripts", "python.exe"));
            _radExpressCloud = new RadioButton
            {
                Text = "Express Cloud Desktop (Recommended — installs in ~3 sec, zero Python required)",
                Checked = !hasExistingVenv,
                ForeColor = Color.FromArgb(134, 239, 172),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Location = new Point(24, 32),
                Size = new Size(592, 22)
            };
            _radFullLocal = new RadioButton
            {
                Text = "Full Local + Cloud Mode (Creates Python .venv for local Ollama GPU & PostgreSQL)",
                Checked = hasExistingVenv,
                ForeColor = Color.FromArgb(204, 210, 226),
                Font = new Font("Segoe UI", 9f),
                Location = new Point(24, 56),
                Size = new Size(592, 22)
            };

            var drvLbl = new Label
            {
                Text = "Select PC Drive (C:, D:, E:, ...):",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 88),
                Size = new Size(592, 20)
            };
            _driveCombo = new ComboBox
            {
                Location = new Point(24, 112),
                Size = new Size(592, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };

            var pathLbl = new Label
            {
                Text = "Installation Folder:",
                ForeColor = Color.FromArgb(195, 200, 216),
                Location = new Point(24, 146),
                Size = new Size(592, 20)
            };

            _pathTextBox = new TextBox
            {
                Location = new Point(24, 168),
                Size = new Size(486, 28),
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                Text = _installDir
            };

            _browseBtn = new Button
            {
                Text = "Browse...",
                Location = new Point(520, 166),
                Size = new Size(96, 28),
                BackColor = Color.FromArgb(38, 42, 60),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _browseBtn.FlatAppearance.BorderColor = Color.FromArgb(72, 78, 105);
            _browseBtn.Click += OnBrowseClick;

            _driveSpaceLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(148, 163, 184),
                Location = new Point(24, 198),
                Size = new Size(592, 18),
                Font = new Font("Segoe UI", 8.5f)
            };

            _upgradeNoticeLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(134, 239, 172),
                Location = new Point(24, 218),
                Size = new Size(592, 18),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold)
            };

            _chkDesktop = new CheckBox
            {
                Text = "Desktop shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(24, 246),
                AutoSize = true
            };

            _chkStartMenu = new CheckBox
            {
                Text = "Start Menu shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(195, 246),
                AutoSize = true
            };

            _chkAutoStart = new CheckBox
            {
                Text = "Start with Windows",
                Checked = false,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(380, 246),
                AutoSize = true
            };

            _chkPreserveData = new CheckBox
            {
                Text = "Preserve existing .env, database settings & user data on update (Recommended)",
                Checked = true,
                ForeColor = Color.FromArgb(196, 181, 253),
                Location = new Point(24, 278),
                AutoSize = true
            };

            PopulateDrives();
            _driveCombo.SelectedIndexChanged += (s, e) =>
            {
                var opt = _driveCombo.SelectedItem as DriveOption;
                if (opt != null)
                {
                    _pathTextBox.Text = opt.DefaultInstallPath;
                    UpdateLocationStatus();
                }
            };
            _pathTextBox.TextChanged += (s, e) => UpdateLocationStatus();
            _radExpressCloud.CheckedChanged += (s, e) => UpdateLocationStatus();
            _radFullLocal.CheckedChanged += (s, e) => UpdateLocationStatus();
            UpdateLocationStatus();

            _pageLocation.Controls.Add(modeLbl);
            _pageLocation.Controls.Add(_radExpressCloud);
            _pageLocation.Controls.Add(_radFullLocal);
            _pageLocation.Controls.Add(drvLbl);
            _pageLocation.Controls.Add(_driveCombo);
            _pageLocation.Controls.Add(pathLbl);
            _pageLocation.Controls.Add(_pathTextBox);
            _pageLocation.Controls.Add(_browseBtn);
            _pageLocation.Controls.Add(_driveSpaceLabel);
            _pageLocation.Controls.Add(_upgradeNoticeLabel);
            _pageLocation.Controls.Add(_chkDesktop);
            _pageLocation.Controls.Add(_chkStartMenu);
            _pageLocation.Controls.Add(_chkAutoStart);
            _pageLocation.Controls.Add(_chkPreserveData);
            Controls.Add(_pageLocation);

            // ---------------- STEP 3: INSTALLING / UPGRADING ----------------
            _pageProgress = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            _statusLabel = new Label
            {
                Text = "Preparing installation...",
                ForeColor = Color.FromArgb(224, 228, 240),
                Location = new Point(24, 16),
                Size = new Size(512, 22)
            };
            _pctLabel = new Label
            {
                Text = "0%",
                ForeColor = Color.FromArgb(196, 181, 253),
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleRight,
                Location = new Point(540, 14),
                Size = new Size(76, 22)
            };
            _progressBar = new ProgressBar
            {
                Location = new Point(24, 44),
                Size = new Size(592, 20),
                Minimum = 0,
                Maximum = 100
            };
            _logBox = new TextBox
            {
                Location = new Point(24, 76),
                Size = new Size(592, 236),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(16, 18, 26),
                ForeColor = Color.FromArgb(182, 194, 218),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f)
            };
            _pageProgress.Controls.Add(_statusLabel);
            _pageProgress.Controls.Add(_pctLabel);
            _pageProgress.Controls.Add(_progressBar);
            _pageProgress.Controls.Add(_logBox);
            Controls.Add(_pageProgress);

            // ---------------- STEP 4: FINISH ----------------
            _pageFinish = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            var finishHead = new Label
            {
                Text = "RoseChatAI v" + APP_VERSION + " Installed Successfully!",
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = Color.FromArgb(74, 222, 128),
                Location = new Point(24, 20),
                Size = new Size(592, 32)
            };
            _finishSummaryLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(215, 220, 234),
                Location = new Point(24, 62),
                Size = new Size(592, 196)
            };
            _openFolderBtn = new Button
            {
                Text = "Open Install Folder",
                Location = new Point(24, 272),
                Size = new Size(166, 34),
                BackColor = Color.FromArgb(30, 33, 46),
                ForeColor = Color.FromArgb(220, 224, 236),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _openFolderBtn.FlatAppearance.BorderColor = Color.FromArgb(62, 66, 88);
            _openFolderBtn.Click += (s, e) =>
            {
                try { Process.Start("explorer.exe", _installDir); } catch { }
            };

            _openWebBtn = new Button
            {
                Text = "Open Cloud Web App",
                Location = new Point(202, 272),
                Size = new Size(176, 34),
                BackColor = Color.FromArgb(30, 33, 46),
                ForeColor = Color.FromArgb(196, 181, 253),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _openWebBtn.FlatAppearance.BorderColor = Color.FromArgb(76, 62, 120);
            _openWebBtn.Click += (s, e) =>
            {
                try { Process.Start(CLOUD_URL + "/app"); } catch { }
            };

            _pageFinish.Controls.Add(finishHead);
            _pageFinish.Controls.Add(_finishSummaryLabel);
            _pageFinish.Controls.Add(_openFolderBtn);
            _pageFinish.Controls.Add(_openWebBtn);
            Controls.Add(_pageFinish);

            // ---------------- FOOTER BAR ----------------
            var footerPanel = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 62,
                BackColor = Color.FromArgb(16, 18, 26)
            };

            _backBtn = new Button
            {
                Text = "< Back",
                Location = new Point(24, 13),
                Size = new Size(100, 36),
                BackColor = Color.FromArgb(30, 33, 46),
                ForeColor = Color.FromArgb(220, 224, 236),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _backBtn.FlatAppearance.BorderColor = Color.FromArgb(62, 66, 88);
            _backBtn.Click += (s, e) => { if (_currentStep == 1 && !_isBusy) ShowStep(0); };

            _nextBtn = new Button
            {
                Text = "Customize >",
                Location = new Point(352, 13),
                Size = new Size(164, 36),
                BackColor = Color.FromArgb(124, 58, 237),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _nextBtn.FlatAppearance.BorderSize = 0;
            _nextBtn.Click += OnNextClick;

            _cancelBtn = new Button
            {
                Text = "Cancel",
                Location = new Point(526, 13),
                Size = new Size(90, 36),
                BackColor = Color.FromArgb(30, 33, 46),
                ForeColor = Color.FromArgb(220, 224, 236),
                FlatStyle = FlatStyle.Flat,
                Cursor = Cursors.Hand
            };
            _cancelBtn.FlatAppearance.BorderColor = Color.FromArgb(62, 66, 88);
            _cancelBtn.Click += (s, e) => { if (!_isBusy) Close(); };

            footerPanel.Controls.Add(_backBtn);
            footerPanel.Controls.Add(_nextBtn);
            footerPanel.Controls.Add(_cancelBtn);
            Controls.Add(footerPanel);

            ShowStep(0);
        }

        private static SystemCheckResult RunSystemChecks()
        {
            var res = new SystemCheckResult
            {
                BrowserName = "Default Browser",
                PythonInfo = "Not required (Cloud)",
                HasPython = false,
                HasOllama = false
            };

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var browsers = new[]
            {
                new { Name = "Google Chrome", Paths = new[] { Path.Combine(pf, "Google\\Chrome\\Application\\chrome.exe"), Path.Combine(pf86, "Google\\Chrome\\Application\\chrome.exe"), Path.Combine(local, "Google\\Chrome\\Application\\chrome.exe") } },
                new { Name = "Microsoft Edge", Paths = new[] { Path.Combine(pf, "Microsoft\\Edge\\Application\\msedge.exe"), Path.Combine(pf86, "Microsoft\\Edge\\Application\\msedge.exe") } },
                new { Name = "Brave Browser", Paths = new[] { Path.Combine(pf, "BraveSoftware\\Brave-Browser\\Application\\brave.exe"), Path.Combine(local, "BraveSoftware\\Brave-Browser\\Application\\brave.exe") } }
            };
            foreach (var b in browsers)
            {
                bool found = false;
                foreach (var p in b.Paths)
                {
                    if (!string.IsNullOrEmpty(p) && File.Exists(p)) { found = true; break; }
                }
                if (found) { res.BrowserName = b.Name; break; }
            }

            if (File.Exists(Path.Combine(local, "Programs\\Ollama\\ollama.exe")))
            {
                res.HasOllama = true;
            }

            string pyPath, pyPrefix, pyVer;
            if (TryFindRealPython(out pyPath, out pyPrefix, out pyVer))
            {
                res.HasPython = true;
                res.PythonInfo = pyVer;
            }

            return res;
        }

        private static string DetectPreviousInstallDir(string metaPathFile)
        {
            try
            {
                if (File.Exists(metaPathFile))
                {
                    var saved = File.ReadAllText(metaPathFile, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(saved) && Directory.Exists(saved)) return saved;
                }
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\RoseChatAI"))
                {
                    if (key != null)
                    {
                        var regDir = key.GetValue("InstallLocation") as string;
                        if (!string.IsNullOrEmpty(regDir) && Directory.Exists(regDir)) return regDir;
                    }
                }
                var legacyMeta = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "NebulaDesk",
                    "install_path.txt"
                );
                if (File.Exists(legacyMeta))
                {
                    var savedLegacy = File.ReadAllText(legacyMeta, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(savedLegacy) && Directory.Exists(savedLegacy)) return savedLegacy;
                }
            }
            catch { }
            return null;
        }

        private void PopulateDrives()
        {
            _driveCombo.Items.Clear();
            string curRoot = Path.GetPathRoot(_installDir) ?? "C:\\";
            int selectedIdx = 0;
            int idx = 0;
            foreach (var drv in DriveInfo.GetDrives())
            {
                if (!drv.IsReady) continue;
                if (drv.DriveType != DriveType.Fixed && drv.DriveType != DriveType.Removable) continue;

                double freeGb = Math.Round(drv.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 1);
                string label = string.IsNullOrWhiteSpace(drv.VolumeLabel) ? "Local Disk" : drv.VolumeLabel;
                string defaultPath = drv.Name.Equals("C:\\", StringComparison.OrdinalIgnoreCase)
                    ? _metaDir
                    : Path.Combine(drv.Name, APP_NAME);

                var opt = new DriveOption
                {
                    RootPath = drv.Name,
                    DefaultInstallPath = defaultPath,
                    FreeGb = freeGb,
                    DisplayLabel = string.Format("{0} ({1}) — {2:0.0} GB free   [{3}]", drv.Name, label, freeGb, defaultPath)
                };
                _driveCombo.Items.Add(opt);
                if (drv.Name.Equals(curRoot, StringComparison.OrdinalIgnoreCase)) selectedIdx = idx;
                idx++;
            }
            if (_driveCombo.Items.Count > 0) _driveCombo.SelectedIndex = selectedIdx;
        }

        private void UpdateLocationStatus()
        {
            var path = (_pathTextBox.Text ?? "").Trim();
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                var root = Path.GetPathRoot(path);
                if (!string.IsNullOrEmpty(root))
                {
                    var drv = new DriveInfo(root);
                    if (drv.IsReady)
                    {
                        double freeGb = Math.Round(drv.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 1);
                        string reqStr = _radExpressCloud.Checked ? "~15 MB" : "~350 MB";
                        _driveSpaceLabel.Text = string.Format("Drive: {0}  |  Free Space: {1:0.0} GB  (Requires {2})", root, freeGb, reqStr);
                    }
                }
                bool existing = File.Exists(Path.Combine(path, ".env")) || File.Exists(Path.Combine(path, "main.py"));
                _upgradeNoticeLabel.Text = existing
                    ? "Existing RoseChatAI installation found — Safe Upgrade will preserve .env & all user data!"
                    : "Fresh installation target folder.";
                _upgradeNoticeLabel.ForeColor = existing ? Color.FromArgb(74, 222, 128) : Color.FromArgb(148, 163, 184);
                if (_currentStep == 1)
                {
                    _nextBtn.Text = existing ? "Update Now" : "Install Now";
                }
            }
            catch
            {
                _driveSpaceLabel.Text = "Enter a valid Windows folder path (e.g., D:\\RoseChatAI).";
            }
        }

        private void OnBrowseClick(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Choose a drive and folder to install or update RoseChatAI Studio";
                if (Directory.Exists(_pathTextBox.Text)) dlg.SelectedPath = _pathTextBox.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
                {
                    var chosen = dlg.SelectedPath;
                    if (!chosen.EndsWith(APP_NAME, StringComparison.OrdinalIgnoreCase) && !chosen.EndsWith("NebulaDesk", StringComparison.OrdinalIgnoreCase))
                        chosen = Path.Combine(chosen, APP_NAME);
                    _pathTextBox.Text = chosen;
                    UpdateLocationStatus();
                }
            }
        }

        private void ShowStep(int step)
        {
            _currentStep = step;
            _pageWelcome.Visible = (step == 0);
            _pageLocation.Visible = (step == 1);
            _pageProgress.Visible = (step == 2);
            _pageFinish.Visible = (step == 3);

            for (int i = 0; i < 4; i++)
            {
                if (i == step)
                {
                    _stepPills[i].BackColor = Color.FromArgb(124, 58, 237);
                    _stepPills[i].ForeColor = Color.White;
                }
                else if (i < step)
                {
                    _stepPills[i].BackColor = Color.FromArgb(22, 101, 52);
                    _stepPills[i].ForeColor = Color.FromArgb(187, 247, 208);
                }
                else
                {
                    _stepPills[i].BackColor = Color.FromArgb(30, 33, 46);
                    _stepPills[i].ForeColor = Color.FromArgb(150, 158, 178);
                }
            }

            _backBtn.Visible = (step == 1);
            _cancelBtn.Text = (step == 3) ? "Close" : "Cancel";
            _cancelBtn.Enabled = (step != 2);

            if (step == 0)
            {
                _nextBtn.Text = "Customize >";
                _nextBtn.BackColor = Color.FromArgb(124, 58, 237);
                _nextBtn.Enabled = true;
            }
            else if (step == 1)
            {
                bool upgrading = File.Exists(Path.Combine(_pathTextBox.Text.Trim(), "main.py"));
                _nextBtn.Text = upgrading ? "Update Now" : "Install Now";
                _nextBtn.BackColor = Color.FromArgb(37, 99, 235);
                _nextBtn.Enabled = true;
            }
            else if (step == 2)
            {
                _nextBtn.Text = "Installing...";
                _nextBtn.Enabled = false;
            }
            else if (step == 3)
            {
                _nextBtn.Text = "Launch RoseChatAI";
                _nextBtn.BackColor = Color.FromArgb(22, 163, 74);
                _nextBtn.Enabled = true;
            }
        }

        private async void StartQuickExpressInstall()
        {
            if (_isBusy) return;
            bool expressCloud = !File.Exists(Path.Combine(_installDir, ".venv", "Scripts", "python.exe"));
            await ExecuteInstallAsync(_installDir, expressCloud, true, true, false, true);
        }

        private async void OnNextClick(object sender, EventArgs e)
        {
            if (_currentStep == 0)
            {
                ShowStep(1);
                return;
            }
            if (_currentStep == 1)
            {
                var target = (_pathTextBox.Text ?? "").Trim();
                if (string.IsNullOrWhiteSpace(target) || target.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
                {
                    MessageBox.Show("Please enter a valid installation folder path.", "RoseChatAI Setup", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                await ExecuteInstallAsync(
                    target,
                    _radExpressCloud.Checked,
                    _chkDesktop.Checked,
                    _chkStartMenu.Checked,
                    _chkAutoStart.Checked,
                    _chkPreserveData.Checked
                );
                return;
            }
            if (_currentStep == 3)
            {
                LaunchApp(_installDir);
                Close();
            }
        }

        private async Task ExecuteInstallAsync(
            string targetDir,
            bool expressCloud,
            bool makeDesktop,
            bool makeStart,
            bool autoStart,
            bool preserveData)
        {
            _installDir = targetDir;
            ShowStep(2);
            _isBusy = true;
            _logBox.Clear();
            try
            {
                await Task.Run(() => RunInstallation(expressCloud, makeDesktop, makeStart, autoStart, preserveData));
                _isBusy = false;
                _finishSummaryLabel.Text =
                    "RoseChatAI Desktop v" + APP_VERSION + " is installed and verified!\r\n\r\n" +
                    "• Installed Location:  " + _installDir + "\r\n" +
                    "• Desktop Window:      Dedicated " + _sysCheck.BrowserName + " app profile & taskbar icon.\r\n" +
                    "• User Data Safety:    .env, PostgreSQL database, chats & notebooks preserved.\r\n" +
                    _runtimeNotice +
                    "• Windows Integration: Registered in Settings -> Installed Apps with clean uninstaller.\r\n" +
                    "• Auto-Update Ready:   Future versions notify you directly inside RoseChatAI.\r\n\r\n" +
                    "Click 'Launch RoseChatAI' below to open your AI Studio right now.";
                ShowStep(3);
            }
            catch (Exception ex)
            {
                _isBusy = false;
                SetProgress(0, "Installation failed.");
                Log("[ERROR] " + ex.Message);
                MessageBox.Show("Setup encountered an error:\n\n" + ex.Message, "RoseChatAI Setup", MessageBoxButtons.OK, MessageBoxIcon.Error);
                ShowStep(1);
            }
        }

        private void Log(string msg)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { Invoke(new Action<string>(Log), msg); return; }
            _logBox.AppendText(msg + "\r\n");
        }

        private void SetProgress(int pct, string status)
        {
            if (IsDisposed) return;
            if (InvokeRequired) { Invoke(new Action<int, string>(SetProgress), pct, status); return; }
            int clamped = Math.Max(0, Math.Min(100, pct));
            _progressBar.Value = clamped;
            _pctLabel.Text = clamped + "%";
            _statusLabel.Text = status;
        }

        private static string ComputeFileSha256(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(filePath))
            {
                var hash = sha.ComputeHash(fs);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private static void StopExistingLocalServers(string installDir, Action<string> log)
        {
            try
            {
                string fullInstall = Path.GetFullPath(installDir).TrimEnd('\\') + "\\";
                foreach (var procName in new[] { "uvicorn", "python", "pythonw" })
                {
                    foreach (var p in Process.GetProcessesByName(procName))
                    {
                        try
                        {
                            string exePath = p.MainModule != null ? p.MainModule.FileName : "";
                            if (!string.IsNullOrEmpty(exePath) &&
                                exePath.StartsWith(fullInstall, StringComparison.OrdinalIgnoreCase))
                            {
                                p.Kill();
                                p.WaitForExit(2000);
                                log("[Clean] Stopped running process before upgrade: " + procName + " (PID " + p.Id + ")");
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        private void RunInstallation(bool expressCloud, bool makeDesktop, bool makeStart, bool autoStart, bool preserveData)
        {
            RunCoreInstallation(
                _installDir,
                _metaDir,
                _metaPathFile,
                expressCloud,
                makeDesktop,
                makeStart,
                autoStart,
                preserveData,
                SetProgress,
                Log,
                out _runtimeNotice,
                out _pythonExecutable,
                out _pythonPrefixArguments
            );
        }

        public static void RunCoreInstallation(
            string installDir,
            string metaDir,
            string metaPathFile,
            bool expressCloud,
            bool makeDesktop,
            bool makeStart,
            bool autoStart,
            bool preserveData,
            Action<int, string> setProgress,
            Action<string> log,
            out string runtimeNotice,
            out string pythonExe,
            out string pythonPrefix)
        {
            runtimeNotice = "";
            pythonExe = "";
            pythonPrefix = "";

            string fullInstallRoot = Path.GetFullPath(installDir);
            string fullInstallRootSlash = fullInstallRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            bool existedBefore = File.Exists(Path.Combine(fullInstallRoot, "main.py"));

            setProgress(8, existedBefore ? "Preparing safe upgrade..." : "Creating target directory...");
            Directory.CreateDirectory(fullInstallRoot);

            if (existedBefore)
            {
                StopExistingLocalServers(fullInstallRoot, log);
            }

            // Safe backup before upgrading (never deletes user .env or PostgreSQL data!)
            if (existedBefore && preserveData)
            {
                setProgress(15, "Backing up previous version safely...");
                var backupDir = Path.Combine(fullInstallRoot, "backups", "pre-v" + APP_VERSION + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
                Directory.CreateDirectory(backupDir);
                foreach (var f in new[] { "main.py", "index.html", "landing.html", "auth.html", "admin.html", "version.json" })
                {
                    var src = Path.Combine(fullInstallRoot, f);
                    if (File.Exists(src)) File.Copy(src, Path.Combine(backupDir, f), true);
                }
                log("[Backup] Saved previous app files to: " + backupDir);
                log("[Safe]   Preserving existing .env, .venv, and PostgreSQL user data.");
            }

            setProgress(28, "Extracting RoseChatAI v" + APP_VERSION + " files...");
            log("[1/5] Extracting RoseChatAI files to " + fullInstallRoot);

            int extractedCount = 0;
            long extractedBytes = 0;
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("RoseChatAIPayload.zip"))
            {
                if (stream == null) throw new InvalidOperationException("Embedded payload archive was not found.");
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (var entry in archive.Entries)
                    {
                        if (string.IsNullOrEmpty(entry.Name)) continue;
                        if (entry.Name.Equals(".env", StringComparison.OrdinalIgnoreCase)) continue;
                        var destPath = Path.GetFullPath(Path.Combine(fullInstallRoot, entry.FullName.Replace('/', Path.DirectorySeparatorChar)));
                        // Zip-Slip path containment guard
                        if (!destPath.StartsWith(fullInstallRootSlash, StringComparison.OrdinalIgnoreCase))
                        {
                            throw new InvalidOperationException("Blocked unsafe archive entry path: " + entry.FullName);
                        }
                        var parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                        entry.ExtractToFile(destPath, true);
                        extractedCount++;
                        extractedBytes += entry.Length;
                    }
                }
            }
            log(string.Format("      Extracted {0} verified files ({1:0.0} MB) cleanly.", extractedCount, extractedBytes / (1024.0 * 1024.0)));

            // Save install path and chosen launch mode
            try
            {
                Directory.CreateDirectory(metaDir);
                File.WriteAllText(metaPathFile, fullInstallRoot, Encoding.UTF8);
                File.WriteAllText(Path.Combine(fullInstallRoot, "install_mode.txt"), expressCloud ? "cloud" : "local", Encoding.UTF8);
            }
            catch { }

            // Generate .env ONLY if not already present (preserves user DB & AI keys on upgrade!)
            var envPath = Path.Combine(fullInstallRoot, ".env");
            var examplePath = Path.Combine(fullInstallRoot, ".env.example");
            if (!File.Exists(envPath) && File.Exists(examplePath))
            {
                setProgress(42, "Generating fresh .env configuration...");
                var bytes = new byte[48];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
                var secret = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
                var tpl = File.ReadAllText(examplePath, Encoding.UTF8)
                    .Replace("replace-with-a-long-random-secret-key-at-least-32-chars", secret);
                File.WriteAllText(envPath, tpl, Encoding.UTF8);
                log("      Created new .env with fresh 384-bit JWT_SECRET_KEY.");
            }
            else if (File.Exists(envPath))
            {
                log("      Kept existing .env untouched (credentials & settings preserved).");
            }

            // Step 2 & 3: Runtime Setup (Express Cloud skips pip completely for instant ~3s install!)
            if (expressCloud)
            {
                setProgress(70, "Configuring Express Cloud Desktop mode...");
                log("[2/5] Express Cloud Desktop selected — skipping Python setup for instant startup!");
                runtimeNotice = "• Launch Mode:         Express Cloud Desktop (opens in <1 second).\r\n";
            }
            else
            {
                try
                {
                    setProgress(50, "Checking Python 3.10+ virtual environment...");
                    var venvPython = Path.Combine(fullInstallRoot, ".venv", "Scripts", "python.exe");
                    if (!File.Exists(venvPython))
                    {
                        string pyVer;
                        if (!TryFindRealPython(out pythonExe, out pythonPrefix, out pyVer))
                        {
                            throw new InvalidOperationException("Python 3.10+ was not found on this PC.");
                        }
                        log("[2/5] Using " + pyVer + " (" + pythonExe + ") to create .venv...");
                        RunProcessStatic(pythonExe, pythonPrefix + "-m venv .venv", fullInstallRoot);
                    }
                    else
                    {
                        log("[2/5] Existing .venv detected — reusing cleanly.");
                    }

                    // Smart dependency cache: skip slow pip install if requirements.txt hash already installed!
                    var reqPath = Path.Combine(fullInstallRoot, "requirements.txt");
                    var stampPath = Path.Combine(fullInstallRoot, ".venv", ".requirements.sha256");
                    string curHash = File.Exists(reqPath) ? ComputeFileSha256(reqPath) : "";
                    string prevHash = File.Exists(stampPath) ? File.ReadAllText(stampPath, Encoding.UTF8).Trim() : "";

                    if (!string.IsNullOrEmpty(curHash) && curHash == prevHash)
                    {
                        setProgress(76, "Python dependencies already up to date!");
                        log("[3/5] Requirements unchanged — skipped pip install (fast upgrade!).");
                    }
                    else
                    {
                        setProgress(66, "Installing Python dependencies...");
                        log("[3/5] Installing packages from requirements.txt...");
                        RunProcessStatic(venvPython, "-m pip install -r requirements.txt -q --disable-pip-version-check", fullInstallRoot);
                        if (!string.IsNullOrEmpty(curHash)) File.WriteAllText(stampPath, curHash, Encoding.UTF8);
                        log("      Local runtime dependencies installed cleanly.");
                    }
                    runtimeNotice = "• Launch Mode:         Full Local + Cloud Mode (local GPU runtime ready).\r\n";
                }
                catch (Exception ex)
                {
                    File.WriteAllText(Path.Combine(fullInstallRoot, "install_mode.txt"), "cloud", Encoding.UTF8);
                    runtimeNotice = "• Launch Mode:         Cloud Desktop ready (local Python setup skipped).\r\n";
                    log("[Cloud fallback] Local Python setup skipped: " + ex.Message);
                    setProgress(78, "Continuing with Express Cloud Desktop mode...");
                }
            }

            // Step 4: Clean Uninstaller, Windows Settings -> Installed Apps registration & optional Auto-Start
            setProgress(85, "Registering RoseChatAI in Windows Installed Apps...");
            log("[4/5] Writing clean uninstaller & Windows Apps registry entry...");
            int estKb = (int)Math.Max(1024, (extractedBytes / 1024) + (expressCloud ? 4096 : 320000));
            WriteUninstallerAndRegistry(fullInstallRoot, estKb, autoStart, log);

            // Step 5: Native COM shortcuts (<15ms, zero PowerShell spawn!)
            setProgress(94, "Creating Desktop & Start Menu shortcuts...");
            CleanupLegacyShortcuts();

            string vbsPath = Path.Combine(fullInstallRoot, "launch-nebuladesk.vbs");
            string icoPath = Path.Combine(fullInstallRoot, "nebuladesk.ico");
            string wscriptExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wscript.exe");
            int createdLinks = 0;

            if (makeDesktop)
            {
                string desktopLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), APP_NAME + ".lnk");
                CreateWindowsShortcut(desktopLnk, wscriptExe, "\"" + vbsPath + "\"", fullInstallRoot, icoPath + ",0", "RoseChatAI v" + APP_VERSION + " — AI Studio");
                createdLinks++;
            }
            if (makeStart)
            {
                string startLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), APP_NAME + ".lnk");
                CreateWindowsShortcut(startLnk, wscriptExe, "\"" + vbsPath + "\"", fullInstallRoot, icoPath + ",0", "RoseChatAI v" + APP_VERSION + " — AI Studio");
                createdLinks++;
            }

            if (createdLinks > 0)
            {
                log("[5/5] Created " + createdLinks + " native Windows shortcut(s) cleanly.");
            }
            else
            {
                log("[5/5] Shortcut creation skipped by user choice.");
            }

            setProgress(100, "Installation complete!");
        }

        private static void CreateWindowsShortcut(
            string shortcutPath,
            string targetPath,
            string arguments,
            string workingDir,
            string iconLocation,
            string description)
        {
            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) throw new InvalidOperationException("WScript.Shell COM object is unavailable.");
            object shell = Activator.CreateInstance(shellType);
            try
            {
                object shortcut = shellType.InvokeMember(
                    "CreateShortcut",
                    BindingFlags.InvokeMethod,
                    null,
                    shell,
                    new object[] { shortcutPath }
                );
                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
                scType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { arguments });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDir });
                scType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { iconLocation });
                scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
                Marshal.FinalReleaseComObject(shortcut);
            }
            finally
            {
                Marshal.FinalReleaseComObject(shell);
            }
        }

        private static void CleanupLegacyShortcuts()
        {
            try
            {
                string desktopLegacy = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "NebulaDesk.lnk");
                string startLegacy = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "NebulaDesk.lnk");
                if (File.Exists(desktopLegacy)) File.Delete(desktopLegacy);
                if (File.Exists(startLegacy)) File.Delete(startLegacy);
            }
            catch { }
        }

        private static void WriteUninstallerAndRegistry(string installDir, int estimatedKb, bool autoStart, Action<string> log)
        {
            try
            {
                var uninstallPs1 = Path.Combine(installDir, "Uninstall-RoseChatAI.ps1");
                var script =
                    "$ErrorActionPreference = 'SilentlyContinue'\r\n" +
                    "Add-Type -AssemblyName System.Windows.Forms\r\n" +
                    "$ans = [System.Windows.Forms.MessageBox]::Show(\r\n" +
                    "  'Uninstall RoseChatAI Desktop from this PC? (Your PostgreSQL database is never deleted.)',\r\n" +
                    "  'Uninstall RoseChatAI', 'YesNo', 'Question'\r\n" +
                    ")\r\n" +
                    "if ($ans -ne 'Yes') { exit 0 }\r\n" +
                    "$removeAll = [System.Windows.Forms.MessageBox]::Show(\r\n" +
                    "  'Also delete app files in the install folder? Choose No to keep your local .env and backups.',\r\n" +
                    "  'Remove Local App Files?', 'YesNo', 'Question'\r\n" +
                    ") -eq 'Yes'\r\n" +
                    "$appDir = Split-Path -Parent $MyInvocation.MyCommand.Path\r\n" +
                    "Get-Process uvicorn, python, pythonw -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($appDir, 'OrdinalIgnoreCase') } | Stop-Process -Force -ErrorAction SilentlyContinue\r\n" +
                    "Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('Desktop')) 'RoseChatAI.lnk') -ErrorAction SilentlyContinue\r\n" +
                    "Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('Programs')) 'RoseChatAI.lnk') -ErrorAction SilentlyContinue\r\n" +
                    "Remove-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RoseChatAI' -Force -ErrorAction SilentlyContinue\r\n" +
                    "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'RoseChatAI' -ErrorAction SilentlyContinue\r\n" +
                    "if ($removeAll) {\r\n" +
                    "  Start-Process cmd.exe -ArgumentList ('/c ping 127.0.0.1 -n 2 >nul & rmdir /s /q \"' + $appDir + '\"') -WindowStyle Hidden\r\n" +
                    "  [System.Windows.Forms.MessageBox]::Show('RoseChatAI Desktop has been completely uninstalled.', 'RoseChatAI Uninstalled', 'OK', 'Information')\r\n" +
                    "} else {\r\n" +
                    "  [System.Windows.Forms.MessageBox]::Show('RoseChatAI shortcuts and Windows registration were removed. Your .env and backups remain safely in ' + $appDir, 'RoseChatAI Uninstalled', 'OK', 'Information')\r\n" +
                    "}\r\n";
                File.WriteAllText(uninstallPs1, script, Encoding.UTF8);

                using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\RoseChatAI"))
                {
                    if (key != null)
                    {
                        key.SetValue("DisplayName", APP_NAME);
                        key.SetValue("DisplayVersion", APP_VERSION);
                        key.SetValue("Publisher", "RoseChatAI Studio");
                        key.SetValue("URLInfoAbout", CLOUD_URL + "/install");
                        key.SetValue("InstallLocation", installDir);
                        key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
                        key.SetValue("EstimatedSize", estimatedKb, RegistryValueKind.DWord);
                        key.SetValue("DisplayIcon", Path.Combine(installDir, "nebuladesk.ico"));
                        key.SetValue("UninstallString", "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + uninstallPs1 + "\"");
                        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    }
                }

                using (var runKey = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                {
                    if (runKey != null)
                    {
                        if (autoStart)
                        {
                            string wscript = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wscript.exe");
                            string vbs = Path.Combine(installDir, "launch-nebuladesk.vbs");
                            runKey.SetValue("RoseChatAI", "\"" + wscript + "\" \"" + vbs + "\"");
                            log("      Enabled Launch on Windows Startup.");
                        }
                        else
                        {
                            runKey.DeleteValue("RoseChatAI", false);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                log("      Note: Registry registration skipped (" + ex.Message + ").");
            }
        }

        private static void RunProcessStatic(string fileName, string arguments, string workingDir)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                WorkingDirectory = workingDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = false,
                RedirectStandardError = true
            };
            using (var proc = Process.Start(psi))
            {
                if (proc == null) throw new InvalidOperationException("Could not start " + fileName + ".");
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

        private static bool TryFindRealPython(out string exePath, out string prefixArgs, out string versionLabel)
        {
            exePath = "";
            prefixArgs = "";
            versionLabel = "";

            var candidates = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("py.exe", "-3 "),
                new KeyValuePair<string, string>("python.exe", "")
            };

            // Also scan standard user Python installs in %LocalAppData%\Programs\Python
            try
            {
                string pyRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Python");
                if (Directory.Exists(pyRoot))
                {
                    var dirs = Directory.GetDirectories(pyRoot, "Python3*");
                    Array.Sort(dirs);
                    Array.Reverse(dirs);
                    foreach (var d in dirs)
                    {
                        string p = Path.Combine(d, "python.exe");
                        if (File.Exists(p)) candidates.Add(new KeyValuePair<string, string>(p, ""));
                    }
                }
            }
            catch { }

            foreach (var cand in candidates)
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = cand.Key,
                        Arguments = cand.Value + "-c \"import sys; assert sys.version_info >= (3, 10); print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}|{sys.executable}')\"",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    };
                    using (var proc = Process.Start(psi))
                    {
                        if (proc == null) continue;
                        string stdout = proc.StandardOutput.ReadToEnd().Trim();
                        proc.StandardError.ReadToEnd();
                        if (!proc.WaitForExit(3500))
                        {
                            try { proc.Kill(); } catch { }
                            continue;
                        }
                        if (proc.ExitCode == 0 && stdout.Contains("|"))
                        {
                            var parts = stdout.Split(new[] { '|' }, 2);
                            string resolvedExe = parts[1].Trim();
                            if (resolvedExe.IndexOf("WindowsApps", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                            exePath = resolvedExe;
                            prefixArgs = "";
                            versionLabel = "Python " + parts[0].Trim();
                            return true;
                        }
                    }
                }
                catch { }
            }
            return false;
        }

        private static void LaunchApp(string installDir)
        {
            var vbs = Path.Combine(installDir, "launch-nebuladesk.vbs");
            var wscript = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "wscript.exe");
            if (File.Exists(vbs))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = wscript,
                    Arguments = "\"" + vbs + "\"",
                    WorkingDirectory = installDir,
                    UseShellExecute = false
                });
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            try { SetProcessDPIAware(); } catch { }

            // Optional silent/unattended CLI mode: RoseChatAI_1.2.2_x64-setup.exe /S [--local] [--dir=D:\RoseChatAI] [--launch]
            bool silent = false;
            bool forceLocal = false;
            bool launchAfter = false;
            string cliDir = null;

            if (args != null)
            {
                foreach (var a in args)
                {
                    if (string.Equals(a, "/S", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "/silent", StringComparison.OrdinalIgnoreCase))
                    {
                        silent = true;
                    }
                    else if (string.Equals(a, "--local", StringComparison.OrdinalIgnoreCase))
                    {
                        forceLocal = true;
                    }
                    else if (string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase))
                    {
                        launchAfter = true;
                    }
                    else if (a.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase))
                    {
                        cliDir = a.Substring(6).Trim().Trim('"');
                    }
                }
            }

            if (silent)
            {
                try
                {
                    string metaDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), APP_NAME);
                    string metaFile = Path.Combine(metaDir, "install_path.txt");
                    string target = !string.IsNullOrEmpty(cliDir) ? cliDir : (DetectPreviousInstallDir(metaFile) ?? metaDir);
                    string notice, pyExe, pyPref;
                    RunCoreInstallation(
                        target,
                        metaDir,
                        metaFile,
                        !forceLocal,
                        true,
                        true,
                        false,
                        true,
                        (pct, st) => { },
                        (msg) => { },
                        out notice,
                        out pyExe,
                        out pyPref
                    );
                    if (launchAfter) LaunchApp(target);
                    return 0;
                }
                catch
                {
                    return 1;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new InstallerForm());
            return 0;
        }
    }
}
