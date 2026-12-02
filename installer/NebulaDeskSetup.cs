using System;
using System.Collections.Generic;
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
    public class DriveOption
    {
        public string RootPath { get; set; }
        public string DefaultInstallPath { get; set; }
        public string DisplayLabel { get; set; }
        public double FreeGb { get; set; }
        public override string ToString() { return DisplayLabel; }
    }

    public class InstallerForm : Form
    {
        private const string APP_VERSION = "1.2.2";
        private readonly string _metaDir;
        private readonly string _metaPathFile;

        private readonly Label _titleLabel;
        private readonly Label _subLabel;
        private readonly Label[] _stepPills = new Label[4];

        private readonly Panel _pageWelcome;
        private readonly Panel _pageLocation;
        private readonly Panel _pageProgress;
        private readonly Panel _pageFinish;

        // Step 1 controls
        private readonly Label _welcomeModeBanner;

        // Step 2 controls (Drive & Folder)
        private readonly ComboBox _driveCombo;
        private readonly TextBox _pathTextBox;
        private readonly Button _browseBtn;
        private readonly Label _driveSpaceLabel;
        private readonly Label _upgradeNoticeLabel;
        private readonly CheckBox _chkDesktop;
        private readonly CheckBox _chkStartMenu;
        private readonly CheckBox _chkPreserveData;

        // Step 3 controls (Progress)
        private readonly Label _statusLabel;
        private readonly ProgressBar _progressBar;
        private readonly TextBox _logBox;

        // Step 4 controls (Finish)
        private readonly Label _finishSummaryLabel;

        // Footer Wizard Buttons
        private readonly Button _backBtn;
        private readonly Button _nextBtn;
        private readonly Button _cancelBtn;

        private int _currentStep = 0; // 0=Welcome, 1=Drive/Folder, 2=Installing, 3=Finish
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
                "RoseChatAI"
            );
            _metaPathFile = Path.Combine(_metaDir, "install_path.txt");

            _installDir = DetectPreviousInstallDir() ?? _metaDir;
            _isUpgrade = File.Exists(Path.Combine(_installDir, ".env")) || File.Exists(Path.Combine(_installDir, "main.py"));

            Text = "RoseChatAI Setup Wizard v" + APP_VERSION;
            Size = new Size(600, 470);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(13, 14, 19);
            ForeColor = Color.FromArgb(244, 245, 250);
            Font = new Font("Segoe UI", 9.5f);

            try
            {
                Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            }
            catch { }

            // Header with Step Bar
            var headerPanel = new Panel
            {
                Dock = DockStyle.Top,
                Height = 112,
                BackColor = Color.FromArgb(20, 22, 31)
            };

            _titleLabel = new Label
            {
                Text = "RoseChatAI Studio Setup",
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(24, 16)
            };

            _subLabel = new Label
            {
                Text = "Version " + APP_VERSION + " — Step-by-step installer & safe zero-data-loss updater",
                Font = new Font("Segoe UI", 9f),
                ForeColor = Color.FromArgb(164, 170, 188),
                AutoSize = true,
                Location = new Point(26, 48)
            };

            headerPanel.Controls.Add(_titleLabel);
            headerPanel.Controls.Add(_subLabel);

            string[] stepNames = { "1. Welcome", "2. Choose Drive", "3. Install / Update", "4. Finish" };
            int pillX = 24;
            for (int i = 0; i < 4; i++)
            {
                var pill = new Label
                {
                    Text = stepNames[i],
                    AutoSize = false,
                    Size = new Size(126, 24),
                    TextAlign = ContentAlignment.MiddleCenter,
                    Location = new Point(pillX, 76),
                    Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                    BackColor = Color.FromArgb(30, 33, 46),
                    ForeColor = Color.FromArgb(150, 158, 178)
                };
                _stepPills[i] = pill;
                headerPanel.Controls.Add(pill);
                pillX += 134;
            }
            Controls.Add(headerPanel);

            // Content container (y=112..374)
            var bodyRect = new Rectangle(0, 112, 584, 260);

            // ---------------- STEP 1: WELCOME ----------------
            _pageWelcome = new Panel { Bounds = bodyRect, BackColor = BackColor };
            var welcomeTitle = new Label
            {
                Text = "Welcome to RoseChatAI Studio v" + APP_VERSION,
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 20),
                Size = new Size(536, 28)
            };
            var welcomeDesc = new Label
            {
                Text = "This wizard will install or safely upgrade RoseChatAI on any PC drive you choose.\r\n\r\n" +
                       "• Multi-language AI Chat, Studio Hubs & Admin Console (/admin)\r\n" +
                       "• Local Ollama GPU support + Markdown-safe Khmer Neural Bridge\r\n" +
                       "• Hosted Railway mode works even when Python, PostgreSQL, or Ollama is not installed\r\n" +
                       "• Safe Update Guarantee: Your .env, PostgreSQL database, accounts, chats,\r\n" +
                       "  and notebooks are NEVER deleted when updating to a new version.",
                ForeColor = Color.FromArgb(204, 210, 226),
                Location = new Point(24, 56),
                Size = new Size(536, 120)
            };
            _welcomeModeBanner = new Label
            {
                Text = _isUpgrade
                    ? "Existing installation detected at: " + _installDir + "\r\nSetup will run in SAFE UPGRADE MODE and preserve all your saved data."
                    : "Fresh installation ready. Click Next to pick your PC drive and folder.",
                BackColor = _isUpgrade ? Color.FromArgb(22, 52, 36) : Color.FromArgb(26, 30, 52),
                ForeColor = _isUpgrade ? Color.FromArgb(134, 239, 172) : Color.FromArgb(196, 181, 253),
                Location = new Point(24, 184),
                Size = new Size(536, 52),
                Padding = new Padding(12, 8, 12, 8)
            };
            _pageWelcome.Controls.Add(welcomeTitle);
            _pageWelcome.Controls.Add(welcomeDesc);
            _pageWelcome.Controls.Add(_welcomeModeBanner);
            Controls.Add(_pageWelcome);

            // ---------------- STEP 2: CHOOSE PC DRIVE & FOLDER ----------------
            _pageLocation = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            var drvLbl = new Label
            {
                Text = "Step 2: Select PC Drive (C:, D:, E:, ...)",
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 16),
                Size = new Size(536, 22)
            };
            _driveCombo = new ComboBox
            {
                Location = new Point(24, 44),
                Size = new Size(536, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };

            var pathLbl = new Label
            {
                Text = "Installation Folder (you can edit or browse any folder):",
                ForeColor = Color.FromArgb(195, 200, 216),
                Location = new Point(24, 82),
                Size = new Size(536, 20)
            };

            _pathTextBox = new TextBox
            {
                Location = new Point(24, 106),
                Size = new Size(430, 28),
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                Text = _installDir
            };

            _browseBtn = new Button
            {
                Text = "Browse...",
                Location = new Point(464, 104),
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
                Location = new Point(24, 138),
                Size = new Size(536, 20),
                Font = new Font("Segoe UI", 8.5f)
            };

            _upgradeNoticeLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(134, 239, 172),
                Location = new Point(24, 158),
                Size = new Size(536, 20),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold)
            };

            _chkDesktop = new CheckBox
            {
                Text = "Create Desktop shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(24, 184),
                AutoSize = true
            };

            _chkStartMenu = new CheckBox
            {
                Text = "Create Start Menu shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(220, 184),
                AutoSize = true
            };

            _chkPreserveData = new CheckBox
            {
                Text = "Keep existing .env, database settings & user data when updating (Recommended)",
                Checked = true,
                ForeColor = Color.FromArgb(196, 181, 253),
                Location = new Point(24, 214),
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
            UpdateLocationStatus();

            _pageLocation.Controls.Add(drvLbl);
            _pageLocation.Controls.Add(_driveCombo);
            _pageLocation.Controls.Add(pathLbl);
            _pageLocation.Controls.Add(_pathTextBox);
            _pageLocation.Controls.Add(_browseBtn);
            _pageLocation.Controls.Add(_driveSpaceLabel);
            _pageLocation.Controls.Add(_upgradeNoticeLabel);
            _pageLocation.Controls.Add(_chkDesktop);
            _pageLocation.Controls.Add(_chkStartMenu);
            _pageLocation.Controls.Add(_chkPreserveData);
            Controls.Add(_pageLocation);

            // ---------------- STEP 3: INSTALLING / UPGRADING ----------------
            _pageProgress = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            _statusLabel = new Label
            {
                Text = "Preparing installation...",
                ForeColor = Color.FromArgb(224, 228, 240),
                Location = new Point(24, 16),
                Size = new Size(536, 22)
            };
            _progressBar = new ProgressBar
            {
                Location = new Point(24, 44),
                Size = new Size(536, 18),
                Minimum = 0,
                Maximum = 100
            };
            _logBox = new TextBox
            {
                Location = new Point(24, 74),
                Size = new Size(536, 170),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.FromArgb(18, 19, 27),
                ForeColor = Color.FromArgb(182, 194, 218),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f)
            };
            _pageProgress.Controls.Add(_statusLabel);
            _pageProgress.Controls.Add(_progressBar);
            _pageProgress.Controls.Add(_logBox);
            Controls.Add(_pageProgress);

            // ---------------- STEP 4: FINISH ----------------
            _pageFinish = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            var finishHead = new Label
            {
                Text = "Installation / Update Complete!",
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = Color.FromArgb(74, 222, 128),
                Location = new Point(24, 24),
                Size = new Size(536, 32)
            };
            _finishSummaryLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(215, 220, 234),
                Location = new Point(24, 68),
                Size = new Size(536, 165)
            };
            _pageFinish.Controls.Add(finishHead);
            _pageFinish.Controls.Add(_finishSummaryLabel);
            Controls.Add(_pageFinish);

            // ---------------- FOOTER BAR ----------------
            var footerPanel = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 62,
                BackColor = Color.FromArgb(18, 20, 28)
            };

            _backBtn = new Button
            {
                Text = "< Back",
                Location = new Point(24, 12),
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
                Text = "Next >",
                Location = new Point(316, 12),
                Size = new Size(148, 36),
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
                Location = new Point(474, 12),
                Size = new Size(86, 36),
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

        private string DetectPreviousInstallDir()
        {
            try
            {
                if (File.Exists(_metaPathFile))
                {
                    var saved = File.ReadAllText(_metaPathFile, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(saved) && Directory.Exists(saved)) return saved;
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
                    : Path.Combine(drv.Name, "RoseChatAI");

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
                        _driveSpaceLabel.Text = string.Format("Selected Drive: {0}  |  Available Free Space: {1:0.0} GB  (Requires ~0.2 GB)", root, freeGb);
                    }
                }
                bool existing = File.Exists(Path.Combine(path, ".env")) || File.Exists(Path.Combine(path, "main.py"));
                _upgradeNoticeLabel.Text = existing
                    ? "Existing RoseChatAI installation found here — Safe Upgrade will preserve .env & all user data!"
                    : "Fresh installation target folder.";
                _upgradeNoticeLabel.ForeColor = existing ? Color.FromArgb(74, 222, 128) : Color.FromArgb(148, 163, 184);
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
                    if (!chosen.EndsWith("RoseChatAI", StringComparison.OrdinalIgnoreCase) && !chosen.EndsWith("NebulaDesk", StringComparison.OrdinalIgnoreCase))
                        chosen = Path.Combine(chosen, "RoseChatAI");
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
                _nextBtn.Text = "Next >";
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
                _nextBtn.Text = "Working...";
                _nextBtn.Enabled = false;
            }
            else if (step == 3)
            {
                _nextBtn.Text = "Launch RoseChatAI";
                _nextBtn.BackColor = Color.FromArgb(22, 163, 74);
                _nextBtn.Enabled = true;
            }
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
                _installDir = target;
                bool makeDesktop = _chkDesktop.Checked;
                bool makeStart = _chkStartMenu.Checked;
                bool preserveData = _chkPreserveData.Checked;

                ShowStep(2);
                _isBusy = true;
                _logBox.Clear();
                try
                {
                    await Task.Run(() => RunInstallation(makeDesktop, makeStart, preserveData));
                    _isBusy = false;
                    _finishSummaryLabel.Text =
                        "RoseChatAI Studio v" + APP_VERSION + " is ready!\r\n\r\n" +
                        "• Installed Location:  " + _installDir + "\r\n" +
                        "• User Data Safety:    .env, PostgreSQL database, chats & notebooks preserved.\r\n" +
                        _runtimeNotice +
                        "• Auto-Update Ready:   Future versions will alert you right inside the app.\r\n\r\n" +
                        "Click 'Launch RoseChatAI' below to open your AI Studio now.";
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
                return;
            }
            if (_currentStep == 3)
            {
                LaunchApp();
                Close();
            }
        }

        private void Log(string msg)
        {
            if (InvokeRequired) { Invoke(new Action<string>(Log), msg); return; }
            _logBox.AppendText(msg + "\r\n");
        }

        private void SetProgress(int pct, string status)
        {
            if (InvokeRequired) { Invoke(new Action<int, string>(SetProgress), pct, status); return; }
            _progressBar.Value = Math.Max(0, Math.Min(100, pct));
            _statusLabel.Text = status;
        }

        private void RunInstallation(bool makeDesktop, bool makeStart, bool preserveData)
        {
            bool existedBefore = File.Exists(Path.Combine(_installDir, "main.py"));
            SetProgress(10, existedBefore ? "Backing up previous version safely..." : "Creating target directory...");
            Directory.CreateDirectory(_installDir);

            // Safe backup before upgrading (never deletes user .env or PostgreSQL data!)
            if (existedBefore && preserveData)
            {
                var backupDir = Path.Combine(_installDir, "backups", "pre-v" + APP_VERSION + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
                Directory.CreateDirectory(backupDir);
                foreach (var f in new[] { "main.py", "index.html", "landing.html", "auth.html", "admin.html", "version.json" })
                {
                    var src = Path.Combine(_installDir, f);
                    if (File.Exists(src)) File.Copy(src, Path.Combine(backupDir, f), true);
                }
                Log("[Backup] Saved previous app files to: " + backupDir);
                Log("[Safe]   Preserving existing .env, .venv, and PostgreSQL user data.");
            }

            SetProgress(25, "Extracting RoseChatAI v" + APP_VERSION + " files...");
            Log("[1/4] Extracting RoseChatAI files to " + _installDir);

            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("RoseChatAIPayload.zip"))
            {
                if (stream == null) throw new InvalidOperationException("Embedded payload archive was not found.");
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (var entry in archive.Entries)
                    {
                        if (string.IsNullOrEmpty(entry.Name)) continue;
                        // Never overwrite private .env even if somehow present
                        if (entry.Name.Equals(".env", StringComparison.OrdinalIgnoreCase)) continue;
                        var destPath = Path.Combine(_installDir, entry.FullName.Replace('/', Path.DirectorySeparatorChar));
                        var parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                        entry.ExtractToFile(destPath, true);
                    }
                }
            }
            Log("      Extracted app files, Admin Dashboard, icon, and version metadata.");

            // Remember chosen install path so future upgrades auto-detect this drive
            try
            {
                Directory.CreateDirectory(_metaDir);
                File.WriteAllText(_metaPathFile, _installDir, Encoding.UTF8);
            }
            catch { }

            // Generate .env ONLY if not already present (preserves user DB & AI keys on upgrade!)
            var envPath = Path.Combine(_installDir, ".env");
            var examplePath = Path.Combine(_installDir, ".env.example");
            if (!File.Exists(envPath) && File.Exists(examplePath))
            {
                SetProgress(36, "Generating fresh .env configuration...");
                var bytes = new byte[48];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(bytes);
                var secret = Convert.ToBase64String(bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
                var tpl = File.ReadAllText(examplePath, Encoding.UTF8)
                    .Replace("replace-with-a-long-random-secret-key-at-least-32-chars", secret);
                File.WriteAllText(envPath, tpl, Encoding.UTF8);
                Log("      Created new .env with fresh JWT_SECRET_KEY.");
            }
            else if (File.Exists(envPath))
            {
                Log("      Kept existing .env untouched (all your credentials & settings preserved).");
            }

            // Local Python/Ollama mode is optional. If Python or dependency
            // installation is unavailable, finish the installation anyway so
            // the launcher can open the hosted Railway app securely.
            try
            {
                SetProgress(50, "Checking Python virtual environment...");
                var venvPython = Path.Combine(_installDir, ".venv", "Scripts", "python.exe");
                if (!File.Exists(venvPython))
                {
                    ResolvePythonLauncher();
                    Log("[2/4] Creating Python virtual environment (.venv)...");
                    RunPython("-m venv .venv", _installDir);
                }
                else
                {
                    Log("[2/4] Existing .venv detected — reusing cleanly.");
                }

                SetProgress(72, "Installing / updating Python dependencies...");
                Log("[3/4] Installing dependencies from requirements.txt...");
                RunProcess(venvPython, "-m pip install --upgrade pip -q", _installDir);
                RunProcess(venvPython, "-m pip install -r requirements.txt -q", _installDir);
                Log("      Local runtime dependencies ready.");
                _runtimeNotice = "• Local runtime: Python dependencies are ready.\r\n";
            }
            catch (Exception ex)
            {
                _runtimeNotice = "• Hosted mode: Ready; local Python setup was skipped.\r\n";
                Log("[Hosted mode] Local Python setup skipped: " + ex.Message);
                SetProgress(80, "Local runtime unavailable; continuing with hosted mode...");
            }

            // Shortcuts
            SetProgress(92, "Updating Desktop & Start Menu shortcuts...");
            var targetLinks = new List<string>();
            if (makeDesktop) targetLinks.Add("(Join-Path ([Environment]::GetFolderPath('Desktop')) 'RoseChatAI.lnk')");
            if (makeStart) targetLinks.Add("(Join-Path ([Environment]::GetFolderPath('Programs')) 'RoseChatAI.lnk')");

            if (targetLinks.Count > 0)
            {
                Log("[4/4] Creating shortcuts pointing to " + _installDir);
                var psScript =
                    "$Wsh = New-Object -ComObject WScript.Shell; " +
                    "$paths = @(" + string.Join(", ", targetLinks.ToArray()) + "); " +
                    "foreach ($p in $paths) { " +
                    "  $s = $Wsh.CreateShortcut($p); " +
                    "  $s.TargetPath = Join-Path $env:WINDIR 'System32\\wscript.exe'; " +
                    "  $s.Arguments = '\"' + (Join-Path '" + _installDir.Replace("'", "''") + "' 'launch-nebuladesk.vbs') + '\"'; " +
                    "  $s.WorkingDirectory = '" + _installDir.Replace("'", "''") + "'; " +
                    "  $s.IconLocation = (Join-Path '" + _installDir.Replace("'", "''") + "' 'nebuladesk.ico') + ',0'; " +
                    "  $s.Description = 'RoseChatAI v" + APP_VERSION + " — AI Studio'; " +
                    "  $s.Save(); " +
                    "}";
                RunProcess("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -Command \"" + psScript.Replace("\"", "\\\"") + "\"", _installDir);
                Log("      Shortcuts created successfully!");
            }
            else
            {
                Log("[4/4] Shortcut creation skipped by user choice.");
            }

            SetProgress(100, "Done!");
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
                // Do not pipe stdout without consuming it: pip can fill that
                // pipe and make the installer appear frozen. Errors are enough
                // for the user-facing failure message and log.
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

        private void ResolvePythonLauncher()
        {
            var candidates = new[]
            {
                new { FileName = "python.exe", Prefix = "" },
                new { FileName = "py.exe", Prefix = "-3 " }
            };

            foreach (var candidate in candidates)
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = candidate.FileName,
                        Arguments = candidate.Prefix + "--version",
                        WorkingDirectory = _installDir,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true
                    };
                    using (var proc = Process.Start(psi))
                    {
                        if (proc == null) continue;
                        proc.StandardOutput.ReadToEnd();
                        proc.StandardError.ReadToEnd();
                        proc.WaitForExit();
                        if (proc.ExitCode == 0)
                        {
                            _pythonExecutable = candidate.FileName;
                            _pythonPrefixArguments = candidate.Prefix;
                            Log("      Python launcher detected: " + candidate.FileName);
                            return;
                        }
                    }
                }
                catch { }
            }

            throw new InvalidOperationException(
                "Python 3 was not found. Install Python 3.11 or newer from python.org, " +
                "enable the Python launcher, then run this installer again."
            );
        }

        private void RunPython(string arguments, string workingDir)
        {
            if (string.IsNullOrEmpty(_pythonExecutable)) ResolvePythonLauncher();
            RunProcess(_pythonExecutable, _pythonPrefixArguments + arguments, workingDir);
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
