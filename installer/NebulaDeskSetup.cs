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
        private readonly CheckBox _chkPreserveData;

        // Step 3 controls (Progress)
        private readonly Label _statusLabel;
        private readonly ProgressBar _progressBar;
        private readonly TextBox _logBox;

        // Step 4 controls (Finish)
        private readonly Label _finishSummaryLabel;
        private readonly Button _openFolderBtn;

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
                "RoseChatAI"
            );
            _metaPathFile = Path.Combine(_metaDir, "install_path.txt");

            _installDir = DetectPreviousInstallDir() ?? _metaDir;
            _isUpgrade = File.Exists(Path.Combine(_installDir, ".env")) || File.Exists(Path.Combine(_installDir, "main.py"));

            Text = "RoseChatAI Setup Wizard v" + APP_VERSION;
            Size = new Size(620, 520);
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
                Text = "RoseChatAI Desktop Setup",
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                ForeColor = Color.White,
                AutoSize = true,
                Location = new Point(24, 16)
            };

            _subLabel = new Label
            {
                Text = "Version " + APP_VERSION + " — Fast 3-second Cloud install or Full Local GPU runtime",
                Font = new Font("Segoe UI", 9f),
                ForeColor = Color.FromArgb(164, 170, 188),
                AutoSize = true,
                Location = new Point(26, 48)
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
                    Size = new Size(131, 24),
                    TextAlign = ContentAlignment.MiddleCenter,
                    Location = new Point(pillX, 76),
                    Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                    BackColor = Color.FromArgb(30, 33, 46),
                    ForeColor = Color.FromArgb(150, 158, 178)
                };
                _stepPills[i] = pill;
                headerPanel.Controls.Add(pill);
                pillX += 139;
            }
            Controls.Add(headerPanel);

            // Content container
            var bodyRect = new Rectangle(0, 112, 604, 310);

            // ---------------- STEP 1: WELCOME ----------------
            _pageWelcome = new Panel { Bounds = bodyRect, BackColor = BackColor };
            var welcomeTitle = new Label
            {
                Text = "Welcome to RoseChatAI Studio v" + APP_VERSION,
                Font = new Font("Segoe UI", 12.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 20),
                Size = new Size(556, 28)
            };
            var welcomeDesc = new Label
            {
                Text = "Install or safely upgrade RoseChatAI on any Windows drive with zero data loss.\r\n\r\n" +
                       "• Express Cloud Desktop: Installs in ~3 seconds — opens instantly with zero Python setup\r\n" +
                       "• Full Local + Cloud Mode: Optional Python .venv for local Ollama GPU & PostgreSQL\r\n" +
                       "• Official Windows App Integration: Desktop & Start Menu icons + Installed Apps uninstaller\r\n" +
                       "• Safe Update Guarantee: Your .env, database, accounts, chats & notebooks stay 100% safe.",
                ForeColor = Color.FromArgb(204, 210, 226),
                Location = new Point(24, 58),
                Size = new Size(556, 132)
            };
            _welcomeModeBanner = new Label
            {
                Text = _isUpgrade
                    ? "Existing installation detected at: " + _installDir + "\r\nSetup will run in SAFE UPGRADE MODE and preserve all your saved data."
                    : "Ready to install! Click Next to pick Express Cloud (3 sec) or Full Local mode.",
                BackColor = _isUpgrade ? Color.FromArgb(22, 52, 36) : Color.FromArgb(26, 30, 52),
                ForeColor = _isUpgrade ? Color.FromArgb(134, 239, 172) : Color.FromArgb(196, 181, 253),
                Location = new Point(24, 206),
                Size = new Size(556, 56),
                Padding = new Padding(12, 10, 12, 8)
            };
            _pageWelcome.Controls.Add(welcomeTitle);
            _pageWelcome.Controls.Add(welcomeDesc);
            _pageWelcome.Controls.Add(_welcomeModeBanner);
            Controls.Add(_pageWelcome);

            // ---------------- STEP 2: MODE, DRIVE & FOLDER ----------------
            _pageLocation = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };

            var modeLbl = new Label
            {
                Text = "Install Mode:",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 12),
                Size = new Size(556, 20)
            };

            bool hasExistingVenv = File.Exists(Path.Combine(_installDir, ".venv", "Scripts", "python.exe"));
            _radExpressCloud = new RadioButton
            {
                Text = "Express Cloud Desktop (Recommended — installs in 3 sec, zero Python needed)",
                Checked = !hasExistingVenv,
                ForeColor = Color.FromArgb(134, 239, 172),
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Location = new Point(24, 34),
                Size = new Size(556, 22)
            };
            _radFullLocal = new RadioButton
            {
                Text = "Full Local + Cloud Mode (Installs local Python .venv for Ollama GPU / PostgreSQL)",
                Checked = hasExistingVenv,
                ForeColor = Color.FromArgb(204, 210, 226),
                Font = new Font("Segoe UI", 9f),
                Location = new Point(24, 58),
                Size = new Size(556, 22)
            };

            var drvLbl = new Label
            {
                Text = "Select PC Drive (C:, D:, E:, ...):",
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                ForeColor = Color.White,
                Location = new Point(24, 90),
                Size = new Size(556, 20)
            };
            _driveCombo = new ComboBox
            {
                Location = new Point(24, 114),
                Size = new Size(556, 28),
                DropDownStyle = ComboBoxStyle.DropDownList,
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat
            };

            var pathLbl = new Label
            {
                Text = "Installation Folder:",
                ForeColor = Color.FromArgb(195, 200, 216),
                Location = new Point(24, 148),
                Size = new Size(556, 20)
            };

            _pathTextBox = new TextBox
            {
                Location = new Point(24, 170),
                Size = new Size(450, 28),
                BackColor = Color.FromArgb(22, 24, 34),
                ForeColor = Color.White,
                BorderStyle = BorderStyle.FixedSingle,
                Text = _installDir
            };

            _browseBtn = new Button
            {
                Text = "Browse...",
                Location = new Point(484, 168),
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
                Location = new Point(24, 200),
                Size = new Size(556, 18),
                Font = new Font("Segoe UI", 8.5f)
            };

            _upgradeNoticeLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(134, 239, 172),
                Location = new Point(24, 220),
                Size = new Size(556, 18),
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold)
            };

            _chkDesktop = new CheckBox
            {
                Text = "Create Desktop shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(24, 246),
                AutoSize = true
            };

            _chkStartMenu = new CheckBox
            {
                Text = "Create Start Menu shortcut",
                Checked = true,
                ForeColor = Color.FromArgb(220, 224, 236),
                Location = new Point(230, 246),
                AutoSize = true
            };

            _chkPreserveData = new CheckBox
            {
                Text = "Preserve existing .env, database settings & user data on update (Recommended)",
                Checked = true,
                ForeColor = Color.FromArgb(196, 181, 253),
                Location = new Point(24, 274),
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
            _pageLocation.Controls.Add(_chkPreserveData);
            Controls.Add(_pageLocation);

            // ---------------- STEP 3: INSTALLING / UPGRADING ----------------
            _pageProgress = new Panel { Bounds = bodyRect, BackColor = BackColor, Visible = false };
            _statusLabel = new Label
            {
                Text = "Preparing installation...",
                ForeColor = Color.FromArgb(224, 228, 240),
                Location = new Point(24, 16),
                Size = new Size(556, 22)
            };
            _progressBar = new ProgressBar
            {
                Location = new Point(24, 44),
                Size = new Size(556, 20),
                Minimum = 0,
                Maximum = 100
            };
            _logBox = new TextBox
            {
                Location = new Point(24, 76),
                Size = new Size(556, 214),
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
                Text = "RoseChatAI Installed Successfully!",
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = Color.FromArgb(74, 222, 128),
                Location = new Point(24, 24),
                Size = new Size(556, 32)
            };
            _finishSummaryLabel = new Label
            {
                Text = "",
                ForeColor = Color.FromArgb(215, 220, 234),
                Location = new Point(24, 68),
                Size = new Size(556, 175)
            };
            _openFolderBtn = new Button
            {
                Text = "Open Install Folder",
                Location = new Point(24, 252),
                Size = new Size(156, 32),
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
            _pageFinish.Controls.Add(finishHead);
            _pageFinish.Controls.Add(_finishSummaryLabel);
            _pageFinish.Controls.Add(_openFolderBtn);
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
                Location = new Point(328, 12),
                Size = new Size(156, 36),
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
                Location = new Point(494, 12),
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
                        string reqStr = _radExpressCloud.Checked ? "~15 MB" : "~350 MB";
                        _driveSpaceLabel.Text = string.Format("Drive: {0}  |  Free Space: {1:0.0} GB  (Requires {2})", root, freeGb, reqStr);
                    }
                }
                bool existing = File.Exists(Path.Combine(path, ".env")) || File.Exists(Path.Combine(path, "main.py"));
                _upgradeNoticeLabel.Text = existing
                    ? "Existing RoseChatAI installation found — Safe Upgrade will preserve .env & all user data!"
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
                bool expressCloud = _radExpressCloud.Checked;
                bool makeDesktop = _chkDesktop.Checked;
                bool makeStart = _chkStartMenu.Checked;
                bool preserveData = _chkPreserveData.Checked;

                ShowStep(2);
                _isBusy = true;
                _logBox.Clear();
                try
                {
                    await Task.Run(() => RunInstallation(expressCloud, makeDesktop, makeStart, preserveData));
                    _isBusy = false;
                    _finishSummaryLabel.Text =
                        "RoseChatAI Desktop v" + APP_VERSION + " is ready to use!\r\n\r\n" +
                        "• Installed Location:  " + _installDir + "\r\n" +
                        "• User Data Safety:    .env, PostgreSQL database, chats & notebooks preserved.\r\n" +
                        _runtimeNotice +
                        "• Windows Integration: Registered in Installed Apps (Settings -> Apps).\r\n" +
                        "• Auto-Update Ready:   Future versions notify you right inside RoseChatAI.\r\n\r\n" +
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

        private static string ComputeFileSha256(string filePath)
        {
            using (var sha = SHA256.Create())
            using (var fs = File.OpenRead(filePath))
            {
                var hash = sha.ComputeHash(fs);
                return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
            }
        }

        private void RunInstallation(bool expressCloud, bool makeDesktop, bool makeStart, bool preserveData)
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

            SetProgress(28, "Extracting RoseChatAI v" + APP_VERSION + " files...");
            Log("[1/5] Extracting RoseChatAI files to " + _installDir);

            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("RoseChatAIPayload.zip"))
            {
                if (stream == null) throw new InvalidOperationException("Embedded payload archive was not found.");
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (var entry in archive.Entries)
                    {
                        if (string.IsNullOrEmpty(entry.Name)) continue;
                        if (entry.Name.Equals(".env", StringComparison.OrdinalIgnoreCase)) continue;
                        var destPath = Path.Combine(_installDir, entry.FullName.Replace('/', Path.DirectorySeparatorChar));
                        var parent = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                        entry.ExtractToFile(destPath, true);
                    }
                }
            }
            Log("      Extracted app files, Admin Dashboard, logo icons, and launcher.");

            // Save install path and chosen launch mode
            try
            {
                Directory.CreateDirectory(_metaDir);
                File.WriteAllText(_metaPathFile, _installDir, Encoding.UTF8);
                File.WriteAllText(Path.Combine(_installDir, "install_mode.txt"), expressCloud ? "cloud" : "local", Encoding.UTF8);
            }
            catch { }

            // Generate .env ONLY if not already present (preserves user DB & AI keys on upgrade!)
            var envPath = Path.Combine(_installDir, ".env");
            var examplePath = Path.Combine(_installDir, ".env.example");
            if (!File.Exists(envPath) && File.Exists(examplePath))
            {
                SetProgress(40, "Generating fresh .env configuration...");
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
                Log("      Kept existing .env untouched (credentials & settings preserved).");
            }

            // Step 2 & 3: Runtime Setup (Express Cloud skips pip completely for instant ~3s install!)
            if (expressCloud)
            {
                SetProgress(72, "Configuring instant Express Cloud Desktop mode...");
                Log("[2/5] Express Cloud Desktop selected — skipping local Python install for instant startup!");
                _runtimeNotice = "• Launch Mode:         Express Cloud Desktop (opens in <1 second).\r\n";
            }
            else
            {
                try
                {
                    SetProgress(50, "Checking Python virtual environment...");
                    var venvPython = Path.Combine(_installDir, ".venv", "Scripts", "python.exe");
                    if (!File.Exists(venvPython))
                    {
                        ResolvePythonLauncher();
                        Log("[2/5] Creating Python virtual environment (.venv)...");
                        RunPython("-m venv .venv", _installDir);
                    }
                    else
                    {
                        Log("[2/5] Existing .venv detected — reusing cleanly.");
                    }

                    // Smart dependency cache: skip slow pip install if requirements.txt hash already installed!
                    var reqPath = Path.Combine(_installDir, "requirements.txt");
                    var stampPath = Path.Combine(_installDir, ".venv", ".requirements.sha256");
                    string curHash = File.Exists(reqPath) ? ComputeFileSha256(reqPath) : "";
                    string prevHash = File.Exists(stampPath) ? File.ReadAllText(stampPath, Encoding.UTF8).Trim() : "";

                    if (!string.IsNullOrEmpty(curHash) && curHash == prevHash)
                    {
                        SetProgress(76, "Python dependencies already up to date!");
                        Log("[3/5] Requirements unchanged — skipped pip install (fast upgrade!).");
                    }
                    else
                    {
                        SetProgress(68, "Installing Python dependencies...");
                        Log("[3/5] Installing packages from requirements.txt...");
                        RunProcess(venvPython, "-m pip install -r requirements.txt -q --disable-pip-version-check", _installDir);
                        if (!string.IsNullOrEmpty(curHash)) File.WriteAllText(stampPath, curHash, Encoding.UTF8);
                        Log("      Local runtime dependencies installed cleanly.");
                    }
                    _runtimeNotice = "• Launch Mode:         Full Local + Cloud Mode (local runtime ready).\r\n";
                }
                catch (Exception ex)
                {
                    File.WriteAllText(Path.Combine(_installDir, "install_mode.txt"), "cloud", Encoding.UTF8);
                    _runtimeNotice = "• Launch Mode:         Cloud Desktop ready (local Python setup skipped).\r\n";
                    Log("[Cloud fallback] Local Python setup skipped: " + ex.Message);
                    SetProgress(78, "Continuing with Express Cloud Desktop mode...");
                }
            }

            // Step 4: Create clean Uninstaller & register in Windows Settings -> Installed Apps (HKCU, no UAC needed!)
            SetProgress(84, "Registering RoseChatAI in Windows Installed Apps...");
            Log("[4/5] Creating uninstaller & registering in Windows Apps...");
            WriteUninstallerAndRegistry();

            // Step 5: Shortcuts (and remove legacy NebulaDesk.lnk duplicates if present)
            SetProgress(92, "Creating Desktop & Start Menu shortcuts...");
            CleanupLegacyShortcuts();

            var targetLinks = new List<string>();
            if (makeDesktop) targetLinks.Add("(Join-Path ([Environment]::GetFolderPath('Desktop')) 'RoseChatAI.lnk')");
            if (makeStart) targetLinks.Add("(Join-Path ([Environment]::GetFolderPath('Programs')) 'RoseChatAI.lnk')");

            if (targetLinks.Count > 0)
            {
                Log("[5/5] Creating RoseChatAI shortcuts pointing to " + _installDir);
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
                Log("[5/5] Shortcut creation skipped by user choice.");
            }

            SetProgress(100, "Done!");
        }

        private void CleanupLegacyShortcuts()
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

        private void WriteUninstallerAndRegistry()
        {
            try
            {
                var uninstallPs1 = Path.Combine(_installDir, "Uninstall-RoseChatAI.ps1");
                var script =
                    "$ErrorActionPreference = 'SilentlyContinue'\r\n" +
                    "Add-Type -AssemblyName System.Windows.Forms\r\n" +
                    "$ans = [System.Windows.Forms.MessageBox]::Show('Remove RoseChatAI Desktop from this PC? (Your PostgreSQL database will remain untouched.)', 'Uninstall RoseChatAI', 'YesNo', 'Question')\r\n" +
                    "if ($ans -ne 'Yes') { exit 0 }\r\n" +
                    "$appDir = Split-Path -Parent $MyInvocation.MyCommand.Path\r\n" +
                    "Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('Desktop')) 'RoseChatAI.lnk') -ErrorAction SilentlyContinue\r\n" +
                    "Remove-Item -Force (Join-Path ([Environment]::GetFolderPath('Programs')) 'RoseChatAI.lnk') -ErrorAction SilentlyContinue\r\n" +
                    "Remove-Item -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RoseChatAI' -Force -ErrorAction SilentlyContinue\r\n" +
                    "[System.Windows.Forms.MessageBox]::Show('RoseChatAI shortcuts and registration have been removed. You can delete ' + $appDir + ' if you no longer need your local .env or backups.', 'RoseChatAI Uninstalled', 'OK', 'Information')\r\n";
                File.WriteAllText(uninstallPs1, script, Encoding.UTF8);

                using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\RoseChatAI"))
                {
                    if (key != null)
                    {
                        key.SetValue("DisplayName", "RoseChatAI");
                        key.SetValue("DisplayVersion", APP_VERSION);
                        key.SetValue("Publisher", "RoseChatAI Studio");
                        key.SetValue("InstallLocation", _installDir);
                        key.SetValue("DisplayIcon", Path.Combine(_installDir, "nebuladesk.ico"));
                        key.SetValue("UninstallString", "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + uninstallPs1 + "\"");
                        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    }
                }
            }
            catch (Exception ex)
            {
                Log("      Note: Registry registration skipped (" + ex.Message + ").");
            }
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
                "or choose Express Cloud Desktop mode."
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
