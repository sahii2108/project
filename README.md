# projectprint(r"""<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Static Malware Analyzer Dashboard</title>
    <!-- Google Fonts -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link
        href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;700&family=Outfit:wght@300;400;500;600;700&display=swap"
        rel="stylesheet">

    <style>
        :root {
            --bg-color: #0b0f19;
            --card-bg: rgba(17, 24, 39, 0.7);
            --card-border: rgba(255, 255, 255, 0.08);
            --accent-blue: #3b82f6;
            --accent-glow: rgba(59, 130, 246, 0.15);
            --text-main: #f3f4f6;
            --text-muted: #9ca3af;
            --color-safe: #10b981;
            --color-warn: #f59e0b;
            --color-danger: #ef4444;
            --color-info: #06b6d4;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: 'Outfit', sans-serif;
            -webkit-font-smoothing: antialiased;
        }

        body {
            background-color: var(--bg-color);
            color: var(--text-main);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            overflow-x: hidden;
            background-image:
                radial-gradient(circle at 10% 20%, rgba(59, 130, 246, 0.05) 0%, transparent 40%),
                radial-gradient(circle at 90% 80%, rgba(6, 182, 212, 0.05) 0%, transparent 40%);
        }

        header {
            padding: 24px 40px;
            border-bottom: 1px solid var(--card-border);
            backdrop-filter: blur(12px);
            background: rgba(11, 15, 25, 0.5);
            display: flex;
            justify-content: space-between;
            align-items: center;
            z-index: 10;
        }

        .logo-section {
            display: flex;
            align-items: center;
            gap: 12px;
        }

        .logo-icon {
            font-size: 28px;
            filter: drop-shadow(0 0 8px var(--accent-blue));
        }

        h1 {
            font-size: 22px;
            font-weight: 700;
            letter-spacing: -0.5px;
            background: linear-gradient(135deg, #ffffff 0%, #cbd5e1 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }

        .subtitle {
            font-size: 12px;
            color: var(--text-muted);
            font-weight: 400;
        }

        main {
            flex: 1;
            padding: 30px 40px;
            max-width: 1400px;
            width: 100%;
            margin: 0 auto;
            display: flex;
            flex-direction: column;
            gap: 30px;
        }

        /* Glassmorphic Card Styles */
        .card {
            background: var(--card-bg);
            border: 1px solid var(--card-border);
            border-radius: 16px;
            backdrop-filter: blur(12px);
            box-shadow: 0 8px 32px 0 rgba(0, 0, 0, 0.37);
            padding: 24px;
            transition: transform 0.3s ease, border-color 0.3s ease;
        }

        /* Uploader Area */
        .upload-container {
            position: relative;
            text-align: center;
            padding: 40px 20px;
            border: 2px dashed rgba(255, 255, 255, 0.15);
            border-radius: 16px;
            cursor: pointer;
            transition: all 0.3s ease;
            background: rgba(255, 255, 255, 0.01);
            overflow: hidden;
        }

        .upload-container:hover,
        .upload-container.dragover {
            border-color: var(--accent-blue);
            background: rgba(59, 130, 246, 0.03);
            box-shadow: inset 0 0 20px rgba(59, 130, 246, 0.05);
        }

        .upload-icon {
            font-size: 48px;
            margin-bottom: 16px;
            color: var(--accent-blue);
            transition: transform 0.3s ease;
        }

        .upload-container:hover .upload-icon {
            transform: translateY(-5px);
        }

        .upload-text {
            font-size: 16px;
            font-weight: 500;
            margin-bottom: 8px;
        }

        .upload-subtext {
            font-size: 13px;
            color: var(--text-muted);
        }

        #fileInput {
            display: none;
        }

        /* Progress Bar */
        .progress-container {
            display: none;
            margin-top: 20px;
            text-align: left;
        }

        .progress-info {
            display: flex;
            justify-content: space-between;
            font-size: 13px;
            margin-bottom: 8px;
        }

        .progress-track {
            height: 6px;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 10px;
            overflow: hidden;
        }

        .progress-bar {
            height: 100%;
            width: 0%;
            background: linear-gradient(90deg, var(--accent-blue) 0%, #06b6d4 100%);
            border-radius: 10px;
            transition: width 0.2s ease;
        }

        /* Dashboard grid layout */
        .dashboard-content {
            display: none;
            flex-direction: column;
            gap: 30px;
            animation: fadeIn 0.5s ease forwards;
        }

        @keyframes fadeIn {
            from {
                opacity: 0;
                transform: translateY(10px);
            }

            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        .grid-two-columns {
            display: grid;
            grid-template-columns: 1.2fr 0.8fr;
            gap: 30px;
        }

        @media (max-width: 1024px) {
            .grid-two-columns {
                grid-template-columns: 1fr;
            }
        }

        /* Metadata Column styles */
        .meta-list {
            display: flex;
            flex-direction: column;
            gap: 16px;
        }

        .meta-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding-bottom: 12px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.04);
        }

        .meta-item:last-child {
            border-bottom: none;
            padding-bottom: 0;
        }

        .meta-key {
            font-weight: 500;
            font-size: 14px;
            color: var(--text-muted);
        }

        .meta-value {
            font-weight: 600;
            font-size: 14px;
            text-align: right;
            max-width: 60%;
            word-break: break-all;
        }

        .hash-container {
            display: flex;
            align-items: center;
            gap: 8px;
            background: rgba(255, 255, 255, 0.03);
            padding: 4px 8px;
            border-radius: 6px;
            border: 1px solid rgba(255, 255, 255, 0.05);
        }

        .hash-text {
            font-family: 'Fira Code', monospace;
            font-size: 12px;
            color: var(--text-main);
        }

        .btn-copy {
            background: transparent;
            border: none;
            color: var(--accent-blue);
            cursor: pointer;
            font-size: 11px;
            font-weight: 600;
            padding: 2px 6px;
            border-radius: 4px;
            transition: all 0.2s ease;
        }

        .btn-copy:hover {
            background: rgba(59, 130, 246, 0.1);
        }

        /* Entropy Widgets */
        .entropy-widget-container {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            gap: 20px;
            height: 100%;
        }

        .gauge-container {
            position: relative;
            width: 150px;
            height: 150px;
        }

        .gauge-svg {
            transform: rotate(-90deg);
        }

        .gauge-bg-circle {
            fill: none;
            stroke: rgba(255, 255, 255, 0.05);
            stroke-width: 10;
        }

        .gauge-fill-circle {
            fill: none;
            stroke-width: 10;
            stroke-linecap: round;
            stroke-dasharray: 440;
            stroke-dashoffset: 440;
            transition: stroke-dashoffset 1s ease-in-out, stroke 1s ease-in-out;
        }

        .gauge-text {
            position: absolute;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            text-align: center;
        }

        .gauge-value {
            font-size: 28px;
            font-weight: 700;
            color: var(--text-main);
            line-height: 1;
        }

        .gauge-label {
            font-size: 11px;
            color: var(--text-muted);
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-top: 4px;
        }

        .entropy-status {
            font-size: 14px;
            font-weight: 600;
            text-align: center;
            padding: 8px 16px;
            border-radius: 20px;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.05);
        }

        /* Warnings Panel */
        .warning-panel {
            border-left-width: 4px;
            display: flex;
            flex-direction: column;
            gap: 12px;
            margin-top: 10px;
        }

        .warning-panel.safe {
            border-left-color: var(--color-safe);
            background: rgba(16, 185, 129, 0.03);
        }

        .warning-panel.warn {
            border-left-color: var(--color-warn);
            background: rgba(245, 158, 11, 0.03);
        }

        .warning-panel.danger {
            border-left-color: var(--color-danger);
            background: rgba(239, 68, 68, 0.03);
        }

        .warning-panel.info {
            border-left-color: var(--accent-blue);
            background: rgba(59, 130, 246, 0.03);
        }

        .warning-header {
            font-size: 15px;
            font-weight: 600;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .warning-list {
            list-style: none;
            display: flex;
            flex-direction: column;
            gap: 8px;
            padding-left: 4px;
        }

        .warning-list li {
            font-size: 13.5px;
            line-height: 1.5;
            color: #d1d5db;
        }

        /* Detailed Tabs System */
        .tabs-header {
            display: flex;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            margin-bottom: 20px;
            overflow-x: auto;
            gap: 8px;
        }

        .tab-btn {
            background: transparent;
            border: none;
            padding: 12px 20px;
            color: var(--text-muted);
            font-size: 14px;
            font-weight: 500;
            cursor: pointer;
            transition: all 0.2s ease;
            border-bottom: 2px solid transparent;
            white-space: nowrap;
        }

        .tab-btn:hover {
            color: var(--text-main);
        }

        .tab-btn.active {
            color: var(--accent-blue);
            border-bottom-color: var(--accent-blue);
            font-weight: 600;
        }

        .tab-pane {
            display: none;
            animation: fadeIn 0.3s ease forwards;
        }

        .tab-pane.active {
            display: block;
        }

        /* Monospace tables & lists */
        .table-responsive {
            width: 100%;
            overflow-x: auto;
            border-radius: 8px;
            border: 1px solid rgba(255, 255, 255, 0.05);
        }

        table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-family: 'Fira Code', monospace;
            font-size: 13px;
        }

        th {
            background: rgba(255, 255, 255, 0.02);
            color: var(--text-muted);
            font-weight: 500;
            padding: 12px 16px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.08);
            font-family: 'Outfit', sans-serif;
            font-size: 13px;
        }

        td {
            padding: 12px 16px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.04);
            color: #e5e7eb;
        }

        tr:last-child td {
            border-bottom: none;
        }

        tr.row-warning {
            background: rgba(245, 158, 11, 0.02);
        }

        tr.row-danger {
            background: rgba(239, 68, 68, 0.03);
        }

        /* Highlights for table elements */
        .entropy-pill {
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-weight: 600;
            font-size: 12px;
        }

        .entropy-pill.danger {
            background: rgba(239, 68, 68, 0.15);
            color: #f87171;
            border: 1px solid rgba(239, 68, 68, 0.3);
        }

        .entropy-pill.warn {
            background: rgba(245, 158, 11, 0.15);
            color: #fbbf24;
            border: 1px solid rgba(245, 158, 11, 0.3);
        }

        .entropy-pill.safe {
            background: rgba(16, 185, 129, 0.15);
            color: #34d399;
            border: 1px solid rgba(16, 185, 129, 0.3);
        }

        /* API specific table styling */
        .api-item {
            display: flex;
            flex-direction: column;
            gap: 4px;
        }

        .api-name {
            font-weight: 600;
        }

        .api-name.suspicious {
            color: #f87171;
            display: flex;
            align-items: center;
            gap: 6px;
        }

        .api-desc {
            font-size: 11px;
            color: var(--text-muted);
            font-family: 'Outfit', sans-serif;
        }

        .badge-suspicious {
            background: rgba(239, 68, 68, 0.15);
            color: #f87171;
            border: 1px solid rgba(239, 68, 68, 0.3);
            font-size: 10px;
            padding: 1px 6px;
            border-radius: 4px;
            font-family: 'Outfit', sans-serif;
            font-weight: 600;
        }

        /* Filters & Search Row */
        .filter-row {
            display: flex;
            gap: 16px;
            margin-bottom: 16px;
            align-items: center;
            flex-wrap: wrap;
        }

        .search-input {
            flex: 1;
            min-width: 250px;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 8px;
            padding: 10px 16px;
            color: var(--text-main);
            font-size: 14px;
            outline: none;
            transition: border-color 0.2s ease;
        }

        .search-input:focus {
            border-color: var(--accent-blue);
        }

        .checkbox-container {
            display: flex;
            align-items: center;
            gap: 8px;
            cursor: pointer;
            font-size: 13.5px;
            color: var(--text-muted);
            user-select: none;
        }

        .checkbox-container input {
            cursor: pointer;
            accent-color: var(--accent-blue);
            width: 16px;
            height: 16px;
        }

        .checkbox-container:hover {
            color: var(--text-main);
        }

        .results-count {
            font-size: 12.5px;
            color: var(--text-muted);
            margin-left: auto;
        }

        .truncated-notice {
            padding: 16px;
            text-align: center;
            color: var(--color-warn);
            font-weight: 500;
            background: rgba(245, 158, 11, 0.03);
            border-top: 1px solid rgba(245, 158, 11, 0.1);
            font-size: 13px;
        }

        /* Status empty states */
        .empty-state {
            padding: 40px;
            text-align: center;
            color: var(--text-muted);
            font-style: italic;
        }

        footer {
            padding: 24px 40px;
            text-align: center;
            font-size: 12px;
            color: var(--text-muted);
            border-top: 1px solid var(--card-border);
            margin-top: 40px;
        }
    </style>
</head>

<body>

    <header>
        <div class="logo-section">
            <div class="logo-icon">🛡️</div>
            <div>
                <h1>Static Malware Analyzer</h1>
                <div class="subtitle">Automated Indicator Threat Detector Dashboard</div>
            </div>
        </div>
    </header>

    <main>
        <!-- Dynamic File Drag & Drop Upload Zone -->
        <div class="card" id="uploadCard">
            <div class="upload-container" id="dropZone">
                <div class="upload-icon">📥</div>
                <div class="upload-text">Drag and drop file here or click to browse</div>
                <div class="upload-subtext">Supports Windows PE (EXE/DLL/SYS) and arbitrary code binaries</div>
                <input type="file" id="fileInput">
            </div>

            <!-- Upload progress bar -->
            <div class="progress-container" id="progressContainer">
                <div class="progress-info">
                    <span id="progressStatus">Uploading and analyzing...</span>
                    <span id="progressPercent">0%</span>
                </div>
                <div class="progress-track">
                    <div class="progress-bar" id="progressBar"></div>
                </div>
            </div>
        </div>

        <!-- Analyzer Results Panel Grid -->
        <div class="dashboard-content" id="dashboardContent">

            <div class="grid-two-columns">
                <!-- Metadata Details -->
                <div class="card">
                    <div class="meta-list">
                        <h3 style="font-size: 16px; font-weight: 700; margin-bottom: 8px; color: var(--accent-blue);">
                            File Information</h3>
                        <div class="meta-item">
                            <span class="meta-key">File Name</span>
                            <span class="meta-value" id="metaName" style="font-weight: 700; color: #fff;">N/A</span>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">File Size</span>
                            <span class="meta-value" id="metaSize">N/A</span>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">Detected Type</span>
                            <span class="meta-value" id="metaType">N/A</span>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">MIME Type</span>
                            <span class="meta-value" id="metaMime">N/A</span>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">MD5 Hash</span>
                            <div class="hash-container">
                                <span class="hash-text" id="hashMd5">N/A</span>
                                <button class="btn-copy" onclick="copyToClipboard('hashMd5', this)">Copy</button>
                            </div>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">SHA-1 Hash</span>
                            <div class="hash-container">
                                <span class="hash-text" id="hashSha1">N/A</span>
                                <button class="btn-copy" onclick="copyToClipboard('hashSha1', this)">Copy</button>
                            </div>
                        </div>
                        <div class="meta-item">
                            <span class="meta-key">SHA-256 Hash</span>
                            <div class="hash-container">
                                <span class="hash-text" id="hashSha256">N/A</span>
                                <button class="btn-copy" onclick="copyToClipboard('hashSha256', this)">Copy</button>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Shannon Entropy Gauge -->
                <div class="card">
                    <div class="entropy-widget-container">
                        <h3
                            style="font-size: 16px; font-weight: 700; align-self: flex-start; color: var(--accent-blue);">
                            Shannon Entropy</h3>

                        <div class="gauge-container">
                            <svg class="gauge-svg" width="150" height="150" viewBox="0 0 150 150">
                                <circle class="gauge-bg-circle" cx="75" cy="75" r="70"></circle>
                                <circle class="gauge-fill-circle" id="entropyCircle" cx="75" cy="75" r="70"></circle>
                            </svg>
                            <div class="gauge-text">
                                <div class="gauge-value" id="entropyValue">0.00</div>
                                <div class="gauge-label">Score</div>
                            </div>
                        </div>

                        <div class="entropy-status" id="entropyStatus">No File Loaded</div>
                    </div>
                </div>
            </div>

            <!-- Threat warning indicator alerts panel -->
            <div class="card warning-panel" id="warningPanel">
                <div class="warning-header" id="warningHeader">
                    <span id="warningIcon">✅</span>
                    <span id="warningTitle">Analysis Summary Status</span>
                </div>
                <ul class="warning-list" id="warningList">
                    <li>No warning indicators detected.</li>
                </ul>
            </div>

            <!-- Detailed tabs container -->
            <div class="card">
                <div class="tabs-header">
                    <button class="tab-btn active" onclick="switchTab(event, 'tabSections')">PE Sections</button>
                    <button class="tab-btn" onclick="switchTab(event, 'tabImports')">PE Imports</button>
                    <button class="tab-btn" onclick="switchTab(event, 'tabExports')">PE Exports</button>
                    <button class="tab-btn" onclick="switchTab(event, 'tabStrings')">Extracted Strings</button>
                </div>

                <!-- PE Sections Tab -->
                <div class="tab-pane active" id="tabSections">
                    <div class="table-responsive">
                        <table id="sectionsTable">
                            <thead>
                                <tr>
                                    <th>Name</th>
                                    <th>Virtual Address</th>
                                    <th>Virtual Size</th>
                                    <th>Raw Size</th>
                                    <th>Entropy</th>
                                    <th>Characteristics</th>
                                </tr>
                            </thead>
                            <tbody id="sectionsBody">
                                <tr>
                                    <td colspan="6" class="empty-state">No PE sections analyzed.</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- PE Imports Tab -->
                <div class="tab-pane" id="tabImports">
                    <div class="filter-row">
                        <input type="text" class="search-input" id="importsSearch"
                            placeholder="Search imports or DLLs...">
                        <label class="checkbox-container">
                            <input type="checkbox" id="importsSuspCheckbox" checked>
                            Show Suspicious APIs Only
                        </label>
                        <span class="results-count" id="importsCount">Matches: 0</span>
                    </div>
                    <div class="table-responsive">
                        <table id="importsTable">
                            <thead>
                                <tr>
                                    <th style="width: 250px;">Imported DLL</th>
                                    <th>Function / API Address Call</th>
                                </tr>
                            </thead>
                            <tbody id="importsBody">
                                <tr>
                                    <td colspan="2" class="empty-state">No PE imports analyzed.</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- PE Exports Tab -->
                <div class="tab-pane" id="tabExports">
                    <div class="filter-row">
                        <input type="text" class="search-input" id="exportsSearch" placeholder="Search exports...">
                        <span class="results-count" id="exportsCount">Matches: 0</span>
                    </div>
                    <div class="table-responsive">
                        <table id="exportsTable">
                            <thead>
                                <tr>
                                    <th>Exported Function</th>
                                    <th>Offset Address</th>
                                </tr>
                            </thead>
                            <tbody id="exportsBody">
                                <tr>
                                    <td colspan="2" class="empty-state">No PE exports analyzed.</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>

                <!-- Extracted Strings Tab -->
                <div class="tab-pane" id="tabStrings">
                    <div class="filter-row">
                        <input type="text" class="search-input" id="stringsSearch" placeholder="Search strings...">
                        <span class="results-count" id="stringsCount">Matches: 0</span>
                    </div>
                    <div class="table-responsive">
                        <table id="stringsTable">
                            <thead>
                                <tr>
                                    <th style="width: 180px;">Offset Address</th>
                                    <th style="width: 140px;">Encoding Type</th>
                                    <th>String Value</th>
                                </tr>
                            </thead>
                            <tbody id="stringsBody">
                                <tr>
                                    <td colspan="3" class="empty-state">No strings extracted.</td>
                                </tr>
                            </tbody>
                        </table>
                        <div class="truncated-notice" id="stringsTruncatedNotice" style="display: none;">
                            ... Showing first 1000 strings to maintain dashboard performance. Use search filter to find
                            specific matches ...
                        </div>
                    </div>
                </div>

            </div>

        </div>
    </main>

    <footer>
        🛡️ Static Malware Analyzer Web GUI Dashboard — Built with pure HTML/CSS/JS & Python Flask Backend.
    </footer>

    <script>
        // Global variables to store analysis results
        let currentResults = null;

        // Uploader DOM selectors
        const dropZone = document.getElementById('dropZone');
        const fileInput = document.getElementById('fileInput');
        const progressContainer = document.getElementById('progressContainer');
        const progressBar = document.getElementById('progressBar');
        const progressStatus = document.getElementById('progressStatus');
        const progressPercent = document.getElementById('progressPercent');
        const dashboardContent = document.getElementById('dashboardContent');

        // Setup dropzone click event
        dropZone.addEventListener('click', () => fileInput.click());

        // Setup file select event
        fileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                handleFileUpload(e.target.files[0]);
            }
        });

        // Setup drag & drop listeners
        dropZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropZone.classList.add('dragover');
        });

        dropZone.addEventListener('dragleave', () => {
            dropZone.classList.remove('dragover');
        });

        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.classList.remove('dragover');
            if (e.dataTransfer.files.length > 0) {
                handleFileUpload(e.dataTransfer.files[0]);
            }
        });

        // Handle File Upload and Analysis Call
        function handleFileUpload(file) {
            // Show progress bar
            progressContainer.style.display = 'block';
            progressBar.style.width = '0%';
            progressBar.style.background = 'linear-gradient(90deg, var(--accent-blue) 0%, #06b6d4 100%)';
            progressPercent.innerText = '0%';
            progressStatus.innerText = `Uploading and analyzing ${file.name}...`;

            const formData = new FormData();
            formData.append('file', file);

            const xhr = new XMLHttpRequest();
            xhr.open('POST', '/analyze', true);

            // Track upload progress
            xhr.upload.onprogress = function (e) {
                if (e.lengthComputable) {
                    const percent = Math.round((e.loaded / e.total) * 90); // Cap upload at 90% until backend returns
                    progressBar.style.width = `${percent}%`;
                    progressPercent.innerText = `${percent}%`;
                }
            };

            xhr.onload = function () {
                if (xhr.status === 200) {
                    progressBar.style.width = '100%';
                    progressPercent.innerText = '100%';
                    progressStatus.innerText = 'Analysis complete!';

                    try {
                        const results = JSON.parse(xhr.responseText);
                        setTimeout(() => {
                            progressContainer.style.display = 'none';
                            displayResults(results);
                        }, 500);
                    } catch (err) {
                        showUploadError('Error parsing analysis response.');
                    }
                } else {
                    let errMsg = 'Failed to analyze file.';
                    try {
                        const res = JSON.parse(xhr.responseText);
                        if (res.error) errMsg = res.error;
                    } catch (e) { }
                    showUploadError(errMsg);
                }
            };

            xhr.onerror = function () {
                showUploadError('Network error occurred during analysis.');
            };

            xhr.send(formData);
        }

        function showUploadError(message) {
            progressBar.style.width = '100%';
            progressBar.style.background = 'var(--color-danger)';
            progressStatus.innerText = `❌ Error: ${message}`;
            progressPercent.innerText = 'Error';
        }

        // Render analysis results to Dashboard UI
        function displayResults(results) {
            currentResults = results;
            dashboardContent.style.display = 'flex';

            // 1. File Metadata
            document.getElementById('metaName').innerText = results.file_path;
            document.getElementById('metaSize').innerText = formatBytes(results.file_size) + ` (${results.file_size} bytes)`;
            document.getElementById('metaType').innerText = results.magic_desc;
            document.getElementById('metaMime').innerText = results.mime_type;

            document.getElementById('hashMd5').innerText = results.hashes.md5;
            document.getElementById('hashSha1').innerText = results.hashes.sha1;
            document.getElementById('hashSha256').innerText = results.hashes.sha256;

            // 2. Shannon Entropy Gauge update
            const entropy = results.entropy;
            document.getElementById('entropyValue').innerText = entropy.toFixed(4);

            // Circ calculations: Circle radius is 70, so circumference is 2 * PI * r = ~439.82
            const circ = 439.82;
            const strokeDashoffset = circ - (entropy / 8.0) * circ;
            const circle = document.getElementById('entropyCircle');
            circle.style.strokeDashoffset = strokeDashoffset;

            // Color ring based on severity
            let statusText = 'Normal';
            let entropyColor = 'var(--color-safe)';
            if (entropy > 7.2) {
                statusText = 'Extremely High (Compressed/Packed)';
                entropyColor = 'var(--color-danger)';
            } else if (entropy > 6.0) {
                statusText = 'Moderately High (Compressed)';
                entropyColor = 'var(--color-warn)';
            } else {
                statusText = 'Normal Plain Code / Text';
                entropyColor = 'var(--color-safe)';
            }
            circle.style.stroke = entropyColor;
            document.getElementById('entropyStatus').innerText = statusText;
            document.getElementById('entropyStatus').style.color = entropyColor;
            document.getElementById('entropyValue').style.color = entropyColor;

            // 3. Populate warning and threat panels
            populateWarnings(results);

            // 4. Populate tabs
            populateSections(results);
            updateImportsView();
            updateExportsView();
            updateStringsView();
        }

        // Warning alerts builder
        function populateWarnings(results) {
            const warningPanel = document.getElementById('warningPanel');
            const warningIcon = document.getElementById('warningIcon');
            const warningTitle = document.getElementById('warningTitle');
            const warningList = document.getElementById('warningList');

            warningList.innerHTML = '';

            let warnings = [];
            const entropy = results.entropy;

            if (entropy > 7.2) {
                warnings.push("⚠️ Extremely high file entropy detected. High probability of encryption or packing.");
            } else if (entropy > 6.0) {
                warnings.push("⚠️ Moderately high file entropy detected. May contain compressed resources or code packing.");
            }

            if (results.is_pe_magic) {
                const pe = results.pe_details;
                if (pe) {
                    if (pe.error) {
                        warnings.push(` PE format parser error: ${pe.error}`);
                    } else {
                        if (pe.packed_warning) {
                            warnings.push(" PE Section indicator: Section headers (UPX/packed names or high entropy) indicate potential packer/protector presence.");
                        }
                        const suspImportsCount = pe.suspicious_imports.length;
                        if (suspImportsCount > 0) {
                            warnings.push(` Suspicious Imports: Found ${suspImportsCount} suspicious API calls that are commonly used by malware.`);
                        }
                    }
                } else {
                    warnings.push(" File begins with MZ header but PE format parser failed (corrupt file or not standard PE).");
                }
            } else {
                warnings.push("ℹ File is not a Portable Executable (PE) binary.");
            }

            // Style alert box according to threat indicators
            warningPanel.className = 'card warning-panel';
            if (warnings.length === 0) {
                warningIcon.innerText = '✅';
                warningTitle.innerText = 'Analysis Summary Status: Safe';
                warningPanel.classList.add('safe');
                warningList.innerHTML = '<li>✅ No threat indicators or suspicious warnings detected in this file.</li>';
            } else if (warnings.length === 1 && warnings[0].startsWith("ℹ️")) {
                warningIcon.innerText = 'ℹ️';
                warningTitle.innerText = 'Analysis Summary Status: Neutral/Info';
                warningPanel.classList.add('info');
                warningList.innerHTML = `<li>${warnings[0]}</li>`;
            } else {
                // Check if any errors or extreme dangers exist
                const hasDanger = warnings.some(w => w.startsWith('') || w.includes('Extremely high'));
                if (hasDanger) {
                    warningIcon.innerText = '';
                    warningTitle.innerText = 'Analysis Summary Status: Severe Threat Warnings';
                    warningPanel.classList.add('danger');
                } else {
                    warningIcon.innerText = '';
                    warningTitle.innerText = 'Analysis Summary Status: Evasion/Suspicious Indicators';
                    warningPanel.classList.add('warn');
                }

                warnings.forEach(w => {
                    const li = document.createElement('li');
                    li.innerText = w;
                    warningList.appendChild(li);
                });
            }
        }

        // PE Sections tab renderer
        function populateSections(results) {
            const body = document.getElementById('sectionsBody');
            body.innerHTML = '';

            const pe = results.pe_details;
            if (!pe || !pe.sections || pe.sections.length === 0) {
                body.innerHTML = '<tr><td colspan="6" class="empty-state">Not a Portable Executable (PE) file or no section headers found.</td></tr>';
                return;
            }

            pe.sections.forEach(sect => {
                const tr = document.createElement('tr');

                let rowClass = '';
                let entropyClass = 'safe';
                if (sect.is_suspicious_name || sect.is_high_entropy) {
                    rowClass = 'row-danger';
                    entropyClass = 'danger';
                } else if (sect.is_medium_entropy) {
                    rowClass = 'row-warning';
                    entropyClass = 'warn';
                }

                if (rowClass) tr.className = rowClass;

                tr.innerHTML = `
                    <td style="font-weight: 700; color: ${sect.is_suspicious_name ? 'var(--color-danger)' : 'inherit'};">${escapeHtml(sect.name)}</td>
                    <td>${sect.virt_addr}</td>
                    <td>${sect.virt_size}</td>
                    <td>${sect.raw_size}</td>
                    <td><span class="entropy-pill ${entropyClass}">${sect.entropy.toFixed(4)}</span></td>
                    <td>${sect.characteristics}</td>
                `;
                body.appendChild(tr);
            });
        }

        // PE Imports tab search filter and renderer
        const importsSearch = document.getElementById('importsSearch');
        const importsSuspCheckbox = document.getElementById('importsSuspCheckbox');
        importsSearch.addEventListener('input', updateImportsView);
        importsSuspCheckbox.addEventListener('change', updateImportsView);

        function updateImportsView() {
            const body = document.getElementById('importsBody');
            const matchesLabel = document.getElementById('importsCount');
            body.innerHTML = '';

            if (!currentResults) return;

            const pe = currentResults.pe_details;
            if (!pe || !pe.imports_by_dll || Object.keys(pe.imports_by_dll).length === 0) {
                body.innerHTML = '<tr><td colspan="2" class="empty-state">No imports found or not a PE file.</td></tr>';
                matchesLabel.innerText = 'Matches: 0';
                return;
            }

            const searchVal = importsSearch.value.toLowerCase();
            const suspOnly = importsSuspCheckbox.checked;

            let totalMatches = 0;

            for (const [dllName, imps] of Object.entries(pe.imports_by_dll)) {
                // Filter imports in the DLL
                const matchingImps = imps.filter(imp => {
                    if (suspOnly && !imp.is_suspicious) return false;

                    const matchesSearch = dllName.toLowerCase().includes(searchVal) ||
                        imp.func.toLowerCase().includes(searchVal);
                    return matchesSearch;
                });

                if (matchingImps.length > 0) {
                    totalMatches += matchingImps.length;

                    const tr = document.createElement('tr');

                    // Render DLL cell spanning all matching imports
                    let importsHtml = matchingImps.map(imp => {
                        if (imp.is_suspicious) {
                            return `<div class="api-item" style="padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,0.03);">
                                <span class="api-name suspicious"> ${escapeHtml(imp.func)} <span class="badge-suspicious">SUSPICIOUS</span></span>
                                <span class="api-desc">${escapeHtml(imp.desc)}</span>
                            </div>`;
                        } else {
                            return `<div style="padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,0.03); color: #cbd5e1;">${escapeHtml(imp.func)}</div>`;
                        }
                    }).join('');

                    // Remove last border bottom
                    importsHtml = `<div style="display:flex; flex-direction:column;">${importsHtml}</div>`;

                    tr.innerHTML = `
                        <td style="font-weight: 700; color: var(--accent-blue); vertical-align: top; padding-top: 18px;">${escapeHtml(dllName)}</td>
                        <td>${importsHtml}</td>
                    `;
                    body.appendChild(tr);
                }
            }

            matchesLabel.innerText = `Matches: ${totalMatches}`;
            if (totalMatches === 0) {
                body.innerHTML = '<tr><td colspan="2" class="empty-state">No imports matching search filters.</td></tr>';
            }
        }

        // PE Exports tab search filter and renderer
        const exportsSearch = document.getElementById('exportsSearch');
        exportsSearch.addEventListener('input', updateExportsView);

        function updateExportsView() {
            const body = document.getElementById('exportsBody');
            const matchesLabel = document.getElementById('exportsCount');
            body.innerHTML = '';

            if (!currentResults) return;

            const pe = currentResults.pe_details;
            if (!pe || !pe.exports || pe.exports.length === 0) {
                body.innerHTML = '<tr><td colspan="2" class="empty-state">No exports found or not a PE file.</td></tr>';
                matchesLabel.innerText = 'Matches: 0';
                return;
            }

            const searchVal = exportsSearch.value.toLowerCase();
            const filteredExports = pe.exports.filter(exp =>
                exp.name.toLowerCase().includes(searchVal)
            );

            filteredExports.forEach(exp => {
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td style="font-weight: 600; color: var(--color-safe);">${escapeHtml(exp.name)}</td>
                    <td>${exp.address}</td>
                `;
                body.appendChild(tr);
            });

            matchesLabel.innerText = `Matches: ${filteredExports.length}`;
            if (filteredExports.length === 0) {
                body.innerHTML = '<tr><td colspan="2" class="empty-state">No exports matching search criteria.</td></tr>';
            }
        }

        // Extracted Strings search filter and renderer
        const stringsSearch = document.getElementById('stringsSearch');
        stringsSearch.addEventListener('input', updateStringsView);

        function updateStringsView() {
            const body = document.getElementById('stringsBody');
            const matchesLabel = document.getElementById('stringsCount');
            const truncNotice = document.getElementById('stringsTruncatedNotice');
            body.innerHTML = '';

            if (!currentResults) return;

            const stringsList = currentResults.strings;
            if (!stringsList || stringsList.length === 0) {
                body.innerHTML = '<tr><td colspan="3" class="empty-state">No strings extracted.</td></tr>';
                matchesLabel.innerText = 'Matches: 0';
                truncNotice.style.display = 'none';
                return;
            }

            const searchVal = stringsSearch.value.toLowerCase();
            const filteredStrings = stringsList.filter(s_item =>
                s_item.string.toLowerCase().includes(searchVal)
            );

            // Render first 1000 items to prevent UI freezing
            const previewLimit = 1000;
            const itemsToRender = filteredStrings.slice(0, previewLimit);

            itemsToRender.forEach(s_item => {
                const tr = document.createElement('tr');
                const offsetHex = `0x${s_item.offset.toString(16).toUpperCase().padStart(8, '0')}`;

                tr.innerHTML = `
                    <td style="color: var(--accent-blue);">${offsetHex}</td>
                    <td style="color: var(--color-info);">${s_item.type}</td>
                    <td style="word-break: break-all; white-space: pre-wrap; font-size: 12.5px;">${escapeHtml(s_item.string)}</td>
                `;
                body.appendChild(tr);
            });

            matchesLabel.innerText = `Matches: ${filteredStrings.length} of ${stringsList.length}`;

            if (filteredStrings.length > previewLimit) {
                truncNotice.style.display = 'block';
            } else {
                truncNotice.style.display = 'none';
            }

            if (filteredStrings.length === 0) {
                body.innerHTML = '<tr><td colspan="3" class="empty-state">No strings matching search query.</td></tr>';
            }
        }

        // Helper utilities
        function formatBytes(bytes) {
            if (bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, function (m) { return map[m]; });
        }

        // Copy hash helper with dynamic text animation
        function copyToClipboard(elementId, button) {
            const text = document.getElementById(elementId).innerText;
            if (!text || text === 'N/A') return;

            navigator.clipboard.writeText(text).then(() => {
                button.innerText = 'Copied!';
                setTimeout(() => {
                    button.innerText = 'Copy';
                }, 1500);
            }).catch(() => {
                // Fallback copy method
                const el = document.createElement('textarea');
                el.value = text;
                document.body.appendChild(el);
                el.select();
                document.execCommand('copy');
                document.body.removeChild(el);

                button.innerText = 'Copied!';
                setTimeout(() => {
                    button.innerText = 'Copy';
                }, 1500);
            });
        }

        // Switch tab mechanism
        function switchTab(e, tabId) {
            // Remove active classes
            const tabButtons = document.querySelectorAll('.tab-btn');
            tabButtons.forEach(btn => btn.classList.remove('active'));

            const tabPanes = document.querySelectorAll('.tab-pane');
            tabPanes.forEach(pane => pane.classList.remove('active'));

            // Set current active
            e.currentTarget.classList.add('active');
            document.getElementById(tabId).classList.add('active');
        }
    </script>
</body>

</html>""")
