const API_URL = 'http://localhost:5000';
let selectedFile = null;

document.addEventListener(
    'DOMContentLoaded',
    function() {
    checkAPIStatus();
    loadHistory();

    const fileInput = document
        .getElementById('fileInput');

    fileInput.addEventListener(
        'change',
        function(e) {
            selectedFile = e.target.files[0];
            if (selectedFile) {
                document
                    .getElementById('selectedFile')
                    .textContent =
                    `📄 ${selectedFile.name}`;
                document
                    .getElementById('scanBtn')
                    .disabled = false;
                document
                    .getElementById('resultBox')
                    .style.display = 'none';
            }
        }
    );

    document
        .getElementById('scanBtn')
        .addEventListener('click', scanFile);

    // ✅ FIX: Clear button using addEventListener
    document
        .getElementById('clearBtn')
        .addEventListener('click', clearHistory);

    setInterval(checkAPIStatus, 5000);
});

async function checkAPIStatus() {
    const dot = document
        .getElementById('statusDot');
    const text = document
        .getElementById('statusText');

    try {
        const response = await fetch(
            `${API_URL}/health`,
            {
                method: 'GET',
                signal: AbortSignal.timeout(3000)
            }
        );

        if (response.ok) {
            const data = await response.json();
            dot.className = 'dot green';
            text.textContent =
                `✅ Connected | ${data.model} | ${data.accuracy}`;
        } else {
            throw new Error('Not ok');
        }
    } catch {
        dot.className = 'dot red';
        text.textContent =
            '❌ Offline - Run api.py first!';
    }
}

async function scanFile() {
    if (!selectedFile) return;

    const scanBtn = document
        .getElementById('scanBtn');
    const resultBox = document
        .getElementById('resultBox');
    const resultTitle = document
        .getElementById('resultTitle');
    const resultDetail = document
        .getElementById('resultDetail');

    scanBtn.disabled = true;
    scanBtn.textContent = '⏳ Scanning...';
    resultBox.style.display = 'none';

    try {
        const formData = new FormData();
        formData.append(
            'file',
            selectedFile,
            selectedFile.name
        );

        const response = await fetch(
            `${API_URL}/scan`,
            {
                method: 'POST',
                body: formData
            }
        );

        const result = await response.json();
        resultBox.style.display = 'block';

        if (!result.success) {
            resultBox.className =
                'result-box error';
            resultTitle.textContent =
                '⚠️ Error';
            resultDetail.textContent =
                result.error;

        } else if (result.is_ransomware) {
            resultBox.className =
                'result-box ransomware';
            resultTitle.textContent =
                '🔴 RANSOMWARE DETECTED!';
            resultDetail.innerHTML = `
                <b>File:</b> ${result.filename}<br>
                <b>Type:</b> ${result.file_type}<br>
                <b>Status:</b> ${result.status}<br>
                <b>Confidence:</b> ${result.confidence}%<br>
                ${result.ransomware_count ?
                `<b>Ransomware Found:</b>
                ${result.ransomware_count}` : ''}
                <br><br>
                ⚠️ Delete immediately!
            `;

            saveHistory({
                filename: result.filename,
                status: result.status,
                is_ransomware: true,
                confidence: result.confidence,
                timestamp: new Date().toLocaleString()
            });

        } else {
            resultBox.className =
                'result-box safe';
            resultTitle.textContent =
                '🟢 File is Safe!';
            resultDetail.innerHTML = `
                <b>File:</b> ${result.filename}<br>
                <b>Type:</b> ${result.file_type}<br>
                <b>Status:</b> ${result.status}<br>
                <b>Confidence:</b> ${result.confidence}%<br>
                ${result.total_scanned ?
                `<b>Total Scanned:</b>
                ${result.total_scanned}` : ''}
                <br><br>
                ✅ This file is safe!
            `;

            saveHistory({
                filename: result.filename,
                status: result.status,
                is_ransomware: false,
                confidence: result.confidence,
                timestamp: new Date().toLocaleString()
            });
        }

    } catch  {
        resultBox.style.display = 'block';
        resultBox.className =
            'result-box error';
        resultTitle.textContent =
            '❌ Connection Error';
        resultDetail.textContent =
            'Cannot connect to API.\n' +
            'Run api.py first!';
    }

    scanBtn.disabled = false;
    scanBtn.textContent =
        '🔍 Scan for Ransomware';

    loadHistory();
}

function saveHistory(record) {
    chrome.storage.local.get(
        ['scanHistory'],
        function(data) {
            const history =
                data.scanHistory || [];
            history.unshift(record);
            if (history.length > 20) {
                history.splice(20);
            }
            chrome.storage.local.set(
                { scanHistory: history },
                function() { loadHistory(); }
            );
        }
    );
}

function loadHistory() {
    chrome.storage.local.get(
        ['scanHistory'],
        function(data) {
            const history =
                data.scanHistory || [];
            const list = document
                .getElementById('historyList');
            if (!list) return;

            if (history.length === 0) {
                list.innerHTML =
                    '<div class="no-history">' +
                    'No scans yet</div>';
                return;
            }

            list.innerHTML = history
                .slice(0, 5)
                .map(item => `
                    <div class="history-item">
                        <div class="h-filename">
                            ${item.is_ransomware
                                ? '🔴' : '🟢'}
                            ${item.filename}
                        </div>
                        <div class="h-status ${item.is_ransomware
                                ? 'danger'
                                : 'safe'}">
                            ${item.status} |
                            ${item.confidence}%
                        </div>
                        <div class="h-time">
                            ${item.timestamp}
                        </div>
                    </div>
                `).join('');
        }
    );
}

// ✅ FIX: Clear All history properly
function clearHistory() {
    chrome.storage.local.remove(
        'scanHistory',
        function() {
            chrome.storage.local.set(
                { scanHistory: [] },
                function() { loadHistory(); }
            );
        }
    );
}