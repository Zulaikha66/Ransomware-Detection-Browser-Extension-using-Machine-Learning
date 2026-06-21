const API_URL = 'http://localhost:5000';
const SUPPORTED = [
    'exe', 'dll', 'msi',
    'bat', 'vbs', 'scr',
    'csv', 'zip', 'rar',
    'pdf', 'doc', 'docx',
    'xls', 'xlsx', 'ppt', 'pptx'
];

// ============================================
// SHOW NOTIFICATION FUNCTION
// ============================================

function showNotification(id, title, message, priority) {
    chrome.notifications.create(
        id,
        {
            type: 'basic',
            iconUrl: 'icon.png',
            title: title,
            message: message,
            priority: priority || 0,
            requireInteraction: priority === 2
        },
        function(notifId) {
            console.log(
                'Notification created:',
                notifId
            );
        }
    );
}

// ============================================
// SAVE TO HISTORY
// ============================================

function saveHistory(record) {
    chrome.storage.local.get(
        ['scanHistory'],
        function(data) {
            const history =
                data.scanHistory || [];
            history.unshift(record);
            if (history.length > 50) {
                history.splice(50);
            }
            chrome.storage.local.set({
                scanHistory: history
            });
            console.log(
                'History saved:',
                record.filename
            );
        }
    );
}

// ============================================
// SEND TO API
// ============================================

async function sendToAPI(fullPath, filename, downloadId) {
    const scanId = 'scan_' + downloadId;

    try {
        console.log('📤 Sending to API...');
        console.log('📁 Filepath:', fullPath);

        const response = await fetch(
            API_URL + '/scan_path',
            {
                method: 'POST',
                headers: {
                    'Content-Type':
                        'application/json'
                },
                body: JSON.stringify({
                    filepath: fullPath,
                    filename: filename
                })
            }
        );

        console.log(
            '📥 Status:',
            response.status
        );

        const result = await response.json();
        console.log(
            '🔍 Result:',
            JSON.stringify(result)
        );

        chrome.notifications.clear(scanId);

        if (!result.success) {
            console.log(
                'Scan failed:',
                result.error
            );
            showNotification(
                'error_' + downloadId,
                'Scan Error',
                result.error ||
                'Unknown error occurred',
                0
            );
            return;
        }

        if (result.is_ransomware) {
            console.log(
                '🔴 RANSOMWARE:',
                filename
            );
            showNotification(
                'result_' + downloadId,
                'WARNING - RANSOMWARE DETECTED!',
                'File: ' + filename +
                '\nConfidence: ' +
                result.confidence +
                '%\nDelete this file immediately!',
                2
            );
        } else {
            console.log(
                '🟢 SAFE:',
                filename
            );
            showNotification(
                'result_' + downloadId,
                'File is Safe',
                'File: ' + filename +
                '\nConfidence: ' +
                result.confidence +
                '%\nNo ransomware detected!',
                0
            );
        }

        saveHistory({
            filename: filename,
            status: result.status,
            is_ransomware: result.is_ransomware,
            confidence: result.confidence,
            timestamp: new Date().toLocaleString()
        });

    } catch (error) {
        console.error('❌ Error:', error);
        chrome.notifications.clear(scanId);
        showNotification(
            'offline_' + downloadId,
            'Scanner Offline',
            'Cannot connect to API!\n' +
            'Make sure api.py is running.',
            0
        );
    }
}

// ============================================
// AUTO SCAN DOWNLOADS
// ============================================

chrome.downloads.onChanged.addListener(
    async function(downloadDelta) {
    if (!downloadDelta.state) return;
    if (downloadDelta.state.current
        !== 'complete') return;

    chrome.downloads.search(
        { id: downloadDelta.id },
        async function(downloads) {

        if (!downloads ||
            downloads.length === 0) return;

        const download = downloads[0];
        const fullPath = download.filename;
        const sourceUrl = download.url || '';

        console.log(
            '🔍 download.filename:', fullPath
        );
        console.log(
            '🔍 download.url:', sourceUrl
        );

        if (!fullPath) return;

        // ✅ FIX: Check if source is localhost
        const isLocalhost =
            sourceUrl.includes('localhost') ||
            sourceUrl.includes('127.0.0.1');

        // ✅ FIX: Block external URLs only
        // Allow localhost test server
        if (fullPath.startsWith('http://') ||
            fullPath.startsWith('https://')) {

            if (!isLocalhost) {
                console.log(
                    '⚠️ Skipping external URL:',
                    fullPath
                );
                return;
            }

            // ✅ Localhost file — extract filename
            // from URL and find local path
            console.log(
                '🔄 Localhost download detected,',
                'waiting for local path...'
            );
        }

        // Get filename from path or URL
        const filename = fullPath
            .split('\\').pop()
            .split('/').pop();

        const fileExt = filename
            .split('.').pop()
            .toLowerCase();

        if (!SUPPORTED.includes(fileExt)) {
            console.log(
                'Skipping:', filename
            );
            return;
        }

        console.log('✅ Detected:', filename);

        // Show scanning notification
        const scanId = 'scan_' + download.id;
        showNotification(
            scanId,
            'Ransomware Detector',
            'Scanning ' + filename + '...',
            0
        );

        // ✅ Wait for file to be fully saved
        await new Promise(resolve =>
            setTimeout(resolve, 5000)
        );

        // ✅ Re-fetch to get real local path
        chrome.downloads.search(
            { id: downloadDelta.id },
            async function(retried) {

            if (!retried ||
                retried.length === 0) return;

            let localPath = retried[0].filename;

            console.log(
                '🔄 Retried path:', localPath
            );

            // ✅ If still URL, search by filename
            if (localPath.startsWith('http://') ||
                localPath.startsWith('https://')) {

                console.log(
                    '⚠️ Still URL, searching' +
                    ' by filename...'
                );

                chrome.downloads.search(
                    {
                        limit: 10,
                        orderBy: ['-startTime']
                    },
                    async function(allRecent) {

                    let found = null;

                    for (const f of allRecent) {
                        if (f.filename &&
                            !f.filename
                                .startsWith('http') &&
                            f.filename
                                .includes(filename)) {
                            found = f.filename;
                            break;
                        }
                    }

                    if (found) {
                        console.log(
                            '✅ Found local path:',
                            found
                        );
                        await sendToAPI(
                            found,
                            filename,
                            download.id
                        );
                    } else {
                        console.log(
                            '❌ Cannot find' +
                            ' local path for:',
                            filename
                        );
                        chrome.notifications
                            .clear(scanId);
                        showNotification(
                            'error_' + download.id,
                            'Scan Error',
                            'Cannot find local' +
                            ' path for: ' + filename,
                            0
                        );
                    }
                });

            } else {
                // ✅ Got real local path!
                await sendToAPI(
                    localPath,
                    filename,
                    download.id
                );
            }
        });
    });
});

// ============================================
// NOTIFICATION CLICK HANDLER
// ============================================

chrome.notifications.onClicked.addListener(
    function(notificationId) {
        console.log(
            'Notification clicked:',
            notificationId
        );
        chrome.notifications.clear(
            notificationId
        );
    }
);

console.log(
    'Ransomware Detector background ready!'
);