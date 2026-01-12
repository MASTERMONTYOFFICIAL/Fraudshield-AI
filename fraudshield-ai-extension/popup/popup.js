document.addEventListener('DOMContentLoaded', async function() {
    // Get current active tab
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    
    // Update current URL display
    document.getElementById('currentURL').textContent = 
        tab.url ? new URL(tab.url).hostname : 'No website detected';
    
    // Load saved settings
    loadSettings();
    
    // Load stats
    loadStats();
    
    // Perform initial scan
    scanCurrentPage(tab);
    
    // Setup event listeners
    setupEventListeners();
});

async function scanCurrentPage(tab) {
    if (!tab.url || tab.url.startsWith('chrome://')) {
        updateStatus('Not applicable', 0, 'This page cannot be scanned');
        return;
    }
    
    // Show scanning status
    updateStatus('Scanning...', 0, 'Analyzing website security');
    
    try {
        // Send message to background script to scan
        const response = await chrome.runtime.sendMessage({
            action: 'checkURL',
            url: tab.url
        });
        
        // Update UI with results
        updateScanResults(response, tab.url);
        
        // Update stats
        updateStats(response.riskScore);
        
    } catch (error) {
        console.error('Scan failed:', error);
        updateStatus('Error', 50, 'Scan failed. Please try again.');
    }
}

function updateStatus(level, score, details) {
    const riskLevel = document.getElementById('riskLevel');
    const riskFill = document.getElementById('riskFill');
    const riskScore = document.getElementById('riskScore');
    
    riskLevel.textContent = level;
    riskFill.style.width = `${score}%`;
    riskScore.textContent = `${score}% Risk`;
    
    // Set colors based on risk
    if (score < 30) {
        riskLevel.style.color = '#00ff00';
        riskFill.style.background = 'linear-gradient(90deg, #00ff00, #88ff00)';
    } else if (score < 70) {
        riskLevel.style.color = '#ffaa00';
        riskFill.style.background = 'linear-gradient(90deg, #ffaa00, #ff6600)';
    } else {
        riskLevel.style.color = '#ff0000';
        riskFill.style.background = 'linear-gradient(90deg, #ff0000, #ff4444)';
    }
    
    // Update scan details
    updateScanDetails(details);
}

function updateScanResults(result, url) {
    let riskLevel, riskScore;
    
    if (result.error) {
        riskLevel = 'Connection Error';
        riskScore = 50;
    } else if (result.riskScore === 0) {
        riskLevel = 'Very Safe';
        riskScore = 0;
    } else if (result.riskScore < 30) {
        riskLevel = 'Safe';
        riskScore = result.riskScore;
    } else if (result.riskScore < 70) {
        riskLevel = 'Suspicious';
        riskScore = result.riskScore;
    } else {
        riskLevel = 'Dangerous';
        riskScore = result.riskScore;
    }
    
    updateStatus(riskLevel, riskScore, {
        urlSafety: result.malicious > 0 ? `${result.malicious} security vendors flagged this` : 'No threats detected',
        contentAnalysis: result.foundKeywords ? `${result.foundKeywords.length} suspicious keywords found` : 'Clean content',
        linkSecurity: result.suspiciousCount > 0 ? `${result.suspiciousCount} suspicious links found` : 'All links safe',
        redirectChecks: result.redirectCount > 0 ? `${result.redirectCount} redirects detected` : 'No malicious redirects'
    });
    
    // Update last scanned time
    document.getElementById('lastScanned').textContent = 'Just now';
}

function updateScanDetails(details) {
    if (typeof details === 'string') {
        // Handle string details
        document.getElementById('urlSafety').textContent = details;
    } else if (typeof details === 'object') {
        // Handle object details
        document.getElementById('urlSafety').textContent = details.urlSafety || 'Checking...';
        document.getElementById('contentAnalysis').textContent = details.contentAnalysis || 'Checking...';
        document.getElementById('linkSecurity').textContent = details.linkSecurity || 'Checking...';
        document.getElementById('redirectChecks').textContent = details.redirectChecks || 'Checking...';
    }
}

async function loadStats() {
    const stats = await chrome.storage.local.get(['safeCount', 'warningCount', 'dangerCount']);
    
    document.getElementById('safeSites').textContent = stats.safeCount || 0;
    document.getElementById('warningSites').textContent = stats.warningCount || 0;
    document.getElementById('dangerSites').textContent = stats.dangerCount || 0;
}

function updateStats(riskScore) {
    chrome.storage.local.get(['safeCount', 'warningCount', 'dangerCount'], function(stats) {
        let safeCount = stats.safeCount || 0;
        let warningCount = stats.warningCount || 0;
        let dangerCount = stats.dangerCount || 0;
        
        if (riskScore < 30) {
            safeCount++;
        } else if (riskScore < 70) {
            warningCount++;
        } else {
            dangerCount++;
        }
        
        chrome.storage.local.set({
            safeCount: safeCount,
            warningCount: warningCount,
            dangerCount: dangerCount
        });
        
        loadStats(); // Refresh display
    });
}

function loadSettings() {
    chrome.storage.local.get(['autoScan', 'showWarnings', 'protectionLevel'], function(settings) {
        document.getElementById('autoScan').checked = settings.autoScan !== false;
        document.getElementById('showWarnings').checked = settings.showWarnings !== false;
        document.getElementById('protectionLevel').value = settings.protectionLevel || 'medium';
    });
}

function saveSettings() {
    const settings = {
        autoScan: document.getElementById('autoScan').checked,
        showWarnings: document.getElementById('showWarnings').checked,
        protectionLevel: document.getElementById('protectionLevel').value
    };
    
    chrome.storage.local.set(settings);
}

function setupEventListeners() {
    // Rescan button
    document.getElementById('scanBtn').addEventListener('click', async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        document.getElementById('scanBtn').innerHTML = '<i class="fas fa-spinner fa-spin"></i> Scanning...';
        scanCurrentPage(tab);
        setTimeout(() => {
            document.getElementById('scanBtn').innerHTML = '<i class="fas fa-sync-alt"></i> Rescan Page';
        }, 2000);
    });
    
    // Block site button
    document.getElementById('blockBtn').addEventListener('click', async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        
        if (confirm('Are you sure you want to block this website? You can unblock it from settings.')) {
            // Send message to content script to block the page
            chrome.tabs.sendMessage(tab.id, { action: 'blockPage' });
            
            // Close the popup
            window.close();
        }
    });
    
    // Report button
    document.getElementById('reportBtn').addEventListener('click', async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        
        chrome.runtime.sendMessage({
            action: 'reportMalicious',
            url: tab.url
        });
        
        alert('Website reported. Thank you for helping improve cybersecurity!');
    });
    
    // Settings change listeners
    document.getElementById('autoScan').addEventListener('change', saveSettings);
    document.getElementById('showWarnings').addEventListener('change', saveSettings);
    document.getElementById('protectionLevel').addEventListener('change', saveSettings);
    
    // Title animation on hover
    const title = document.getElementById('mainTitle');
    title.addEventListener('mouseenter', () => {
        title.style.animation = 'glow 0.5s ease-in-out infinite alternate';
    });
    
    title.addEventListener('mouseleave', () => {
        title.style.animation = 'glow 2s ease-in-out infinite alternate';
    });
}

// Add some dynamic effects
function addDynamicEffects() {
    // Pulsing effect for high risk
    setInterval(() => {
        const riskScore = parseInt(document.getElementById('riskScore').textContent);
        if (riskScore > 70) {
            const riskLevel = document.getElementById('riskLevel');
            riskLevel.style.textShadow = riskLevel.style.textShadow ? '' : '0 0 10px #ff0000';
        }
    }, 1000);
}

// Initialize dynamic effects
addDynamicEffects();
