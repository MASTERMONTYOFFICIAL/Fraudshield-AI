// VirusTotal API Key
const VIRUSTOTAL_API_KEY = '0fe33222c6f562fd6c87d1ba0b1d8ffdb551a0ef5c316f6edbc850183735f392';
let scanHistory = {};
let maliciousKeywords = [
  'login', 'password', 'verify', 'account', 'bank', 'credit', 'card',
  'security', 'update', 'confirm', 'urgent', 'suspended', 'limited',
  'phishing', 'hack', 'fraud', 'malware', 'virus', 'trojan',
  'कृपया लॉगिन करें', 'पासवर्ड भरें', 'अकाउंट अपडेट', 'तत्काल कार्रवाई'
];

// VIRUSTOTAL FIXED FUNCTIONS
async function checkURLWithVirusTotal(url) {
  try {
    // FIRST: Check if it's HTTP (not HTTPS) - BLOCK IT
    if (url.startsWith('http://') && !url.startsWith('https://')) {
      console.log('Fraudshield AI: HTTP site detected - Marking as unsafe');
      return {
        malicious: 15,
        total: 70,
        riskScore: 65, // High risk for HTTP
        isHTTP: true,
        timestamp: Date.now()
      };
    }

    // Check cache
    if (scanHistory[url]) {
      const timeDiff = Date.now() - scanHistory[url].timestamp;
      if (timeDiff < 3600000) { // 1 hour cache
        return scanHistory[url];
      }
    }

    // IMPORTANT: VirusTotal needs URL ID (not SHA256)
    // We need to base64 encode the URL
    const urlId = btoa(url).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    
    const response = await fetch(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      {
        headers: {
          'x-apikey': VIRUSTOTAL_API_KEY
        }
      }
    );

    // If URL not found, submit it for analysis
    if (response.status === 404) {
      console.log('URL not in database, submitting for analysis:', url);
      return await analyzeNewURL(url);
    }

    // If rate limited or other error
    if (!response.ok) {
      console.warn('VirusTotal API error:', response.status);
      return {
        malicious: 0,
        total: 0,
        riskScore: 20, // Medium-low risk on API error
        error: true,
        timestamp: Date.now()
      };
    }

    const data = await response.json();
    
    // Debug: Log the full response to see structure
    console.log('VirusTotal response for', url, ':', data);
    
    // Check if data has the expected structure
    if (!data.data || !data.data.attributes) {
      console.error('Unexpected VirusTotal response structure');
      return {
        malicious: 0,
        total: 0,
        riskScore: 20,
        error: true,
        timestamp: Date.now()
      };
    }

    const stats = data.data.attributes.last_analysis_stats || {
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0
    };
    
    // Also check categories if available
    const categories = data.data.attributes.categories || {};
    let categoryRisk = 0;
    
    // Check for known bad categories
    const badCategories = ['malicious', 'suspicious', 'phishing', 'malware'];
    badCategories.forEach(cat => {
      if (categories[cat]) {
        categoryRisk += 30;
      }
    });

    const result = {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      total: (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0),
      riskScore: calculateRiskScore(stats, categoryRisk, url),
      timestamp: Date.now(),
      rawData: data // Keep for debugging
    };

    scanHistory[url] = result;
    console.log('Scan result for', url, ':', result);
    return result;
  } catch (error) {
    console.error('VirusTotal check failed:', error);
    return { 
      malicious: 0, 
      total: 0, 
      riskScore: 25, // Medium risk on error
      error: true 
    };
  }
}

async function analyzeNewURL(url) {
  try {
    // Submit URL for analysis
    const formData = new URLSearchParams();
    formData.append('url', url);

    const response = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: {
        'x-apikey': VIRUSTOTAL_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: formData
    });

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    const data = await response.json();
    
    // Return initial result (analysis pending)
    return {
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      total: 0,
      riskScore: 40, // Medium-high risk for new URLs
      analysisId: data.data?.id,
      pending: true,
      timestamp: Date.now()
    };
  } catch (error) {
    console.error('Error submitting URL to VirusTotal:', error);
    return {
      malicious: 0,
      total: 0,
      riskScore: 30, // Medium risk on submit error
      error: true,
      timestamp: Date.now()
    };
  }
}

function calculateRiskScore(stats, categoryRisk = 0, url = '') {
  const { malicious = 0, suspicious = 0, harmless = 0, undetected = 0 } = stats;
  const total = malicious + suspicious + harmless + undetected;
  
  if (total === 0) {
    // No data yet, check URL patterns
    return calculateRiskFromURLPatterns(url);
  }
  
  let score = 0;
  
  // Base score from malicious/suspicious detection
  if (malicious > 0) {
    score = 70 + (malicious * 5); // 70% base + 5% per malicious detection
  } else if (suspicious > 0) {
    score = 40 + (suspicious * 3); // 40% base + 3% per suspicious detection
  } else if (harmless > 0) {
    score = Math.max(10, (harmless / total) * 20); // 10-20% for harmless
  }
  
  // Add category risk
  score += categoryRisk;
  
  // Penalty for HTTP sites (added even if HTTPS check failed earlier)
  if (url.startsWith('http://') && !url.startsWith('https://')) {
    score += 40;
  }
  
  // Check for suspicious patterns in URL
  if (hasSuspiciousURLPatterns(url)) {
    score += 25;
  }
  
  return Math.min(score, 100);
}

function calculateRiskFromURLPatterns(url) {
  let score = 0;
  
  // HTTP penalty
  if (url.startsWith('http://') && !url.startsWith('https://')) {
    score += 40;
  }
  
  // URL shorteners
  const shorteners = /bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|buff\.ly|adf\.ly|shorte\.st|t\.co/i;
  if (shorteners.test(url)) {
    score += 30;
  }
  
  // IP addresses
  if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url)) {
    score += 20;
  }
  
  // Suspicious file extensions
  const badExtensions = /\.(exe|zip|rar|jar|msi|bat|cmd|scr|pif|vbs|js)$/i;
  if (badExtensions.test(url)) {
    score += 50;
  }
  
  // Login/account pages (could be phishing)
  if (/login|signin|account|verify|confirm|password/i.test(url)) {
    score += 15;
  }
  
  return Math.min(score, 100);
}

function hasSuspiciousURLPatterns(url) {
  const suspiciousPatterns = [
    /bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|buff\.ly|adf\.ly|shorte\.st/i,
    /login\.php|verify\.php|account\.php/i,
    /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
    /@http/,
    /\.(exe|zip|rar|jar|msi|bat|cmd|scr|pif|vbs|js)$/i
  ];
  
  return suspiciousPatterns.some(pattern => pattern.test(url));
}

// Check page content for malicious keywords
function checkPageContent(content) {
  const lowerContent = content.toLowerCase();
  let score = 0;
  let foundKeywords = [];

  maliciousKeywords.forEach(keyword => {
    if (lowerContent.includes(keyword.toLowerCase())) {
      score += 5;
      foundKeywords.push(keyword);
    }
  });

  // Check for excessive forms (phishing sites often have many forms)
  const formCount = (content.match(/<form/g) || []).length;
  if (formCount > 2) score += (formCount * 5);

  // Check for hidden elements (often used in phishing)
  const hiddenElements = (content.match(/style=("|')[^"']*display:\s*none[^"']*("|')/g) || []).length;
  if (hiddenElements > 1) score += (hiddenElements * 10);

  // Check for password fields (common in phishing)
  const passwordFields = (content.match(/type=("|')password("|')/g) || []).length;
  if (passwordFields > 0) score += 30;

  return {
    score: Math.min(score, 100),
    foundKeywords,
    formCount,
    hiddenElements,
    passwordFields
  };
}

// Check links and redirects
function checkLinksAndRedirects(links) {
  let suspiciousLinks = [];
  let redirectCount = 0;

  links.forEach(link => {
    // Check for suspicious URL patterns
    if (isSuspiciousURL(link.href)) {
      suspiciousLinks.push({
        url: link.href,
        reason: 'Suspicious URL pattern'
      });
    }

    // Check for HTTP links on HTTPS pages (mixed content)
    if (window.location.protocol === 'https:' && 
        link.href && 
        link.href.startsWith('http://')) {
      suspiciousLinks.push({
        url: link.href,
        reason: 'Mixed content (HTTP on HTTPS page)'
      });
    }

    // Check for redirects
    if (link.innerHTML.includes('redirect') || 
        link.getAttribute('onclick')?.includes('location.href') ||
        link.getAttribute('href')?.startsWith('javascript:')) {
      redirectCount++;
    }
  });

  return {
    suspiciousCount: suspiciousLinks.length,
    redirectCount,
    suspiciousLinks: suspiciousLinks.slice(0, 5)
  };
}

function isSuspiciousURL(url) {
  if (!url) return false;
  
  const suspiciousPatterns = [
    /bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|buff\.ly|adf\.ly|shorte\.st/i,
    /login\.php|verify\.php|account\.php/i,
    /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
    /@http/,
    /\.(exe|zip|rar|jar|msi|bat|cmd|scr|pif|vbs|js)$/i,
    /http:\/\// // HTTP URLs are suspicious
  ];

  return suspiciousPatterns.some(pattern => pattern.test(url));
}

// Listen for tab updates
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url) {
    const url = tab.url;
    
    // Skip chrome:// and about: pages
    if (url.startsWith('chrome://') || url.startsWith('about:')) return;

    // Get stored settings
    const settings = await chrome.storage.local.get(['autoScan', 'protectionLevel']);
    
    if (settings.autoScan !== false) {
      // Perform VirusTotal check
      const virusTotalResult = await checkURLWithVirusTotal(url);
      
      console.log('Fraudshield AI: Scan result for', url, ':', virusTotalResult);
      
      // Send message to content script
      try {
        await chrome.tabs.sendMessage(tabId, {
          action: 'scanPage',
          url: url,
          virusTotalResult: virusTotalResult
        });
      } catch (error) {
        console.log('Content script not ready, retrying...');
        // Content script might not be loaded yet, retry after delay
        setTimeout(async () => {
          try {
            await chrome.tabs.sendMessage(tabId, {
              action: 'scanPage',
              url: url,
              virusTotalResult: virusTotalResult
            });
          } catch (e) {
            console.error('Failed to send message to content script:', e);
          }
        }, 1000);
      }
      
      // Update extension icon based on risk
      updateExtensionIcon(virusTotalResult.riskScore);
      
      // Log warning for high-risk sites
      if (virusTotalResult.riskScore > 60) {
        console.warn('⚠️ HIGH RISK SITE DETECTED:', url, 'Risk Score:', virusTotalResult.riskScore);
      }
      
      // Special handling for HTTP sites
      if (url.startsWith('http://') && !url.startsWith('https://')) {
        console.warn('🔓 HTTP SITE DETECTED (INSECURE):', url);
      }
    }
  }
});

function updateExtensionIcon(riskScore) {
  let iconPath = 'icons/icon16.png';
  
  if (riskScore > 70) {
    iconPath = 'icons/icon-danger16.png';
    chrome.action.setBadgeText({ text: '!' });
    chrome.action.setBadgeBackgroundColor({ color: '#FF0000' });
  } else if (riskScore > 40) {
    iconPath = 'icons/icon-warning16.png';
    chrome.action.setBadgeText({ text: '?' });
    chrome.action.setBadgeBackgroundColor({ color: '#FFAA00' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
  
  chrome.action.setIcon({ path: iconPath });
}

// Handle messages from popup and content scripts
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'checkURL') {
    checkURLWithVirusTotal(request.url).then(result => {
      sendResponse(result);
    });
    return true; // Keep message channel open for async response
  }
  
  if (request.action === 'reportMalicious') {
    // Report malicious site to VirusTotal
    reportToVirusTotal(request.url).then(result => {
      sendResponse(result);
    });
    return true;
  }
  
  if (request.action === 'getScanHistory') {
    sendResponse(scanHistory);
  }
  
  return false;
});

async function reportToVirusTotal(url) {
  try {
    // Submit URL for analysis (same as analyzeNewURL)
    const formData = new URLSearchParams();
    formData.append('url', url);

    const response = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: {
        'x-apikey': VIRUSTOTAL_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: formData
    });

    if (response.ok) {
      return { success: true, message: 'URL reported to VirusTotal' };
    } else {
      return { success: false, message: 'Failed to report URL' };
    }
  } catch (error) {
    console.error('Error reporting to VirusTotal:', error);
    return { success: false, message: 'Network error' };
  }
}

// Initialize extension
chrome.runtime.onInstalled.addListener(() => {
  console.log('Fraudshield AI Extension Installed');
  
  // Set default settings
  chrome.storage.local.set({
    autoScan: true,
    showWarnings: true,
    protectionLevel: 'medium',
    safeCount: 0,
    warningCount: 0,
    dangerCount: 0
  });
});