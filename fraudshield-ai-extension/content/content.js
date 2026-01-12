// Listen for messages from background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'scanPage') {
        const scanResults = performPageScan();
        sendResponse(scanResults);
        
        // Check if we should show warning
        if (request.virusTotalResult.riskScore > 50) {
            showWarningPopup(request.virusTotalResult.riskScore);
        }
    }
    
    if (request.action === 'blockPage') {
        blockCurrentPage();
    }
    
    return true;
});

function performPageScan() {
    const results = {
        contentAnalysis: analyzeContent(),
        linkSecurity: checkAllLinks(),
        redirectChecks: checkRedirects(),
        formAnalysis: checkForms(),
        scriptAnalysis: checkScripts()
    };
    
    return results;
}

function analyzeContent() {
    const bodyText = document.body.innerText.toLowerCase();
    const maliciousPatterns = [
        'password', 'login', 'verify', 'account', 'bank', 'credit', 'card',
        'security', 'update', 'confirm', 'urgent', 'suspended', 'limited',
        'phishing', 'hack', 'fraud', 'malware', 'virus', 'trojan',
        'कृपया लॉगिन करें', 'पासवर्ड भरें', 'अकाउंट अपडेट'
    ];
    
    let foundPatterns = [];
    let score = 0;
    
    maliciousPatterns.forEach(pattern => {
        if (bodyText.includes(pattern)) {
            foundPatterns.push(pattern);
            score += 5;
        }
    });
    
    // Check for too many input fields
    const inputCount = document.querySelectorAll('input, textarea, select').length;
    if (inputCount > 10) score += 20;
    
    return {
        score: Math.min(score, 100),
        foundPatterns,
        inputCount
    };
}

function checkAllLinks() {
    const links = document.querySelectorAll('a[href], img[src], iframe[src], script[src]');
    let suspiciousLinks = [];
    let hiddenElements = 0;
    
    links.forEach(link => {
        const href = link.getAttribute('href') || link.getAttribute('src') || '';
        
        // Check for suspicious URLs
        if (isSuspiciousURL(href)) {
            suspiciousLinks.push({
                element: link.tagName,
                url: href,
                reason: 'Suspicious URL pattern'
            });
        }
        
        // Check for hidden elements
        const style = window.getComputedStyle(link);
        if (style.display === 'none' || style.visibility === 'hidden' || 
            style.opacity === '0' || link.style.display === 'none') {
            hiddenElements++;
            
            if (href) {
                suspiciousLinks.push({
                    element: link.tagName,
                    url: href,
                    reason: 'Hidden element'
                });
            }
        }
        
        // Check for obfuscated JavaScript
        if (href.startsWith('javascript:')) {
            const jsContent = href.substring(11).toLowerCase();
            if (jsContent.includes('window.open') || jsContent.includes('location.href')) {
                suspiciousLinks.push({
                    element: link.tagName,
                    url: href.substring(0, 50) + '...',
                    reason: 'Suspicious JavaScript'
                });
            }
        }
    });
    
    return {
        totalLinks: links.length,
        suspiciousCount: suspiciousLinks.length,
        hiddenElements,
        suspiciousLinks: suspiciousLinks.slice(0, 10) // Limit to 10
    };
}

function isSuspiciousURL(url) {
    if (!url) return false;
    
    const suspiciousPatterns = [
        /bit\.ly|tinyurl|goo\.gl|ow\.ly|is\.gd|buff\.ly|adf\.ly|shorte\.st/i,
        /login\.php|verify\.php|account\.php/i,
        /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/,
        /@http/,
        /\.(exe|zip|rar|jar|msi|bat|cmd|scr|pif)$/i
    ];
    
    return suspiciousPatterns.some(pattern => pattern.test(url));
}

function checkRedirects() {
    let redirectCount = 0;
    const redirectPatterns = [
        /window\.location|document\.location|location\.href/i,
        /meta.*refresh/i,
        /http-equiv.*refresh/i
    ];
    
    // Check meta tags
    const metaTags = document.querySelectorAll('meta');
    metaTags.forEach(meta => {
        const content = meta.getAttribute('content') || '';
        if (content.includes('url=') || content.includes('refresh')) {
            redirectCount++;
        }
    });
    
    // Check scripts
    const scripts = document.querySelectorAll('script');
    scripts.forEach(script => {
        if (script.textContent) {
            redirectPatterns.forEach(pattern => {
                if (pattern.test(script.textContent)) {
                    redirectCount++;
                }
            });
        }
    });
    
    // Check inline event handlers
    const elements = document.querySelectorAll('*');
    elements.forEach(element => {
        for (let attr of element.attributes) {
            if (attr.name.startsWith('on') && redirectPatterns.some(p => p.test(attr.value))) {
                redirectCount++;
            }
        }
    });
    
    return {
        redirectCount,
        hasMetaRefresh: redirectCount > 0
    };
}

function checkForms() {
    const forms = document.querySelectorAll('form');
    let suspiciousForms = [];
    
    forms.forEach((form, index) => {
        const inputs = form.querySelectorAll('input[type="password"], input[type="text"], input[type="email"]');
        const action = form.getAttribute('action') || '';
        const method = form.getAttribute('method') || 'get';
        
        let formScore = 0;
        let reasons = [];
        
        // Check for password fields
        if (form.querySelector('input[type="password"]')) {
            formScore += 30;
            reasons.push('Contains password field');
        }
        
        // Check for suspicious action URL
        if (isSuspiciousURL(action)) {
            formScore += 40;
            reasons.push('Suspicious form action URL');
        }
        
        // Check for HTTP (not HTTPS) action
        if (action.startsWith('http://') && !action.startsWith('https://')) {
            formScore += 20;
            reasons.push('Form submits over insecure HTTP');
        }
        
        if (formScore > 0) {
            suspiciousForms.push({
                index: index + 1,
                score: formScore,
                reasons: reasons,
                inputCount: inputs.length,
                action: action || 'Not specified'
            });
        }
    });
    
    return {
        totalForms: forms.length,
        suspiciousForms: suspiciousForms
    };
}

function checkScripts() {
    const scripts = document.querySelectorAll('script');
    let externalScripts = 0;
    let inlineScripts = 0;
    let evalCalls = 0;
    
    scripts.forEach(script => {
        if (script.src) {
            externalScripts++;
            
            // Check for suspicious script sources
            if (isSuspiciousURL(script.src)) {
                console.warn('Suspicious script source:', script.src);
            }
        } else {
            inlineScripts++;
            
            // Check for eval() or Function constructor
            if (script.textContent.includes('eval(') || 
                script.textContent.includes('new Function(')) {
                evalCalls++;
            }
        }
    });
    
    return {
        totalScripts: scripts.length,
        externalScripts,
        inlineScripts,
        evalCalls
    };
}

function showWarningPopup(riskScore) {
    // Check user settings
    chrome.storage.local.get(['showWarnings'], function(settings) {
        if (settings.showWarnings === false) return;
        
        // Create warning overlay
        const warningDiv = document.createElement('div');
        warningDiv.id = 'fraudshield-warning';
        warningDiv.style.cssText = `
            position: fixed;
            top: 50%;
            left: 50%;
            transform: translate(-50%, -50%);
            background: rgba(0, 0, 0, 0.95);
            border: 3px solid #ff0000;
            border-radius: 15px;
            padding: 30px;
            z-index: 999999;
            color: white;
            width: 500px;
            max-width: 90%;
            box-shadow: 0 0 50px rgba(255, 0, 0, 0.5);
            font-family: Arial, sans-serif;
            backdrop-filter: blur(10px);
        `;
        
        const riskLevel = riskScore > 70 ? 'HIGH RISK' : 'MEDIUM RISK';
        const riskColor = riskScore > 70 ? '#ff0000' : '#ffaa00';
        
        warningDiv.innerHTML = `
            <div style="text-align: center;">
                <div style="font-size: 48px; color: ${riskColor}; margin-bottom: 20px;">
                    <i class="fas fa-exclamation-triangle"></i>
                </div>
                <h2 style="color: ${riskColor}; margin-bottom: 15px;">SECURITY WARNING</h2>
                <div style="background: #111; padding: 15px; border-radius: 10px; margin: 15px 0;">
                    <p style="margin: 10px 0;"><strong>Risk Level:</strong> <span style="color: ${riskColor}">${riskLevel}</span></p>
                    <p style="margin: 10px 0;"><strong>Risk Score:</strong> ${riskScore}%</p>
                    <p style="margin: 10px 0;"><strong>Website:</strong> ${window.location.hostname}</p>
                </div>
                <p style="color: #ccc; margin: 20px 0;">
                    This website has been flagged as potentially unsafe. 
                    It may be trying to steal your personal information or install malware.
                </p>
                <div style="display: flex; gap: 15px; justify-content: center; margin-top: 25px;">
                    <button id="fraudshield-leave" style="
                        background: linear-gradient(45deg, #ff0000, #ff4444);
                        color: white;
                        border: none;
                        padding: 12px 30px;
                        border-radius: 8px;
                        font-weight: bold;
                        cursor: pointer;
                        font-size: 16px;
                    ">
                        <i class="fas fa-sign-out-alt"></i> Leave Site
                    </button>
                    <button id="fraudshield-proceed" style="
                        background: #333;
                        color: white;
                        border: none;
                        padding: 12px 30px;
                        border-radius: 8px;
                        font-weight: bold;
                        cursor: pointer;
                        font-size: 16px;
                    ">
                        <i class="fas fa-arrow-right"></i> Proceed Anyway
                    </button>
                </div>
                <p style="font-size: 12px; color: #888; margin-top: 20px;">
                    <i class="fas fa-shield-alt"></i> Powered by Fraudshield AI
                </p>
            </div>
        `;
        
        document.body.appendChild(warningDiv);
        
        // Add overlay background
        const overlay = document.createElement('div');
        overlay.style.cssText = `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.8);
            z-index: 999998;
            backdrop-filter: blur(5px);
        `;
        document.body.appendChild(overlay);
        
        // Add event listeners
        document.getElementById('fraudshield-leave').addEventListener('click', () => {
            window.history.back();
            document.body.removeChild(warningDiv);
            document.body.removeChild(overlay);
        });
        
        document.getElementById('fraudshield-proceed').addEventListener('click', () => {
            document.body.removeChild(warningDiv);
            document.body.removeChild(overlay);
        });
        
        // Prevent interaction with background page
        warningDiv.addEventListener('click', (e) => e.stopPropagation());
        overlay.addEventListener('click', (e) => e.stopPropagation());
    });
}

function blockCurrentPage() {
    // Replace page content with warning
    document.body.innerHTML = '';
    document.body.style.cssText = `
        background: linear-gradient(135deg, #0c0c0c 0%, #1a1a1a 100%);
        color: white;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        display: flex;
        justify-content: center;
        align-items: center;
        height: 100vh;
        text-align: center;
        padding: 20px;
    `;
    
    document.body.innerHTML = `
        <div style="max-width: 600px;">
            <div style="font-size: 80px; color: #ff0000; margin-bottom: 20px;">
                <i class="fas fa-ban"></i>
            </div>
            <h1 style="color: #ff0000; font-size: 36px; margin-bottom: 20px; text-shadow: 0 0 10px rgba(255, 0, 0, 0.5);">
                WEBSITE BLOCKED
            </h1>
            <div style="background: rgba(255, 0, 0, 0.1); padding: 20px; border-radius: 10px; border: 2px solid #ff0000; margin: 20px 0;">
                <p style="font-size: 24px; margin-bottom: 10px;"><strong>${window.location.hostname}</strong></p>
                <p style="color: #ccc;">This website has been blocked by Fraudshield AI for security reasons.</p>
            </div>
            <p style="color: #888; margin: 30px 0; line-height: 1.6;">
                The website may contain phishing attempts, malware, or other security threats 
                that could compromise your personal information or device security.
            </p>
            <div style="margin-top: 40px;">
                <button id="unblock-btn" style="
                    background: #333;
                    color: white;
                    border: none;
                    padding: 15px 40px;
                    border-radius: 8px;
                    font-size: 18px;
                    cursor: pointer;
                    margin-right: 15px;
                ">
                    <i class="fas fa-undo"></i> Go Back
                </button>
                <button id="report-btn" style="
                    background: linear-gradient(45deg, #ff0000, #ff4444);
                    color: white;
                    border: none;
                    padding: 15px 40px;
                    border-radius: 8px;
                    font-size: 18px;
                    cursor: pointer;
                ">
                    <i class="fas fa-flag"></i> Report Issue
                </button>
            </div>
            <div style="margin-top: 50px; padding-top: 20px; border-top: 1px solid #333;">
                <p style="color: #666; font-size: 14px;">
                    <i class="fas fa-shield-alt"></i> Protected by Fraudshield AI | 
                    Made with <i class="fas fa-heart" style="color: #ff0000;"></i> in India
                </p>
            </div>
        </div>
    `;
    
    // Add event listeners
    document.getElementById('unblock-btn').addEventListener('click', () => {
        window.history.back();
    });
    
    document.getElementById('report-btn').addEventListener('click', () => {
        chrome.runtime.sendMessage({
            action: 'reportMalicious',
            url: window.location.href,
            type: 'false_positive'
        });
        alert('Thank you for reporting. Our team will review this website.');
        window.history.back();
    });
}

// Start scanning when page loads
window.addEventListener('load', () => {
    setTimeout(() => {
        chrome.runtime.sendMessage({ action: 'pageLoaded' }, (response) => {
            if (chrome.runtime.lastError) {
                // Extension context invalidated
                return;
            }
        });
    }, 2000);
});
