/**
 * SSL Certificate Checker - Main Application
 * Coordinates UI interactions and certificate checking
 */

(function() {
  'use strict';

  // DOM Elements
  const domainInput = document.getElementById('domain');
  const checkBtn = document.getElementById('checkBtn');
  const resultsDiv = document.getElementById('results');
  const errorDiv = document.getElementById('error');

  /**
   * Initialize the application
   */
  function init() {
    // Event listeners
    checkBtn.addEventListener('click', handleCheckCertificate);

    domainInput.addEventListener('keypress', (e) => {
      if (e.key === 'Enter') {
        handleCheckCertificate();
      }
    });

    // Clear error on input change
    domainInput.addEventListener('input', () => {
      hideError();
    });
  }

  /**
   * Handle certificate check button click
   */
  async function handleCheckCertificate() {
    const domain = domainInput.value.trim();

    // Validate input
    if (!domain) {
      showError('Please enter a domain name');
      return;
    }

    // Validate domain format
    const cleanDomain = CertificateAPI.validateDomain(domain);
    if (!cleanDomain) {
      showError('Please enter a valid domain name (e.g., example.com)');
      return;
    }

    // Show loading state
    showLoading();
    hideError();
    disableInput();

    try {
      // Check certificate
      const certData = await CertificateAPI.checkCertificate(cleanDomain);

      // Parse and format data
      const certInfo = CertificateParser.parse(certData, cleanDomain);

      // Display results
      displayResults(certInfo);

    } catch (error) {
      console.error('Certificate check failed:', error);
      showError(error.message || 'Failed to check certificate. Please try again.');
      hideResults();
    } finally {
      enableInput();
    }
  }

  /**
   * Display loading state
   */
  function showLoading() {
    resultsDiv.innerHTML = `
      <div class="loading">
        <div class="spinner"></div>
        <p>Checking certificate...</p>
      </div>
    `;
    resultsDiv.classList.remove('hidden');
  }

  /**
   * Display certificate results
   */
  function displayResults(certInfo) {
    const recommendations = CertificateParser.getRecommendations(certInfo);
    const sigAlgoEval = CertificateParser.evaluateSignatureAlgorithm(certInfo.signatureAlgorithm);
    const tlsEval = CertificateParser.evaluateTLSVersion(certInfo.tlsVersion);

    resultsDiv.innerHTML = `
      <div class="cert-status ${certInfo.expirationStatus.cssClass}">
        <div class="status-icon">${certInfo.expirationStatus.icon}</div>
        <h3>${certInfo.expirationStatus.status}</h3>
      </div>

      <div class="cert-detail">
        <strong>Expires:</strong>
        <div class="value">
          ${certInfo.notAfter}
          <span style="color: ${certInfo.expirationStatus.color}">
            (${CertificateParser.formatRelativeDate(certInfo.daysUntilExpiry)})
          </span>
        </div>
      </div>

      <div class="cert-detail">
        <strong>Certificate Authority:</strong>
        <div class="value">${CertificateParser.identifyCertificateAuthority(certInfo.issuer)}</div>
      </div>

      <div class="cert-detail">
        <strong>Issued To:</strong>
        <div class="value">${certInfo.commonName}</div>
      </div>

      <div class="cert-detail">
        <strong>Domains Covered:</strong>
        <ul>
          ${certInfo.domains.slice(0, 10).map(d => `<li>${escapeHtml(d)}</li>`).join('')}
          ${certInfo.domains.length > 10 ? `<li><em>... and ${certInfo.domains.length - 10} more</em></li>` : ''}
        </ul>
      </div>

      <div class="cert-detail">
        <strong>Valid From:</strong>
        <div class="value">${certInfo.notBefore}</div>
      </div>

      <div class="cert-detail">
        <strong>Certificate Chain:</strong>
        <div class="value">${certInfo.chain}</div>
      </div>

      ${certInfo.source === 'direct' ? `
        <div class="cert-detail">
          <strong>Download Certificate:</strong>
          <div class="value">
            <button class="action-btn" onclick="downloadCertificate('${escapeHtml(certInfo.domain)}')">⬇️ Download .PEM</button>
          </div>
        </div>
      ` : ''}

      ${recommendations.length > 0 ? `
        <div class="cert-detail">
          <strong>Recommendations:</strong>
          ${recommendations.map(rec => `
            <div class="value mt-1" style="color: ${rec.type === 'critical' ? '#dc2626' : rec.type === 'warning' ? '#f76a0c' : '#2d3748'}">
              ${rec.type === 'critical' ? '🚨' : rec.type === 'warning' ? '⚠️' : 'ℹ️'} ${rec.message}
            </div>
          `).join('')}
        </div>
      ` : ''}

      <button class="tech-details-toggle" onclick="toggleTechDetails()" id="techToggle">
        <span class="arrow">▶</span>
        Technical Details
      </button>

      <div class="tech-details" id="techDetails">
        ${certInfo.tlsVersion ? `
          <div class="cert-detail">
            <strong>TLS Version:</strong>
            <div class="value">
              ${escapeHtml(certInfo.tlsVersion)}
              ${tlsEval ? `<span class="security-badge" style="color: ${tlsEval.color}"> ${tlsEval.icon} ${tlsEval.description}</span>` : ''}
            </div>
          </div>
        ` : ''}

        ${certInfo.signatureAlgorithm ? `
          <div class="cert-detail">
            <strong>Signature Algorithm:</strong>
            <div class="value">
              ${escapeHtml(certInfo.signatureAlgorithm)}
              ${sigAlgoEval ? `<span class="security-badge" style="color: ${sigAlgoEval.color}"> ${sigAlgoEval.icon} ${sigAlgoEval.description}</span>` : ''}
            </div>
          </div>
        ` : ''}

        ${certInfo.version ? `
          <div class="cert-detail">
            <strong>Certificate Version:</strong>
            <div class="value">${escapeHtml(certInfo.version)}</div>
          </div>
        ` : ''}

        ${certInfo.keyUsage ? `
          <div class="cert-detail">
            <strong>Key Usage:</strong>
            <div class="value">${escapeHtml(certInfo.keyUsage)}</div>
          </div>
        ` : ''}

        ${certInfo.extendedKeyUsage ? `
          <div class="cert-detail">
            <strong>Extended Key Usage:</strong>
            <div class="value">${escapeHtml(certInfo.extendedKeyUsage)}</div>
          </div>
        ` : ''}

        ${certInfo.fingerprint ? `
          <div class="cert-detail">
            <strong>SHA-256 Fingerprint:</strong>
            <div class="value">
              <span style="font-family: monospace; font-size: 0.8rem; word-break: break-all;">${escapeHtml(certInfo.fingerprint)}</span>
              <button class="action-btn" onclick="copyFingerprint('${escapeHtml(certInfo.fingerprint)}')" id="copyFingerprintBtn">📋 Copy</button>
            </div>
          </div>
        ` : ''}

        ${certInfo.ocspURL ? `
          <div class="cert-detail">
            <strong>OCSP Responder:</strong>
            <div class="value"><a href="${escapeHtml(certInfo.ocspURL)}" target="_blank" style="color: var(--primary-green)">${escapeHtml(certInfo.ocspURL)}</a></div>
          </div>
        ` : ''}

        ${certInfo.serialNumber ? `
          <div class="cert-detail">
            <strong>Serial Number:</strong>
            <div class="value" style="font-family: monospace; font-size: 0.85rem">${escapeHtml(certInfo.serialNumber)}</div>
          </div>
        ` : ''}
      </div>
    `;

    resultsDiv.classList.remove('hidden');
  }

  /**
   * Toggle technical details section
   */
  window.toggleTechDetails = function() {
    const details = document.getElementById('techDetails');
    const toggle = document.getElementById('techToggle');

    details.classList.toggle('expanded');
    toggle.classList.toggle('expanded');
  }

  /**
   * Copy fingerprint to clipboard
   */
  window.copyFingerprint = async function(fingerprint) {
    try {
      await navigator.clipboard.writeText(fingerprint);

      // Visual feedback
      const btn = document.getElementById('copyFingerprintBtn');
      const originalText = btn.innerHTML;
      btn.innerHTML = '✓ Copied!';
      btn.classList.add('copied');

      setTimeout(() => {
        btn.innerHTML = originalText;
        btn.classList.remove('copied');
      }, 2000);
    } catch (err) {
      console.error('Failed to copy:', err);
      alert('Failed to copy to clipboard');
    }
  }

  /**
   * Download certificate as PEM file
   */
  window.downloadCertificate = async function(domain) {
    try {
      const response = await fetch(`/api/check-cert.php?domain=${encodeURIComponent(domain)}&download=true`);

      if (!response.ok) {
        throw new Error('Failed to download certificate');
      }

      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${domain}.pem`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      console.error('Download failed:', err);
      alert('Failed to download certificate: ' + err.message);
    }
  }

  /**
   * Show error message
   */
  function showError(message) {
    errorDiv.innerHTML = `
      <div class="error-icon">⚠️</div>
      <div class="error-message">${escapeHtml(message)}</div>
    `;
    errorDiv.classList.remove('hidden');
  }

  /**
   * Hide error message
   */
  function hideError() {
    errorDiv.classList.add('hidden');
  }

  /**
   * Hide results
   */
  function hideResults() {
    resultsDiv.classList.add('hidden');
  }

  /**
   * Disable input during check
   */
  function disableInput() {
    domainInput.disabled = true;
    checkBtn.disabled = true;
  }

  /**
   * Enable input after check
   */
  function enableInput() {
    domainInput.disabled = false;
    checkBtn.disabled = false;
    domainInput.focus();
  }

  /**
   * Escape HTML to prevent XSS
   */
  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
  }

  // Initialize when DOM is ready
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
