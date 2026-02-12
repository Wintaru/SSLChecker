/**
 * Certificate Parser Module
 * Formats and validates certificate data for display
 */

const CertificateParser = {
  /**
   * Parse and format certificate data
   * @param {Object} certData - Raw certificate data from API
   * @param {string} domain - Original domain queried
   * @returns {Object} Formatted certificate information
   */
  parse(certData, domain) {
    const expiryInfo = this.getExpirationStatus(certData.notAfter);
    const issuerName = this.formatIssuerName(certData.issuer);
    const chainInfo = this.getChainInfo(certData.issuer);

    return {
      domain: domain,
      commonName: certData.commonName || domain,
      issuer: issuerName,
      issuerOrg: this.extractIssuerOrganization(certData.issuer),
      notBefore: this.formatDate(certData.notBefore),
      notAfter: this.formatDate(certData.notAfter),
      expirationStatus: expiryInfo,  // Pass the entire status object
      daysUntilExpiry: expiryInfo.daysUntilExpiry,
      domains: certData.domains || [certData.commonName],
      chain: chainInfo,
      serialNumber: certData.serialNumber,
      signatureAlgorithm: certData.signatureAlgorithm,
      tlsVersion: certData.tlsVersion,
      version: certData.version,
      fingerprint: certData.fingerprint,
      keyUsage: certData.keyUsage,
      extendedKeyUsage: certData.extendedKeyUsage,
      ocspURL: certData.ocspURL,
      crlURL: certData.crlURL,
      grade: certData.grade,
      isValid: expiryInfo.isValid,
      source: certData.source || 'unknown'
    };
  },

  /**
   * Get expiration status with color coding
   */
  getExpirationStatus(notAfter) {
    const expiryDate = new Date(notAfter);
    const now = new Date();
    const daysUntilExpiry = Math.floor((expiryDate - now) / (1000 * 60 * 60 * 24));

    let status, color, cssClass, icon, isValid;

    if (daysUntilExpiry < 0) {
      status = 'EXPIRED';
      color = '#dc2626';
      cssClass = 'status-expired';
      icon = '❌';
      isValid = false;
    } else if (daysUntilExpiry < 30) {
      status = 'EXPIRING SOON';
      color = '#f76a0c';
      cssClass = 'status-expiring';
      icon = '⚠️';
      isValid = true;
    } else {
      status = 'VALID';
      color = '#6cb144';
      cssClass = 'status-valid';
      icon = '✓';
      isValid = true;
    }

    return {
      status,
      color,
      cssClass,
      icon,
      daysUntilExpiry,
      isValid
    };
  },

  /**
   * Format issuer name for display
   */
  formatIssuerName(issuer) {
    if (!issuer) return 'Unknown';

    // Extract common name from issuer string
    // Example: "C=US, O=Let's Encrypt, CN=R3"
    const cnMatch = issuer.match(/CN=([^,]+)/);
    if (cnMatch) {
      return cnMatch[1].trim();
    }

    // Extract organization if no CN
    const orgMatch = issuer.match(/O=([^,]+)/);
    if (orgMatch) {
      return orgMatch[1].trim();
    }

    return issuer;
  },

  /**
   * Extract issuer organization
   */
  extractIssuerOrganization(issuer) {
    if (!issuer) return 'Unknown';

    const orgMatch = issuer.match(/O=([^,]+)/);
    return orgMatch ? orgMatch[1].trim() : this.formatIssuerName(issuer);
  },

  /**
   * Get certificate chain information
   */
  getChainInfo(issuer) {
    if (!issuer) return 'Unknown';

    // Try to extract chain from issuer
    const parts = issuer.split(',').map(p => p.trim());
    const orgParts = parts
      .filter(p => p.startsWith('O=') || p.startsWith('CN='))
      .map(p => p.split('=')[1]);

    if (orgParts.length > 0) {
      return orgParts.join(' → ');
    }

    return this.formatIssuerName(issuer);
  },

  /**
   * Format date for display
   */
  formatDate(dateString) {
    if (!dateString) return 'Unknown';

    const date = new Date(dateString);

    if (isNaN(date.getTime())) {
      return dateString;
    }

    // Format as: "February 10, 2024"
    const options = {
      year: 'numeric',
      month: 'long',
      day: 'numeric'
    };

    return date.toLocaleDateString('en-US', options);
  },

  /**
   * Format relative date (e.g., "45 days")
   */
  formatRelativeDate(days) {
    if (days < 0) {
      return `${Math.abs(days)} days ago`;
    } else if (days === 0) {
      return 'today';
    } else if (days === 1) {
      return '1 day';
    } else {
      return `${days} days`;
    }
  },

  /**
   * Identify certificate authority
   */
  identifyCertificateAuthority(issuer) {
    if (!issuer) return 'Unknown CA';

    const lowerIssuer = issuer.toLowerCase();

    if (lowerIssuer.includes("let's encrypt")) {
      return "Let's Encrypt";
    } else if (lowerIssuer.includes('digicert')) {
      return 'DigiCert';
    } else if (lowerIssuer.includes('comodo') || lowerIssuer.includes('sectigo')) {
      return 'Sectigo (formerly Comodo)';
    } else if (lowerIssuer.includes('godaddy')) {
      return 'GoDaddy';
    } else if (lowerIssuer.includes('globalsign')) {
      return 'GlobalSign';
    } else if (lowerIssuer.includes('entrust')) {
      return 'Entrust';
    } else if (lowerIssuer.includes('thawte')) {
      return 'Thawte';
    } else if (lowerIssuer.includes('geotrust')) {
      return 'GeoTrust';
    } else if (lowerIssuer.includes('rapidssl')) {
      return 'RapidSSL';
    } else if (lowerIssuer.includes('cloudflare')) {
      return 'Cloudflare';
    } else if (lowerIssuer.includes('amazon') || lowerIssuer.includes('aws')) {
      return 'Amazon Trust Services';
    } else if (lowerIssuer.includes('google')) {
      return 'Google Trust Services';
    }

    return this.formatIssuerName(issuer);
  },

  /**
   * Evaluate signature algorithm security
   * Returns {color, icon, description}
   */
  evaluateSignatureAlgorithm(algo) {
    if (!algo) return null;

    const lowerAlgo = algo.toLowerCase();

    // Modern, recommended algorithms
    if (lowerAlgo.includes('ecdsa') && lowerAlgo.includes('sha256')) {
      return { color: '#6cb144', icon: '🟢', description: 'Modern & Recommended' };
    }
    if (lowerAlgo.includes('ecdsa') && lowerAlgo.includes('sha384')) {
      return { color: '#6cb144', icon: '🟢', description: 'Modern & Recommended' };
    }

    // Standard, secure algorithms
    if (lowerAlgo.includes('rsa') && lowerAlgo.includes('sha256')) {
      return { color: '#becd33', icon: '🟡', description: 'Standard & Secure' };
    }
    if (lowerAlgo.includes('rsa') && lowerAlgo.includes('sha384')) {
      return { color: '#becd33', icon: '🟡', description: 'Standard & Secure' };
    }
    if (lowerAlgo.includes('rsa') && lowerAlgo.includes('sha512')) {
      return { color: '#becd33', icon: '🟡', description: 'Standard & Secure' };
    }

    // Deprecated or weak algorithms
    if (lowerAlgo.includes('sha1') || lowerAlgo.includes('md5')) {
      return { color: '#dc2626', icon: '🔴', description: 'Deprecated & Insecure' };
    }

    // Unknown
    return { color: '#2d3748', icon: '⚪', description: 'Unknown' };
  },

  /**
   * Evaluate TLS version security
   * Returns {color, icon, description}
   */
  evaluateTLSVersion(version) {
    if (!version) return null;

    const lowerVersion = version.toLowerCase();

    // Modern TLS
    if (lowerVersion.includes('1.3')) {
      return { color: '#6cb144', icon: '🟢', description: 'Modern & Recommended' };
    }

    // Standard TLS
    if (lowerVersion.includes('1.2')) {
      return { color: '#becd33', icon: '🟡', description: 'Standard & Secure' };
    }

    // Deprecated/Insecure
    if (lowerVersion.includes('1.1') || lowerVersion.includes('1.0') || lowerVersion.includes('ssl')) {
      return { color: '#dc2626', icon: '🔴', description: 'Deprecated & Insecure' };
    }

    return { color: '#2d3748', icon: '⚪', description: 'Unknown' };
  },

  /**
   * Get recommendations based on certificate status
   */
  getRecommendations(certInfo) {
    const recommendations = [];

    if (!certInfo.isValid) {
      recommendations.push({
        type: 'critical',
        message: 'Certificate is expired! Renew immediately to avoid security warnings.'
      });
    } else if (certInfo.daysUntilExpiry < 30) {
      recommendations.push({
        type: 'warning',
        message: `Certificate expires in ${certInfo.daysUntilExpiry} days. Plan to renew soon.`
      });
    }

    if (certInfo.issuerOrg && certInfo.issuerOrg.toLowerCase().includes("let's encrypt")) {
      recommendations.push({
        type: 'info',
        message: "Let's Encrypt certificates auto-renew every 90 days. Ensure your renewal process is working."
      });
    }

    return recommendations;
  }
};

// Export for use in other modules
window.CertificateParser = CertificateParser;
