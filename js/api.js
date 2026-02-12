/**
 * API Module - Handles certificate checking
 * Uses a serverless function to fetch SSL certificate details
 */

const CertificateAPI = {
  /**
   * Check SSL certificate for a domain
   * @param {string} domain - Domain name to check
   * @returns {Promise<Object>} Certificate data
   */
  async checkCertificate(domain) {
    // Automatic fallback: Try PHP backend first, then CT logs
    try {
      // Try PHP backend first (real-time validation)
      return await this.checkViaServerless(domain);
    } catch (phpError) {
      console.warn('PHP backend failed, trying Certificate Transparency logs...', phpError);

      try {
        // Fallback to Certificate Transparency logs
        const result = await this.checkViaCertificateTransparency(domain);
        result.fallbackUsed = true;
        return result;
      } catch (ctError) {
        // Both methods failed
        throw new Error(this.getHelpfulErrorMessage(phpError, ctError, domain));
      }
    }
  },

  /**
   * Generate helpful error messages based on failure type
   */
  getHelpfulErrorMessage(phpError, ctError, domain) {
    const phpMsg = phpError?.message || '';
    const ctMsg = ctError?.message || '';

    // Connection failures
    if (phpMsg.includes('Connection failed') || phpMsg.includes('timeout')) {
      return `Unable to connect to ${domain}. The server may be down or blocking connections.`;
    }

    // Domain not found
    if (ctMsg.includes('No certificates found')) {
      return `No SSL certificate found for ${domain}. Check the domain name spelling or verify the site uses HTTPS.`;
    }

    // Certificate errors
    if (phpMsg.includes('Failed to parse certificate')) {
      return `Certificate exists but appears to be invalid or corrupted for ${domain}.`;
    }

    // Generic fallback
    return `Unable to retrieve certificate for ${domain}. Please verify the domain name and try again.`;
  },

  /**
   * Check certificate using Certificate Transparency logs (crt.sh)
   * Fast but only shows issuance history, not current validity
   */
  async checkViaCertificateTransparency(domain) {
    // Try multiple search strategies for wildcard certificates
    const searchTerms = [
      domain,                          // Try exact domain first
      this.getBaseDomain(domain),     // Try base domain (for wildcards)
      `%.${this.getBaseDomain(domain)}` // Try wildcard pattern
    ];

    for (const searchTerm of searchTerms) {
      try {
        const url = `https://crt.sh/?q=${encodeURIComponent(searchTerm)}&output=json`;
        const response = await fetch(url);

        if (!response.ok) continue; // Try next search term

        const data = await response.json();

        if (!data || data.length === 0) continue; // Try next search term

        // Filter to only currently valid certificates
        const now = new Date();
        const validCerts = data.filter(cert => {
          const notBefore = new Date(cert.not_before);
          const notAfter = new Date(cert.not_after);
          return now >= notBefore && now <= notAfter;
        });

        if (validCerts.length === 0) continue; // Try next search term

        // Get the certificate that expires furthest in the future
        const latestCert = validCerts.sort((a, b) =>
          new Date(b.not_after) - new Date(a.not_after)
        )[0];

        return {
          commonName: latestCert.common_name,
          issuer: latestCert.issuer_name,
          notBefore: latestCert.not_before,
          notAfter: latestCert.not_after,
          serialNumber: latestCert.serial_number,
          domains: this.extractDomains(latestCert.name_value),
          source: 'crt.sh'
        };
      } catch (err) {
        // Continue to next search term
        continue;
      }
    }

    throw new Error('No certificates found for this domain');
  },

  /**
   * Extract base domain from subdomain
   * e.g., "sub.example.com" → "example.com"
   */
  getBaseDomain(domain) {
    const parts = domain.split('.');
    if (parts.length <= 2) return domain;

    // Return last two parts (handles most cases)
    // For proper TLD handling, would need a library
    return parts.slice(-2).join('.');
  },

  /**
   * Check certificate using SSL Labs API (comprehensive but slow)
   */
  async checkViaSSLLabs(domain) {
    const baseUrl = 'https://api.ssllabs.com/api/v3';

    // Start new assessment
    const startUrl = `${baseUrl}/analyze?host=${encodeURIComponent(domain)}&startNew=on&all=done`;
    await fetch(startUrl);

    // Poll for results
    const pollUrl = `${baseUrl}/analyze?host=${encodeURIComponent(domain)}&all=done`;
    let attempts = 0;
    const maxAttempts = 60; // 5 minutes max

    while (attempts < maxAttempts) {
      await this.sleep(5000); // Wait 5 seconds

      const response = await fetch(pollUrl);
      const data = await response.json();

      if (data.status === 'READY' || data.status === 'ERROR') {
        if (data.status === 'ERROR') {
          throw new Error(data.statusMessage || 'SSL Labs returned an error');
        }

        // Extract certificate info from first endpoint
        const endpoint = data.endpoints[0];
        if (!endpoint || !endpoint.details) {
          throw new Error('No certificate details available');
        }

        const cert = endpoint.details.cert;
        return {
          commonName: cert.commonNames[0],
          issuer: cert.issuerLabel,
          notBefore: new Date(cert.notBefore).toISOString(),
          notAfter: new Date(cert.notAfter).toISOString(),
          domains: cert.altNames || [cert.commonNames[0]],
          grade: data.endpoints[0].grade,
          source: 'ssllabs'
        };
      }

      attempts++;
    }

    throw new Error('Timeout waiting for SSL Labs assessment');
  },

  /**
   * Check certificate via custom serverless function
   * This would be deployed to Vercel/Netlify/AWS Lambda
   */
  async checkViaServerless(domain) {
    // This would call your serverless function endpoint
    // Example: https://your-app.vercel.app/api/check-cert?domain=example.com
    const apiEndpoint = `/api/check-cert.php?domain=${encodeURIComponent(domain)}`;

    const response = await fetch(apiEndpoint);

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.message || 'Failed to check certificate');
    }

    return await response.json();
  },

  /**
   * Extract unique domains from certificate name value
   */
  extractDomains(nameValue) {
    if (!nameValue) return [];

    const domains = nameValue
      .split('\n')
      .map(d => d.trim())
      .filter(d => d.length > 0);

    // Remove duplicates and sort
    return [...new Set(domains)].sort();
  },

  /**
   * Sleep helper for polling
   */
  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  },

  /**
   * Validate domain format
   */
  validateDomain(domain) {
    // Remove protocol if present
    domain = domain.replace(/^https?:\/\//, '');

    // Remove trailing slash
    domain = domain.replace(/\/$/, '');

    // Remove www. prefix for checking
    const cleanDomain = domain.replace(/^www\./, '');

    // Validate format
    const domainRegex = /^[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9](?:\.[a-zA-Z]{2,})+$/;

    if (!domainRegex.test(cleanDomain)) {
      return null;
    }

    return domain; // Return original (may include www.)
  }
};

// Export for use in other modules
window.CertificateAPI = CertificateAPI;
