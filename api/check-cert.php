<?php
/**
 * Simple SSL Certificate Checker API
 * Just upload this file to your server - no configuration needed!
 *
 * Usage: /api/check-cert.php?domain=example.com
 */

// Get domain and download flag from query parameters
$domain = $_GET['domain'] ?? '';
$downloadMode = isset($_GET['download']) && $_GET['download'] === 'true';

if (empty($domain)) {
    header('Content-Type: application/json');
    header('Access-Control-Allow-Origin: *');
    http_response_code(400);
    echo json_encode(['error' => 'Domain parameter required']);
    exit;
}

// Clean domain (remove protocol, trailing slash)
$domain = preg_replace('#^https?://#', '', $domain);
$domain = rtrim($domain, '/');

// Set headers based on mode
if (!$downloadMode) {
    header('Content-Type: application/json');
    header('Access-Control-Allow-Origin: *');
}

try {
    // Create SSL context
    $context = stream_context_create([
        'ssl' => [
            'capture_peer_cert' => true,
            'capture_peer_cert_chain' => true,
            'verify_peer' => false, // Don't fail on self-signed certs
            'verify_peer_name' => false,
        ]
    ]);

    // Connect to server and get certificate
    $client = @stream_socket_client(
        "ssl://{$domain}:443",
        $errno,
        $errstr,
        30,
        STREAM_CLIENT_CONNECT,
        $context
    );

    if (!$client) {
        throw new Exception("Connection failed: {$errstr}");
    }

    // Get certificate details
    $params = stream_context_get_params($client);
    $cert = openssl_x509_parse($params['options']['ssl']['peer_certificate']);

    if (!$cert) {
        throw new Exception('Failed to parse certificate');
    }

    // Extract certificate chain
    $chain = [];
    if (isset($params['options']['ssl']['peer_certificate_chain'])) {
        foreach ($params['options']['ssl']['peer_certificate_chain'] as $chainCert) {
            $chainInfo = openssl_x509_parse($chainCert);
            if ($chainInfo && isset($chainInfo['issuer']['O'])) {
                $chain[] = $chainInfo['issuer']['O'];
            }
        }
    }

    // Extract Subject Alternative Names (SANs)
    $domains = [];
    if (isset($cert['extensions']['subjectAltName'])) {
        $sans = explode(', ', $cert['extensions']['subjectAltName']);
        foreach ($sans as $san) {
            if (strpos($san, 'DNS:') === 0) {
                $domains[] = substr($san, 4);
            }
        }
    }

    // If no SANs, use CN
    if (empty($domains) && isset($cert['subject']['CN'])) {
        $domains[] = $cert['subject']['CN'];
    }

    // Extract additional certificate details
    $signatureAlgo = $cert['signatureTypeSN'] ?? $cert['signatureTypeLN'] ?? 'Unknown';
    $version = $cert['version'] ?? null;

    // Get certificate fingerprint (SHA-256) and format with colons
    $certPEM = $params['options']['ssl']['peer_certificate'];
    $fingerprint = null;
    if ($certPEM) {
        $certData = openssl_x509_read($certPEM);
        if ($certData) {
            openssl_x509_export($certData, $certPEMString);
            $fp = openssl_x509_fingerprint($certData, 'sha256');
            // Format fingerprint with colons: AB:CD:EF:...
            $fingerprint = strtoupper(implode(':', str_split($fp, 2)));
        }
    }

    // Get TLS version (from stream metadata)
    $tlsVersion = null;
    if ($client) {
        $crypto = stream_get_meta_data($client);
        if (isset($crypto['crypto']['protocol'])) {
            $tlsVersion = $crypto['crypto']['protocol'];
        }
    }

    // Extract key usage and extended key usage
    $keyUsage = $cert['extensions']['keyUsage'] ?? null;
    $extKeyUsage = $cert['extensions']['extendedKeyUsage'] ?? null;

    // Extract OCSP and CRL URLs
    $ocspURL = null;
    $crlURL = null;
    if (isset($cert['extensions']['authorityInfoAccess'])) {
        if (preg_match('/OCSP - URI:(.+)/', $cert['extensions']['authorityInfoAccess'], $matches)) {
            $ocspURL = trim($matches[1]);
        }
    }
    if (isset($cert['extensions']['crlDistributionPoints'])) {
        if (preg_match('/URI:(.+)/', $cert['extensions']['crlDistributionPoints'], $matches)) {
            $crlURL = trim($matches[1]);
        }
    }

    // Download mode: Return certificate as PEM file
    if ($downloadMode && isset($certPEMString)) {
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="' . $domain . '.pem"');
        header('Access-Control-Allow-Origin: *');
        echo $certPEMString;
        exit;
    }

    // Build response
    $response = [
        'commonName' => $cert['subject']['CN'] ?? $domain,
        'issuer' => $cert['issuer']['CN'] ?? $cert['issuer']['O'] ?? 'Unknown',
        'issuerOrg' => $cert['issuer']['O'] ?? 'Unknown',
        'notBefore' => date('c', $cert['validFrom_time_t']),
        'notAfter' => date('c', $cert['validTo_time_t']),
        'serialNumber' => $cert['serialNumberHex'] ?? $cert['serialNumber'] ?? null,
        'domains' => $domains,
        'chain' => implode(' → ', array_reverse($chain)),
        'signatureAlgorithm' => $signatureAlgo,
        'tlsVersion' => $tlsVersion,
        'version' => $version !== null ? "v" . ($version + 1) : null, // Convert 2 -> v3
        'fingerprint' => $fingerprint,
        'keyUsage' => $keyUsage,
        'extendedKeyUsage' => $extKeyUsage,
        'ocspURL' => $ocspURL,
        'crlURL' => $crlURL,
        'source' => 'direct'
    ];

    echo json_encode($response, JSON_PRETTY_PRINT);

} catch (Exception $e) {
    if (!headers_sent()) {
        header('Content-Type: application/json');
        header('Access-Control-Allow-Origin: *');
    }
    http_response_code(500);
    echo json_encode(['error' => $e->getMessage()]);
} finally {
    if (isset($client)) {
        fclose($client);
    }
}
