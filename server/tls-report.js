import tls from 'node:tls';

export function getInspectionHost(env = process.env) {
  const host = (env.TLS_REPORT_HOST || env.VERCEL_PROJECT_PRODUCTION_URL || '').toLowerCase();
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.vercel\.app$/.test(host) ? host : null;
}

export function inspectCertificate(host) {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({ host, port: 443, servername: host, minVersion: 'TLSv1.2', rejectUnauthorized: true });
    socket.setTimeout(5500, () => socket.destroy(new Error('TLS check timed out')));
    socket.once('error', reject);
    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerX509Certificate();
        const cipher = socket.getCipher();
        if (!socket.authorized || !cert?.checkHost(host)) throw new Error('Certificate was not accepted');
        resolve({
          host, protocol: socket.getProtocol(), cipher: cipher.standardName ?? cipher.name,
          subject: cert.subject, issuer: cert.issuer, names: cert.subjectAltName,
          from: new Date(cert.validFrom), until: new Date(cert.validTo), fingerprint: cert.fingerprint256,
          observedAt: new Date(),
        });
      } catch (error) { reject(error); }
      finally { socket.destroy(); }
    });
  });
}
