import forge from 'node-forge';

const { pki, md, asn1, random, util } = forge;
const encoder = new TextEncoder();
const pss = { name: 'RSA-PSS', saltLength: 32 };
const DAY = 86_400_000;
const signerName = 'SignVerify Demo Signer';
const textBytes = (text) => encoder.encode(text);
const toHex = (bytes) => Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
const fromBuffer = (buffer) => asn1.fromDer(util.createBuffer(buffer));

async function makeKeys(subtle) {
  const pair = await subtle.generateKey({ name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const [pkcs8, spki] = await Promise.all([subtle.exportKey('pkcs8', pair.privateKey), subtle.exportKey('spki', pair.publicKey)]);
  return { pair, privateKey: pki.privateKeyFromAsn1(fromBuffer(pkcs8)), publicKey: pki.publicKeyFromAsn1(fromBuffer(spki)) };
}

function issue(name, publicKey, issuer, signingKey, from, until, depth) {
  const cert = pki.createCertificate();
  cert.publicKey = publicKey;
  cert.serialNumber = `01${util.bytesToHex(random.getBytesSync(15))}`;
  cert.validity.notBefore = new Date(from);
  cert.validity.notAfter = new Date(until);
  cert.setSubject([{ name: 'commonName', value: name }, { name: 'organizationName', value: 'SignVerify Classroom Lab' }]);
  cert.setIssuer(issuer ? issuer.subject.attributes : cert.subject.attributes);
  const isCA = depth !== undefined;
  const usage = isCA ? { keyCertSign: true, cRLSign: true } : { digitalSignature: true };
  cert.setExtensions([
    { name: 'basicConstraints', critical: true, cA: isCA, ...(isCA ? { pathLenConstraint: depth } : {}) },
    { name: 'keyUsage', critical: true, ...usage },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: issuer ? issuer.generateSubjectKeyIdentifier().getBytes() : true },
  ]);
  cert.sign(signingKey, md.sha256.create());
  return pki.certificateFromPem(pki.certificateToPem(cert));
}

export const certificateName = (cert) => cert.subject.getField('CN').value;
export const certificateIssuer = (cert) => cert.issuer.getField('CN').value;
export const certificatePem = (cert) => pki.certificateToPem(cert);
export const certificateDer = (cert) => util.binary.raw.decode(asn1.toDer(pki.certificateToAsn1(cert)).getBytes());
export const certificateFingerprint = (cert) => md.sha256.create().update(asn1.toDer(pki.certificateToAsn1(cert)).getBytes()).digest().toHex().toUpperCase();
export const publicKeyFingerprint = (cert) => md.sha256.create().update(asn1.toDer(pki.publicKeyToAsn1(cert.publicKey)).getBytes()).digest().toHex().toUpperCase();

export async function createLab() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('이 실습에는 HTTPS 또는 localhost가 필요합니다.');
  const now = Date.now();
  const [rootKeys, issuerKeys, signerKeys, rogueKeys] = await Promise.all(Array.from({ length: 4 }, () => makeKeys(subtle)));
  const from = now - DAY;
  const root = issue('SignVerify Root CA', rootKeys.publicKey, null, rootKeys.privateKey, from, now + DAY * 365, 1);
  const intermediate = issue('SignVerify Issuing CA', issuerKeys.publicKey, root, rootKeys.privateKey, from, now + DAY * 180, 0);
  const request = pki.createCertificationRequest();
  request.publicKey = signerKeys.publicKey;
  request.setSubject([{ name: 'commonName', value: signerName }]);
  request.sign(signerKeys.privateKey, md.sha256.create());
  const csr = pki.certificationRequestFromPem(pki.certificationRequestToPem(request));
  if (!csr.verify() || csr.subject.getField('CN').value !== signerName) throw new Error('실습 발급 요청에 실패했습니다.');
  const issuedKey = csr.publicKey;
  const leaf = issue(signerName, issuedKey, intermediate, issuerKeys.privateKey, from, now + DAY * 30);
  const invalidSignature = issue(signerName, issuedKey, intermediate, rogueKeys.privateKey, from, now + DAY * 30);
  const expired = issue(signerName, issuedKey, intermediate, issuerKeys.privateKey, now - DAY * 16, now - DAY * 2);
  const rogueRoot = issue('External Demo Root', rogueKeys.publicKey, null, rogueKeys.privateKey, from, now + DAY * 365, 1);
  const rogueIntermediate = issue('SignVerify Issuing CA', issuerKeys.publicKey, rogueRoot, rogueKeys.privateKey, from, now + DAY * 180, 0);
  return {
    trustAnchor: certificateFingerprint(root),
    chainFor(kind) {
      if (kind === 'untrusted') return [rogueRoot, rogueIntermediate, leaf];
      if (kind === 'bad-signature') return [root, intermediate, invalidSignature];
      return [root, intermediate, kind === 'expired' ? expired : leaf];
    },
    sign: (text) => subtle.sign(pss, signerKeys.pair.privateKey, textBytes(text)),
  };
}

export const documentHash = async (text) => toHex(await crypto.subtle.digest('SHA-256', textBytes(text)));

export async function verifyDocument(cert, text, signature) {
  const spki = util.binary.raw.decode(asn1.toDer(pki.publicKeyToAsn1(cert.publicKey)).getBytes());
  const key = await crypto.subtle.importKey('spki', spki, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify(pss, key, signature, textBytes(text));
}

export function rootIsTrusted(root, trustAnchor) {
  return certificateFingerprint(root) === trustAnchor;
}

export function certificateSignaturesPass([root, intermediate, leaf]) {
  try {
    return root.verify(intermediate) && intermediate.verify(leaf);
  } catch {
    return false;
  }
}

export function certificatePolicyPass([root, intermediate, leaf], time = new Date()) {
  const validDates = [root, intermediate, leaf].every(({ validity }) => validity.notBefore <= time && time <= validity.notAfter);
  if (!validDates) return '유효기간을 벗어난 인증서가 있습니다.';
  const [rootConstraints, intermediateConstraints, leafConstraints] = [root, intermediate, leaf].map((cert) => cert.getExtension('basicConstraints'));
  const authorityUsage = [root, intermediate].every((cert) => cert.getExtension('keyUsage')?.keyCertSign);
  if (!rootConstraints?.cA || !intermediateConstraints?.cA || rootConstraints.pathLenConstraint < 1 || intermediateConstraints.pathLenConstraint !== 0 || !authorityUsage || leafConstraints?.cA || !leaf.getExtension('keyUsage')?.digitalSignature) {
    return '이 체인의 인증서 용도가 문서 서명 정책과 일치하지 않습니다.';
  }
  if (certificateName(leaf) !== signerName) return '인증서의 주체가 실습에 등록된 서명자와 일치하지 않습니다.';
  return null;
}
