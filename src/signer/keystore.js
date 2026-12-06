import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync, existsSync, chmodSync, statSync } from 'node:fs';
import path from 'node:path';
import forge from 'node-forge';

const PRIVATE_KEY_MODE = 0o600;

export function loadBundledKeypair(keystoreDir) {
  const privateKeyPath = path.join(keystoreDir, 'signing-private.pem');
  const certPath = path.join(keystoreDir, 'signing-cert.pem');

  if (!existsSync(privateKeyPath) || !existsSync(certPath)) {
    throw new Error('Bundled keystore is missing. Add signing-private.pem and signing-cert.pem to src/signer/keystore.');
  }

  const stat = statSync(privateKeyPath);
  if ((stat.mode & 0o077) !== 0) {
    try {
      chmodSync(privateKeyPath, PRIVATE_KEY_MODE);
    } catch {}
  }
  const privateKeyPem = readFileSync(privateKeyPath, 'utf-8');
  const certificatePem = readFileSync(certPath, 'utf-8');
  return buildKeypair(privateKeyPem, certificatePem);
}

export function loadKeypairFromPem(privateKeyPem, certificatePem) {
  return buildKeypair(privateKeyPem, certificatePem);
}

function buildKeypair(privateKeyPem, certificatePem) {
  const privateKey = createPrivateKey(privateKeyPem);
  const cert = new X509Certificate(certificatePem);
  const keyPublicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const certPublicKey = cert.publicKey.export({ format: 'der', type: 'spki' });
  if (!certPublicKey.equals(keyPublicKey)) {
    throw new Error('The private key does not match the certificate.');
  }

  const forgeCert = forge.pki.certificateFromPem(certificatePem);
  const certificateDer = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(forgeCert)).getBytes(), 'binary');
  const commonName = forgeCert.subject.attributes.find((a) => a.name === 'commonName')?.value ?? 'ApkSigner';

  return {
    privateKeyPem,
    privateKey,
    publicKey: createPublicKey(privateKey),
    publicKeyDer: keyPublicKey,
    certificateDer,
    certificatePem,
    commonName,
  };
}
