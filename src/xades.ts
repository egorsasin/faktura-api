import { createHash, KeyLike, X509Certificate } from 'crypto';
import {
  DIGEST_SHA256,
  DS_NS,
  EXTRACT_X509_CERTS,
  XADES_NS,
} from './constants';
import { pemToDer } from './xades-builder';

/** Clock-skew buffer applied to the signing time (−1 minute). */
const CLOCK_SKEW_BUFFER_MS = -60_000;

function normalizeIssuerDn(issuer: string): string {
  return issuer
    .split('\n')
    .map((part) => part.trim())
    .filter(Boolean)
    .reverse()
    .join(', ');
}

function serialNumberDecimal(serialNumberHex: string): string {
  return BigInt(`0x${serialNumberHex}`).toString(10);
}

export function createSignedProperties(
  certificate: X509Certificate,
  signedPropertiesId: string,
): string {
  const signingTime = new Date(Date.now() + CLOCK_SKEW_BUFFER_MS);
  const digest: string = createHash('sha256')
    .update(certificate.raw)
    .digest('base64');

  return `
  <xades:SignedProperties xmlns:ds="${DS_NS}" xmlns:xades="${XADES_NS}" Id="${signedPropertiesId}">
    <xades:SignedSignatureProperties>
      <xades:SigningTime>${signingTime.toISOString()}</xades:SigningTime>
      <xades:SigningCertificate>
        <xades:Cert>
          <xades:CertDigest>
            <ds:DigestMethod Algorithm="${DIGEST_SHA256}"/>
            <ds:DigestValue>${digest}</ds:DigestValue>
          </xades:CertDigest>
          <xades:IssuerSerial>
            <ds:X509IssuerName>${normalizeIssuerDn(certificate.issuer)}</ds:X509IssuerName>
            <ds:X509SerialNumber>${serialNumberDecimal(certificate.serialNumber)}</ds:X509SerialNumber>
          </xades:IssuerSerial>
        </xades:Cert>
      </xades:SigningCertificate>
    </xades:SignedSignatureProperties>
  </xades:SignedProperties>
  `.trim();
}

export function getKeyInfoContent(
  publicCert: KeyLike,
  prefix: string,
): string | null {
  if (!publicCert) {
    return null;
  }

  prefix = prefix ? `${prefix}:` : '';

  if (Buffer.isBuffer(publicCert)) {
    publicCert = publicCert.toString('latin1');
  }

  const publicCertMatches =
    typeof publicCert === 'string'
      ? publicCert.match(EXTRACT_X509_CERTS) || []
      : [];

  let x509Certs = '';

  if (publicCertMatches.length) {
    x509Certs = publicCertMatches
      .map(
        (certificate: string) =>
          `<${prefix}X509Certificate>${pemToDer(certificate).toString(
            'base64',
          )}</${prefix}X509Certificate>`,
      )
      .join('');
  }

  return `<${prefix}X509Data>${x509Certs}</${prefix}X509Data>`;
}
