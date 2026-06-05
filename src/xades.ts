import { createHash, X509Certificate } from 'crypto';
import { DIGEST_SHA256, DS_NS, XADES_NS } from './constants';

/** Clock-skew buffer applied to the signing time (−1 minute). */
const CLOCK_SKEW_BUFFER_MS = -60_000;

function certificateDigestBase64(certificate: X509Certificate): string {
  return createHash('sha256').update(certificate.raw).digest('base64');
}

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

  const xadesObjectStr = `
    <xades:SignedProperties Id="${signedPropertiesId}" xmlns:ds="${DS_NS}" xmlns:xades="${XADES_NS}">
      <xades:SignedSignatureProperties>
        <xades:SigningTime>${signingTime.toISOString()}</xades:SigningTime>
        <xades:SigningCertificate>
          <xades:Cert>
            <xades:CertDigest>
              <ds:DigestMethod Algorithm="${DIGEST_SHA256}"/>
              <ds:DigestValue>${certificateDigestBase64(certificate)}</ds:DigestValue>
            </xades:CertDigest>
            <xades:IssuerSerial>
              <xades:X509IssuerName>${normalizeIssuerDn(certificate.issuer)}</xades:X509IssuerName>
              <xades:X509SerialNumber>${serialNumberDecimal(certificate.serialNumber)}</xades:X509SerialNumber>
            </xades:IssuerSerial>
          </xades:Cert>
        </xades:SigningCertificate>
      </xades:SignedSignatureProperties>
    </xades:SignedProperties>
  `;

  return xadesObjectStr.trim();
}
