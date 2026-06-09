import { Injectable } from '@nestjs/common';
import fs from 'fs';
import path from 'path';
import crypto, { createPrivateKey, randomUUID, X509Certificate } from 'crypto';

import { DOMParser } from '@xmldom/xmldom';
import { createSignedProperties, getKeyInfoContent } from './xades';
import {
  C14N_EXC,
  DIGEST_SHA256,
  DS_NS,
  ENVELOPED_SIGNATURE,
  XADES_NS,
} from './constants';
import { digestNode } from './xades-builder';

const AUTH_NAMESPACE = 'http://ksef.mf.gov.pl/auth/token/2.0';

export enum ContextIdentifierType {
  NIP = 'Nip',
  INTERNAL_ID = 'InternalId',
  NIP_VAT_UE = 'NipVatUe',
  PEPPOL_ID = 'PeppolId',
}

enum KeyFormat {
  PEM = 'pem',
  DER = 'der',
}

enum KeyType {
  PKCS1 = 'pkcs1',
  PKCS8 = 'pkcs8',
  SEC1 = 'sec1',
}

export interface ContextIdentifier {
  type: ContextIdentifierType;
  value: string;
}

function buildContextIdentifier({ type, value }: ContextIdentifier): string {
  return `<${type}>${value}</${type}>`;
}

export async function typedFetch<T>(
  url: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(url, options);

  if (!response.ok) {
    throw new Error(`Fetch failed with status ${response.status}`);
  }

  return response.json() as Promise<T>;
}

export function readCertificateAsPem(filePath: string): string {
  const resolvedPath = path.isAbsolute(filePath)
    ? filePath
    : path.resolve(process.cwd(), filePath);

  if (!fs.existsSync(resolvedPath)) {
    throw new Error(`Certificate not found at ${resolvedPath}`);
  }

  const raw: Buffer = fs.readFileSync(resolvedPath);

  if (raw.includes(Buffer.from('BEGIN CERTIFICATE', 'ascii'))) {
    return raw.toString('utf8');
  }

  const cert: X509Certificate = new X509Certificate(raw);

  return cert.toString();
}

export function readPrivateKey(filePath: string, passphrase?: string) {
  const key = fs.readFileSync(filePath);
  const asText = key.toString('utf8');

  if (asText.includes('BEGIN')) {
    return crypto.createPrivateKey({
      key: asText,
      format: KeyFormat.PEM,
      passphrase,
    });
  }

  const types: Array<KeyType> = [KeyType.PKCS8, KeyType.PKCS1, KeyType.SEC1];

  let lastError: unknown = null;

  for (const type of types) {
    try {
      return createPrivateKey({
        key,
        format: KeyFormat.DER,
        type,
        passphrase,
      });
    } catch (err) {
      lastError = err;
    }
  }
  throw new Error(
    'Unable to load private key (unsupported format or wrong password).',
    {
      cause: lastError as Error,
    },
  );
}

function sha256Base64(xml: string): string {
  const shasum = crypto.createHash('sha256');

  shasum.update(xml, 'utf8');

  return shasum.digest('base64');
}

@Injectable()
export class AppService {
  private readonly baseUrl = process.env.KSEF_BASE_URL;

  public async getHello(): Promise<any> {
    const url = `${this.baseUrl}/auth/challenge`;
    const { challenge } = await typedFetch<{ challenge: string }>(url, {
      method: 'POST',
    });

    const signedXml = this.getData(challenge);
    const authUrl = `${this.baseUrl}/auth/xades-signature?verifyCertificateChain=false`;

    return fetch(authUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/xml' },
      body: signedXml,
    }).then((response) => response.text());
  }

  private getData(challenge: string) {
    const publicCert = readCertificateAsPem('cert/cert.crt');
    const privateKey = readPrivateKey('cert/cert.key', process.env.PASSPHRASE);

    if (!privateKey) {
      throw new Error('Private key is required to compute signature');
    }

    const signatureMethod =
      'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';

    const certificate: X509Certificate = new X509Certificate(publicCert);

    // TODO: Remove hardcoded values with configurable ones
    const signedPropertiesId = 'SignedProperties';
    const contextIdentifier: ContextIdentifier = {
      type: ContextIdentifierType.NIP,
      value: process.env.KSEF_NIP || '',
    };

    const root = `
    <AuthTokenRequest xmlns="${AUTH_NAMESPACE}" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <Challenge>${challenge}</Challenge>
      <ContextIdentifier>${buildContextIdentifier(contextIdentifier)}</ContextIdentifier>
      <SubjectIdentifierType>certificateSubject</SubjectIdentifierType>
    </AuthTokenRequest>
    `.trim();

    const rootDigest: string = sha256Base64(root);

    // -- Signed properties -- //
    const signatureId = `Signature-${randomUUID()}`;
    const signedPropertiesXml = createSignedProperties(
      certificate,
      signedPropertiesId,
    );

    const signedPropertiesContextWrapper = `
    <ds:Signature xmlns:ds="${DS_NS}">
      <ds:Object>
      <xades:QualifyingProperties xmlns:xades="${XADES_NS}" Target="#${signatureId}">
        ${signedPropertiesXml}
      </xades:QualifyingProperties>
      </ds:Object>
    </ds:Signature>
    `.trim();

    const signedPropertiesContextDoc = new DOMParser().parseFromString(
      signedPropertiesContextWrapper,
      'application/xml',
    );
    const signedPropertiesElement =
      signedPropertiesContextDoc.getElementsByTagNameNS(
        XADES_NS,
        'SignedProperties',
      )[0];

    const signedPropertiesDigest = digestNode(signedPropertiesElement);

    const qualifiedPropertiesStr = `
    <ds:Object xmlns:ds="${DS_NS}">
      <xades:QualifyingProperties xmlns:xades="${XADES_NS}" Target="#${signatureId}">
        ${signedPropertiesXml}
      </xades:QualifyingProperties>
    </ds:Object>
    `.trim();

    const signedInfoXml = `
    <ds:SignedInfo xmlns:ds="${DS_NS}">
      <ds:CanonicalizationMethod Algorithm="${C14N_EXC}"></ds:CanonicalizationMethod>
      <ds:SignatureMethod Algorithm="${signatureMethod}"></ds:SignatureMethod>
      <ds:Reference URI="">
        <ds:Transforms>
          <ds:Transform Algorithm="${ENVELOPED_SIGNATURE}"></ds:Transform>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="${DIGEST_SHA256}"></ds:DigestMethod>
        <ds:DigestValue>${rootDigest}</ds:DigestValue>
      </ds:Reference>
      <ds:Reference Type="http://uri.etsi.org/01903#SignedProperties" URI="#${signedPropertiesId}">
        <ds:Transforms>
          <ds:Transform Algorithm="${C14N_EXC}"></ds:Transform>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="${DIGEST_SHA256}"></ds:DigestMethod>
        <ds:DigestValue>${signedPropertiesDigest}</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    `.trim();

    const signatureValue = crypto
      .sign('sha256', Buffer.from(signedInfoXml, 'utf8'), {
        key: privateKey,
        dsaEncoding: 'ieee-p1363',
      })
      .toString('base64');

    const keyInfo = `<ds:KeyInfo>${getKeyInfoContent(publicCert, 'ds')}</ds:KeyInfo>`;

    // Build complete Signature element with all components
    const signatureStr = `
    <ds:Signature xmlns:ds="${DS_NS}" Id="${signatureId}">
      ${signedInfoXml}
      <ds:SignatureValue>${signatureValue}</ds:SignatureValue>
      ${keyInfo}
      ${qualifiedPropertiesStr}
    </ds:Signature>
    `.trim();

    return `<?xml version="1.0" encoding="utf-8"?>${root.replace('</AuthTokenRequest>', `${signatureStr}</AuthTokenRequest>`)}`;
  }
}
