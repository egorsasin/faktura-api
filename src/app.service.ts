import { Injectable } from '@nestjs/common';
import fs from 'fs';
import path from 'path';
import crypto, {
  randomUUID,
  SignPrivateKeyInput,
  X509Certificate,
} from 'crypto';
import { SignatureAlgorithm, SignedXml } from 'xml-crypto';
import { Document, DOMParser, XMLSerializer, Element } from '@xmldom/xmldom';
import { createSignedProperties } from './xades';
import {
  C14N_EXC,
  DIGEST_SHA256,
  DS_NS,
  ENVELOPED_SIGNATURE,
  XADES_NS,
} from './constants';
import { canonicalize } from './xades-builder';

export enum ContextIdentifierType {
  NIP = 'Nip',
  INTERNAL_ID = 'InternalId',
  NIP_VAT_UE = 'NipVatUe',
  PEPPOL_ID = 'PeppolId',
}

export interface ContextIdentifier {
  type: ContextIdentifierType;
  value: string;
}

function buildContextIdentifier({ type, value }: ContextIdentifier): string {
  return `<${type}>${value}</${type}>`;
}

function toXmlString(item: Document | Element): string {
  return new XMLSerializer().serializeToString(item);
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

  const raw = fs.readFileSync(resolvedPath);

  if (raw.includes(Buffer.from('BEGIN CERTIFICATE', 'ascii'))) {
    return raw.toString('utf8');
  }

  const cert = new crypto.X509Certificate(raw);

  return cert.toString();
}

export function readPrivateKey(filePath: string, passphrase?: string) {
  const key = fs.readFileSync(filePath);
  const asText = key.toString('utf8');

  if (asText.includes('BEGIN')) {
    return crypto.createPrivateKey({
      key: asText,
      format: 'pem',
      passphrase,
    });
  }

  // const types: Array<'pkcs8' | 'pkcs1' | 'sec1'> = ['pkcs8', 'pkcs1', 'sec1'];

  // let lastError: unknown = null;

  // for (const type of types) {
  //   try {
  //     return crypto.createPrivateKey({
  //       key,
  //       format: 'der',
  //       type,
  //       passphrase: password,
  //     });
  //   } catch (err) {
  //     lastError = err;
  //   }
  // }
  // throw new Error(
  //   'Unable to load private key (unsupported format or wrong password).',
  //   {
  //     cause: lastError as Error,
  //   },
  // );
}

function sha256Base64(xml) {
  const shasum = crypto.createHash('sha256');
  shasum.update(xml, 'utf8');

  return shasum.digest('base64');
}

function signatureAlgorithmForCertificate(
  certificate: X509Certificate,
): string {
  const publicKeyType = certificate.publicKey.asymmetricKeyType;

  if (publicKeyType && ['rsa', 'ec'].includes(publicKeyType)) {
    const publicType = publicKeyType === 'ec' ? 'ecdsa' : publicKeyType;

    return `http://www.w3.org/2001/04/xmldsig-more#${publicType}-sha256`;
  }

  throw new Error(
    `Unsupported key type for XAdES: ${publicKeyType ?? 'unknown'}`,
  );
}

class EcdsaSha256 implements SignatureAlgorithm {
  public static uri = 'http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256';

  public getAlgorithmName(): string {
    return EcdsaSha256.uri;
  }

  public getSignature(signedInfo: string, key: string): string {
    const signer = crypto.createSign('SHA256');
    const signingKey: SignPrivateKeyInput = { key, dsaEncoding: 'ieee-p1363' };

    signer.update(signedInfo);

    return signer.sign(signingKey).toString('base64');
  }

  public verifySignature(): boolean {
    return true;
  }
}

@Injectable()
export class AppService {
  private readonly baseUrl = process.env.KSEF_BASE_URL;

  public async getHello(): Promise<any> {
    const url = `${this.baseUrl}/auth/challenge`;
    const { challenge } = await typedFetch<{ challenge: string }>(url, {
      method: 'POST',
    });

    return Promise.resolve(this.getData(challenge));
  }

  private getData(challenge: string) {
    const publicCert = readCertificateAsPem('cert/cert.crt');
    const privateKey = readPrivateKey('cert/cert.key', process.env.PASSPHRASE);

    if (!privateKey) {
      throw new Error('Private key is required to compute signature');
    }

    const signatureMethod = 'http://www.w3.org/2000/09/xmldsig#rsa-sha256';

    const certificate: X509Certificate = new X509Certificate(publicCert);
    const signatureAlgorithm: string =
      signatureAlgorithmForCertificate(certificate);

    // TODO: Remove hardcoded values with configurable ones
    const signedPropertiesId = 'SignedProperties';
    const contextIdentifier: ContextIdentifier = {
      type: ContextIdentifierType.NIP,
      value: process.env.KSEF_NIP || '',
    };

    const signedXml: SignedXml = new SignedXml({
      privateKey,
      publicCert,
      signatureAlgorithm,
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });

    signedXml.SignatureAlgorithms[EcdsaSha256.uri] = EcdsaSha256;

    // signedXml.addReference({
    //   xpath: "/*[local-name()='AuthTokenRequest']",
    //   transforms: [
    //     'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
    //     'http://www.w3.org/2001/10/xml-exc-c14n#',
    //   ],
    //   digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    //   isEmptyUri: true,
    // });

    // signedXml.addReference({
    //   xpath: `//*[local-name(.)='SignedProperties' and @Id='${signedPropertiesId}']`,
    //   transforms: ['http://www.w3.org/2001/10/xml-exc-c14n#'],
    //   digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    // });

    const xmlString = `
      <?xml version="1.0" encoding="UTF-8"?>
      <AuthTokenRequest xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns="http://ksef.mf.gov.pl/auth/token/2.0">
          <Challenge>${challenge}</Challenge>
          <ContextIdentifier>
              ${buildContextIdentifier(contextIdentifier)}
          </ContextIdentifier>
          <SubjectIdentifierType>certificateSubject</SubjectIdentifierType>
      </AuthTokenRequest>
      `.trim();

    const doc: Document = new DOMParser().parseFromString(
      xmlString,
      'application/xml',
    );

    const signatureId = `Signature-${randomUUID()}`;
    const signedProperties: Document = new DOMParser().parseFromString(
      createSignedProperties(certificate, signedPropertiesId),
      'text/xml',
    );
    const signedPropertiesElem: Element | null =
      signedProperties.documentElement;

    if (!signedPropertiesElem) {
      throw new Error(
        'SignedProperties element not found for digest computation',
      );
    }

    const qualifiedPropertiesStr: string = `   
      <ds:Object xmlns:ds="${DS_NS}">
        <xades:QualifyingProperties xmlns:xades="${XADES_NS}" Target="#${signatureId}">
          ${toXmlString(signedPropertiesElem)}
        </xades:QualifyingProperties>
      </ds:Object>
    `;

    const rootDigest: string = sha256Base64(toXmlString(doc));
    const signedPropertiesDigest = sha256Base64(
      canonicalize(signedPropertiesElem),
    );
    const signedInfoStr = `
      <ds:SignedInfo xmlns:ds="${DS_NS}">
        <ds:CanonicalizationMethod Algorithm="${C14N_EXC}"></ds:CanonicalizationMethod>
        <ds:SignatureMethod Algorithm="${signatureMethod}"></ds:SignatureMethod>
        <ds:Reference URI="">
          <ds:Transforms>
            <ds:Transform Algorithm="${ENVELOPED_SIGNATURE}"></ds:Transform>
            <ds:Transform Algorithm="${C14N_EXC}"></ds:Transform>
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
    `;
    const signedInfo = new DOMParser().parseFromString(
      signedInfoStr,
      'text/xml',
    );

    const algorithm = signedXml.SignatureAlgorithms[signatureAlgorithm];

    if (!algorithm) {
      throw new Error(
        `Signature algorithm '${signatureAlgorithm}' is not supported`,
      );
    }

    const signer = new algorithm();
    const signatureValue = signer.getSignature(
      canonicalize(signedInfo.documentElement as Element),
      privateKey,
    );

    const keyInfo = SignedXml.getKeyInfoContent({ publicCert, prefix: 'ds' });

    // Build complete Signature element with all components
    const signatureStr = `
      <ds:Signature xmlns:ds="${DS_NS}" Id="${signatureId}">
        ${toXmlString(signedInfo.documentElement as Element)}
        <ds:SignatureValue>${signatureValue}</ds:SignatureValue>
        <ds:KeyInfo>
          ${keyInfo}
        </ds:KeyInfo>
        ${qualifiedPropertiesStr}
      </ds:Signature>
    `;

    const signatureDoc = new DOMParser().parseFromString(
      signatureStr,
      'text/xml',
    );

    if (signatureDoc.documentElement) {
      doc.documentElement?.appendChild(signatureDoc.documentElement);
    }

    return toXmlString(doc);
  }
}
