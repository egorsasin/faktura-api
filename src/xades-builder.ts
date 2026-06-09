import { createHash } from 'crypto';
import { ExclusiveCanonicalization } from 'xml-crypto';
import { Element } from '@xmldom/xmldom';
import { PEM_FORMAT_REGEX } from './constants';

export function canonicalize(
  node: Element,
  inclusiveNamespacesPrefixList: string[] = [],
): string {
  const c14n = new ExclusiveCanonicalization();

  return c14n.process(node as unknown as globalThis.Element, {
    inclusiveNamespacesPrefixList,
  });
}

/** SHA-256 digest (base64) of a canonicalized node. */
export function digestNode(
  node: Element,
  inclusiveNamespacesPrefixList: string[] = [],
): string {
  const canonical = canonicalize(node, inclusiveNamespacesPrefixList);

  return createHash('sha256').update(canonical, 'utf8').digest('base64');
}

/**
 * @param pem The PEM-encoded base64 certificate to strip headers from
 */
export function pemToDer(pem: string): Buffer {
  if (!PEM_FORMAT_REGEX.test(pem.trim())) {
    throw new Error('Invalid PEM format.');
  }

  return Buffer.from(
    pem
      .replace(/(\r\n|\r)/g, '')
      .replace(/-----BEGIN [A-Z\x20]{1,48}-----\n?/, '')
      .replace(/-----END [A-Z\x20]{1,48}-----\n?/, ''),
    'base64',
  );
}
