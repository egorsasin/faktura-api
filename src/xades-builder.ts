import { createHash } from 'crypto';
import { ExclusiveCanonicalization } from 'xml-crypto';
import { Element } from '@xmldom/xmldom';

export function canonicalize(
  node: Element,
  inclusiveNamespacesPrefixList: string[] = [],
): string {
  const c14n = new ExclusiveCanonicalization();

  // xml-crypto expects DOM Element, but xmldom Element is compatible at runtime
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
