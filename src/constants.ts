export const DS_NS = 'http://www.w3.org/2000/09/xmldsig#';
export const C14N_EXC = 'http://www.w3.org/2001/10/xml-exc-c14n#';
export const ENVELOPED_SIGNATURE =
  'http://www.w3.org/2000/09/xmldsig#enveloped-signature';
export const DIGEST_SHA256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
export const XADES_NS = 'http://uri.etsi.org/01903/v1.3.2#';

export const EXTRACT_X509_CERTS = new RegExp(
  '-----BEGIN CERTIFICATE-----[^-]*-----END CERTIFICATE-----',
  'g',
);
export const PEM_FORMAT_REGEX = new RegExp(
  '^-----BEGIN [A-Z\x20]{1,48}-----([^-]*)-----END [A-Z\x20]{1,48}-----$',
  's',
);
