import { InvalidInputError } from '../errors';

/**
 * A hub base URL in one spelling: http or https, no trailing slash, query, fragment or
 * credentials. Trust lists are stored per hub URL, so two spellings must not name two hubs.
 */
export const normalizeHubUrl = (raw: string): string => {
  const text = String(raw ?? '').trim();
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new InvalidInputError('url', 'the hub URL is not a valid URL');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new InvalidInputError('url', 'the hub URL must start with http:// or https://');
  }
  if (url.username || url.password) {
    throw new InvalidInputError('url', 'the hub URL must not carry credentials');
  }
  if (url.search || url.hash) {
    throw new InvalidInputError('url', 'the hub URL must not carry a query or a fragment');
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
};
