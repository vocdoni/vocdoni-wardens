import { HubDecodeError } from '../errors';
import type { ApiErrorDecoder, DecodedApiError } from '../hub/transport';
import type { Runtime } from './runtime';

/**
 * The transport's `ApiError` decoder: WASM `decode_api_error` on the runtime's stateless `work`
 * instance. Bytes that are not an `ApiError` give `null`, so the answer becomes a `HubHttpError`.
 */
export const wasmApiErrorDecoder =
  (runtime: () => Runtime): ApiErrorDecoder =>
  async body => {
    try {
      return JSON.parse(await runtime().call('decode_api_error', [body])) as DecodedApiError;
    } catch (err) {
      if (err instanceof HubDecodeError) return null;
      throw err;
    }
  };
