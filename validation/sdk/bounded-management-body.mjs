// Consume at most 64KiB from a real fetch response before any JSON decoding.
// The request's original AbortSignal continues to bound every reader.read().
const LIMIT = 65536;
const decoder = new TextDecoder();
const dataDecoder = new TextDecoder('utf-8', { ignoreBOM: true });

export class ManagementBodyLimitError extends Error {
  constructor() {
    super('bounded_reply_required');
    this.name = 'ManagementBodyLimitError';
  }
}

export async function readManagementBody(response) {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value.byteLength > LIMIT - size) throw new ManagementBodyLimitError();
      size += value.byteLength;
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return bytes;
  } catch (error) {
    // Initiate cancellation immediately, but a stalled producer/cancel promise
    // must not hide the original limit/read failure or outlive its deadline.
    try { void reader.cancel(error).catch(() => {}); } catch {}
    throw error;
  } finally {
    reader.releaseLock();
  }
}

export async function readControlReply(response, dataEndpoint = false) {
  const raw = await readManagementBody(response);
  const mediaType = (response.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
  const declaredJSON = mediaType === 'application/json' || mediaType.endsWith('+json');
  if (raw.byteLength === 0 && !(dataEndpoint && declaredJSON)) return null;
  // Management is always JSON. Declared data JSON must not fall back, even empty;
  // plain-text denials preserve every decoded character for exact comparison.
  return !dataEndpoint || declaredJSON
    ? JSON.parse(decoder.decode(raw)) : dataDecoder.decode(raw);
}
