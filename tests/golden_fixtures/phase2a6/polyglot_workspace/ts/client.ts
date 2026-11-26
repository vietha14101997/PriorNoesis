import type { Config } from './types';
import { Transport, sanitize } from './types';

export class HttpClient implements Transport {
  send(msg: string): boolean {
    return sanitize(msg).length > 0;
  }
}

export function dispatch(msg: string): boolean {
  const client = new HttpClient();
  return client.send(msg);
}
