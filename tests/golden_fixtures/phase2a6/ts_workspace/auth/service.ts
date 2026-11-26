import type { Principal } from './types';
import { AuthPolicy, normalizeToken } from './types';

export class SessionAuth implements AuthPolicy {
  validate(token: string): boolean {
    return normalizeToken(token).length > 0;
  }
}

export function checkAccess(token: string): boolean {
  const s = new SessionAuth();
  return s.validate(token);
}
