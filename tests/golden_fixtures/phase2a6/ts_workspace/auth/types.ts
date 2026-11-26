export interface Principal {
  id(): string;
}

export interface AuthPolicy {
  validate(token: string): boolean;
}

export function normalizeToken(raw: string): string {
  return raw.trim();
}
