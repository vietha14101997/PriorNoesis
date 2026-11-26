export interface Config {
  host(): string;
}

export interface Transport {
  send(msg: string): boolean;
}

export function sanitize(s: string): string {
  return s.trim();
}
