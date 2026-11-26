export interface RecordMeta {
  tag(): string;
}

export class BaseStore {
  prefix(): string {
    return 'k:';
  }
}

export function makeKey(part: string): string {
  return part;
}
