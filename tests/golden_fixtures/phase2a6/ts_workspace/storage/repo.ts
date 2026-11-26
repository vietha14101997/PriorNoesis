import type { RecordMeta } from './base';
import { BaseStore, makeKey } from './base';

export class MemoryStore extends BaseStore {
  load(id: string): string {
    return this.prefix() + makeKey(id);
  }
}

export function fetchItem(id: string): string {
  const st = new MemoryStore();
  return st.load(id);
}
