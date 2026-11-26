import { BaseCalc, add } from './base.js';

export class TaxCalc extends BaseCalc {
  compute(x) {
    return add(x, 2);
  }
}

export function calcOrder(x) {
  const c = new TaxCalc();
  return c.compute(x);
}
