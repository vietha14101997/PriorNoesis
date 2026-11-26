import { Calculator } from "./math.js";

export function renderTotal(n) {
  const calc = new Calculator();
  const total = calc.compute(n);
  return <span>{total}</span>;
}
