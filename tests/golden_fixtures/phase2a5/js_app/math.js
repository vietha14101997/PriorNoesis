export function add(a, b) {
  return a + b;
}

export class Calculator {
  compute(x) {
    return add(x, 1);
  }
}
