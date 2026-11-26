export function add(a, b) {
  return a + b;
}

export class BaseCalc {
  scale(x) {
    return add(x, 1);
  }
}
