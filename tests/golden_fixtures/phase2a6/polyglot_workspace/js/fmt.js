export function wrap(s) {
  return '[' + s + ']';
}

export class BaseBox {
  format(s) {
    return wrap(s);
  }
}
