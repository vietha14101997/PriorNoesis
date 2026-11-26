import { BaseBox, wrap } from './fmt.js';

export class InfoBox extends BaseBox {
  render(s) {
    return wrap(s);
  }
}

export function renderBox(s) {
  const box = new InfoBox();
  return <span>{box.render(s)}</span>;
}
