import { BaseWidget, formatBadge } from './widget.js';

export class CardWidget extends BaseWidget {
  render(text) {
    return formatBadge(text);
  }
}

export function renderCard(text) {
  const w = new CardWidget();
  return <div>{w.render(text)}</div>;
}
