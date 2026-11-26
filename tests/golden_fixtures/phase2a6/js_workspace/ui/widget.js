export function formatBadge(text) {
  return '[' + text + ']';
}

export class BaseWidget {
  label(text) {
    return formatBadge(text);
  }
}
