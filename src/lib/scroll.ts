export function nextHeaderCollapsedState(el: HTMLDivElement, prevCollapsed: boolean): boolean {
  if (prevCollapsed) {
    return el.scrollTop >= 4;
  }
  return el.scrollTop > 48 && el.scrollHeight - el.clientHeight > 96;
}
