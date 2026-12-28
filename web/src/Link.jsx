import { navigate } from './router.js'

/**
 * An ordinary <a href> that switches pages without a full reload. Ctrl/Cmd/
 * Shift-click and middle-click keep the browser's normal behaviour (new tab).
 */
export function Link({ to, children, ...rest }) {
  function onClick(event) {
    if (event.defaultPrevented || event.button !== 0) return
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigate(to)
  }

  return (
    <a href={to} onClick={onClick} {...rest}>
      {children}
    </a>
  )
}
