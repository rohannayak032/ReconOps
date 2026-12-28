import { useSyncExternalStore } from 'react'

// A very small client-side router: the current path lives in the URL, and
// navigate() changes it with history.pushState. nginx (and Vite) send every
// unknown path to index.html, so a reload or a shared link opens the same page.

const NAVIGATE_EVENT = 'reconops:navigate'

function subscribe(onChange) {
  window.addEventListener('popstate', onChange) // back / forward buttons
  window.addEventListener(NAVIGATE_EVENT, onChange)
  return () => {
    window.removeEventListener('popstate', onChange)
    window.removeEventListener(NAVIGATE_EVENT, onChange)
  }
}

const getPath = () => window.location.pathname

export function navigate(path) {
  if (path === getPath()) return
  window.history.pushState(null, '', path)
  window.dispatchEvent(new Event(NAVIGATE_EVENT))
}

/** The current URL path, e.g. "/targets/<id>". Re-renders when it changes. */
export function usePath() {
  return useSyncExternalStore(subscribe, getPath)
}
