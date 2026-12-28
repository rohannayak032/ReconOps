import { useEffect, useState } from 'react'

const RESET_MS = 2000
const LABELS = { idle: 'Copy', copied: 'Copied!', failed: 'Copy failed' }

/** Copies `text` to the clipboard and says whether it worked for a moment. */
export function CopyButton({ text, label }) {
  const [state, setState] = useState('idle')

  useEffect(() => {
    if (state === 'idle') return undefined
    const timer = setTimeout(() => setState('idle'), RESET_MS)
    return () => clearTimeout(timer)
  }, [state])

  async function copy() {
    try {
      // navigator.clipboard only exists on https or localhost pages.
      if (!navigator.clipboard) throw new Error('clipboard not available')
      await navigator.clipboard.writeText(text)
      setState('copied')
    } catch {
      setState('failed')
    }
  }

  return (
    <button type="button" className="copy" onClick={copy} aria-label={`Copy ${label}`}>
      <span aria-live="polite">{LABELS[state]}</span>
    </button>
  )
}
