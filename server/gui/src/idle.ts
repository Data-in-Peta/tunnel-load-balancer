// Organization: Data in Peta
// Author: Arpana Shrivastva

// Shared by the server and agent GUIs (keep both copies identical):
// server/gui/src/idle.ts and agent/gui/src/idle.ts.
import { useEffect, useRef } from 'react'

/** IDLE_MINUTES: a signed-in GUI without user activity this long signs out
 * (the server and the agent also end a session without requests as long). */
export const IDLE_MINUTES = 60

const KEY = 'tlb-last-activity'
const EVENTS = ['mousemove', 'mousedown', 'keydown', 'wheel', 'touchstart', 'scroll'] as const

/**
 * useIdleSignOut calls onIdle after IDLE_MINUTES without mouse, keyboard,
 * touch or scroll activity. Activity in any tab of the same GUI counts
 * (shared through localStorage); background polling does not.
 */
export function useIdleSignOut(onIdle: () => void) {
  const cb = useRef(onIdle)
  cb.current = onIdle
  useEffect(() => {
    const limit = IDLE_MINUTES * 60_000
    let last = Date.now()
    let marked = 0
    const mark = () => {
      last = Date.now()
      try {
        localStorage.setItem(KEY, String(last))
      } catch {
        /* storage unavailable: this tab alone */
      }
    }
    const seen = () => {
      try {
        return Math.max(last, Number(localStorage.getItem(KEY)) || 0)
      } catch {
        return last
      }
    }
    const onActivity = () => {
      const n = Date.now()
      if (n - marked > 5000) {
        marked = n
        mark()
      }
    }
    mark()
    EVENTS.forEach((e) => window.addEventListener(e, onActivity, { passive: true }))
    const timer = window.setInterval(() => {
      if (Date.now() - seen() > limit) {
        window.clearInterval(timer)
        cb.current()
      }
    }, 30_000)
    return () => {
      EVENTS.forEach((e) => window.removeEventListener(e, onActivity))
      window.clearInterval(timer)
    }
  }, [])
}
