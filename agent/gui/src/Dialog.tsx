// Organization: Data in Peta
// Author: Arpana Shrivastva

// Shared by the server and agent GUIs (keep both copies identical):
// server/gui/src/components/Dialog.tsx and agent/gui/src/Dialog.tsx.
import { useCallback, useEffect, useRef, useState, type PointerEvent as RPointerEvent, type ReactNode } from 'react'

const INTERACTIVE = 'button, input, select, textarea, a, [data-nodrag]'

/**
 * Modal is a dialog window. Drag it by its title bar (double-click the bar
 * to put it back); it stays inside the window. Esc or the close button
 * closes it; so does a click on the backdrop unless `sticky` is set.
 */
export function Modal({
  title,
  sub,
  onClose,
  children,
  actions,
  wide,
  sticky
}: {
  title: string
  sub?: ReactNode
  onClose: () => void
  children: ReactNode
  actions?: ReactNode
  wide?: boolean
  sticky?: boolean
}) {
  const box = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ x: 0, y: 0 })
  const [dragging, setDragging] = useState(false)

  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', k)
    return () => window.removeEventListener('keydown', k)
  }, [onClose])

  // Keep the title bar reachable when the window shrinks.
  useEffect(() => {
    const fit = () => setPos((p) => clampPos(box.current, p, p))
    window.addEventListener('resize', fit)
    return () => window.removeEventListener('resize', fit)
  }, [])

  const startDrag = useCallback(
    (e: RPointerEvent<HTMLDivElement>) => {
      if (e.button !== 0 || (e.target as HTMLElement).closest(INTERACTIVE)) return
      const el = e.currentTarget
      el.setPointerCapture(e.pointerId)
      const origin = { cx: e.clientX, cy: e.clientY, x: pos.x, y: pos.y }
      setDragging(true)
      const move = (ev: PointerEvent) => {
        const want = { x: origin.x + ev.clientX - origin.cx, y: origin.y + ev.clientY - origin.cy }
        setPos((cur) => clampPos(box.current, cur, want))
      }
      const up = () => {
        setDragging(false)
        el.removeEventListener('pointermove', move)
        el.removeEventListener('pointerup', up)
        el.removeEventListener('pointercancel', up)
      }
      el.addEventListener('pointermove', move)
      el.addEventListener('pointerup', up)
      el.addEventListener('pointercancel', up)
    },
    [pos]
  )

  return (
    <div className="backdrop" onMouseDown={(e) => !sticky && e.target === e.currentTarget && onClose()}>
      <div
        ref={box}
        className={'modal' + (wide ? ' wide' : '') + (dragging ? ' dragging' : '')}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={{ transform: `translate(${pos.x}px, ${pos.y}px)` }}
      >
        <div className="modal-head" onPointerDown={startDrag} onDoubleClick={() => setPos({ x: 0, y: 0 })} title="Drag to move; double-click to center">
          <span className="modal-grip" aria-hidden="true">
            <svg viewBox="0 0 12 18">
              {[3, 9].map((x) => [3, 9, 15].map((y) => <circle key={`${x}-${y}`} cx={x} cy={y} r="1.4" />))}
            </svg>
          </span>
          <div className="modal-title">
            <h2>{title}</h2>
            {sub && <div className="modal-sub">{sub}</div>}
          </div>
          <button className="modal-x" onClick={onClose} aria-label="Close">
            <svg viewBox="0 0 24 24">
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
        </div>
        <div className="modal-body">{children}</div>
        {actions && <div className="actions">{actions}</div>}
      </div>
    </div>
  )
}

/** clampPos keeps at least the title bar of the dialog on screen. */
function clampPos(el: HTMLDivElement | null, cur: { x: number; y: number }, want: { x: number; y: number }) {
  if (!el) return want
  const r = el.getBoundingClientRect()
  const left0 = r.left - cur.x
  const top0 = r.top - cur.y
  const minX = 96 - r.width - left0
  const maxX = window.innerWidth - 96 - left0
  const minY = 8 - top0
  const maxY = window.innerHeight - 52 - top0
  return { x: Math.min(maxX, Math.max(minX, want.x)), y: Math.min(maxY, Math.max(minY, want.y)) }
}

/** CopyField shows a secret or value with a copy button. */
export function CopyField({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [done, setDone] = useState(false)
  const copy = () =>
    copyText(value).then((ok) => {
      if (ok) (setDone(true), setTimeout(() => setDone(false), 1600))
    })
  return (
    <div className="copy-field">
      <code>{value}</code>
      <button className="small" onClick={copy}>
        {done ? 'Copied' : label}
      </button>
    </div>
  )
}

/** copyText puts text on the clipboard; false when the browser refuses. */
export async function copyText(v: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(v)
      return true
    } catch {
      /* fall through */
    }
  }
  return fallbackCopy(v)
}

// The GUIs may run on plain IPs where the async clipboard API is missing.
function fallbackCopy(v: string) {
  const t = document.createElement('textarea')
  t.value = v
  t.style.position = 'fixed'
  t.style.opacity = '0'
  document.body.appendChild(t)
  t.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } catch {
    ok = false
  }
  t.remove()
  return ok
}
