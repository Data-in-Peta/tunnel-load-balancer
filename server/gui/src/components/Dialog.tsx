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

// ---- message and confirm dialogs (replace window.alert / window.confirm) ----

export type DialogKind = 'info' | 'success' | 'warning' | 'error' | 'confirm'

export interface DialogOpts {
  kind?: DialogKind
  title?: string
  text: ReactNode
  /** confirm: label of the OK button (default "OK") */
  ok?: string
  /** confirm: label of the cancel button (default "Cancel") */
  cancel?: string
  /** confirm: the OK button is red (destructive action) */
  danger?: boolean
}

type Pending = DialogOpts & { id: number; resolve: (yes: boolean) => void }

let enqueue: ((p: Pending) => void) | null = null
let seq = 0

/** showDialog opens a message or confirm dialog; resolves true on OK. */
export function showDialog(o: DialogOpts): Promise<boolean> {
  return new Promise((resolve) => {
    const p = { ...o, id: ++seq, resolve }
    if (enqueue) enqueue(p)
    else resolve(o.kind === 'confirm' ? window.confirm(String(o.text)) : (window.alert(String(o.text)), true))
  })
}

export const confirmDialog = (title: string, text: ReactNode, o: { ok?: string; danger?: boolean } = {}) =>
  showDialog({ kind: 'confirm', title, text, ...o })
export const errorDialog = (text: ReactNode, title = 'Something went wrong') => showDialog({ kind: 'error', title, text })
export const warnDialog = (text: ReactNode, title = 'Warning') => showDialog({ kind: 'warning', title, text })
export const infoDialog = (text: ReactNode, title = 'Information') => showDialog({ kind: 'info', title, text })

const KIND_TITLE: Record<DialogKind, string> = { info: 'Information', success: 'Done', warning: 'Warning', error: 'Something went wrong', confirm: 'Please confirm' }
const KIND_ICON: Record<DialogKind, string> = {
  info: 'M12 8h.01M11 12h1v5h1',
  success: 'M5 12.5l4.5 4.5L19 7.5',
  warning: 'M12 9v4M12 17h.01',
  error: 'M9 9l6 6M15 9l-6 6',
  confirm: 'M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17h.01'
}

/** DialogHost renders queued dialogs, one at a time; mount it once per app. */
export function DialogHost() {
  const [queue, setQueue] = useState<Pending[]>([])
  useEffect(() => {
    enqueue = (p) => setQueue((q) => [...q, p])
    return () => {
      enqueue = null
    }
  }, [])
  const cur = queue[0]
  const done = useCallback(
    (yes: boolean) => {
      if (!cur) return
      cur.resolve(yes)
      setQueue((q) => q.slice(1))
    },
    [cur]
  )
  if (!cur) return null
  const kind = cur.kind ?? 'info'
  const isConfirm = kind === 'confirm'
  return (
    <Modal
      key={cur.id}
      title={cur.title ?? KIND_TITLE[kind]}
      onClose={() => done(false)}
      sticky={isConfirm}
      actions={
        isConfirm ? (
          <>
            <button onClick={() => done(false)}>{cur.cancel ?? 'Cancel'}</button>
            <button className={cur.danger ? 'danger' : 'primary'} autoFocus onClick={() => done(true)}>
              {cur.ok ?? 'OK'}
            </button>
          </>
        ) : (
          <button className="primary" autoFocus onClick={() => done(true)}>
            OK
          </button>
        )
      }
    >
      <div className={'dlg-msg ' + kind}>
        <span className="dlg-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24">
            <circle cx="12" cy="12" r="9.5" />
            <path d={KIND_ICON[kind]} />
          </svg>
        </span>
        <div className="dlg-text">{cur.text}</div>
      </div>
    </Modal>
  )
}
