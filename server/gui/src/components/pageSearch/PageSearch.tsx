// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react'
import { searchItems, stem, type SearchItem } from './pageSearchEngine'

const SearchGlyph = () => (
  <svg className="psearch-ico" viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
    <circle cx="11" cy="11" r="7" />
    <path d="m20 20-3.5-3.5" />
  </svg>
)

function highlight(text: string, query: string): ReactNode {
  const words = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w && !/[*?]/.test(w))
    .map(stem)
    .sort((a, b) => b.length - a.length)
  if (!words.length) return text
  const re = new RegExp(`(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'ig')
  return text.split(re).map((part, i) => (i % 2 ? <mark key={i}>{part}</mark> : part))
}

const PageGlyph = () => (
  <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" aria-hidden="true">
    <path d="M6 3h8l4 4v14H6z" />
    <path d="M14 3v4h4" />
  </svg>
)

const isTyping = (el: EventTarget | null) =>
  el instanceof HTMLElement && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))

/** Header search over the pages the user can open. Words match anywhere
 * (title, location, keywords, description); * and ? are wildcards.
 * Ctrl+K or / focuses it. */
export default function PageSearch({ items, placeholder = 'Search pages…' }: { items: SearchItem[]; placeholder?: string }) {
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const boxRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const listId = useId()

  const { groups, partial } = useMemo(
    () => (query.trim() ? searchItems(items, query) : { groups: [], partial: false }),
    [items, query],
  )
  const flat = useMemo(() => groups.flatMap((g) => g.items), [groups])

  useEffect(() => setActive(0), [query])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const k = e.key.toLowerCase()
      if (((e.ctrlKey || e.metaKey) && k === 'k') || (k === '/' && !isTyping(e.target))) {
        e.preventDefault()
        inputRef.current?.focus()
        inputRef.current?.select()
        setOpen(true)
      }
    }
    const onDown = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false)
    }
    window.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onDown)
    return () => {
      window.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onDown)
    }
  }, [])

  useEffect(() => {
    boxRef.current?.querySelector(`[data-idx="${active}"]`)?.scrollIntoView({ block: 'nearest' })
  }, [active])

  function choose(item: SearchItem) {
    setOpen(false)
    setQuery('')
    inputRef.current?.blur()
    item.run()
  }

  function onKeyDown(e: ReactKeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (!flat.length) return
      setOpen(true)
      setActive((a) => (a + (e.key === 'ArrowDown' ? 1 : flat.length - 1)) % flat.length)
    } else if (e.key === 'Enter') {
      if (flat[active]) {
        e.preventDefault()
        choose(flat[active])
      }
    } else if (e.key === 'Escape') {
      if (query) setQuery('')
      else inputRef.current?.blur()
      setOpen(false)
    }
  }

  const showPop = open && query.trim().length > 0
  let idx = -1
  return (
    <div className="psearch" ref={boxRef}>
      <div className="psearch-field">
        <SearchGlyph />
        <input
          ref={inputRef}
          type="search"
          className="psearch-input"
          placeholder={placeholder}
          value={query}
          role="combobox"
          aria-label="Search pages"
          aria-expanded={showPop}
          aria-controls={listId}
          aria-activedescendant={showPop && flat[active] ? `${listId}-${active}` : undefined}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => {
            setQuery(e.target.value)
            setOpen(true)
          }}
          onFocus={() => setOpen(true)}
          onKeyDown={onKeyDown}
        />
        {!query && <kbd className="psearch-kbd">Ctrl K</kbd>}
      </div>
      {showPop && (
        <div className="psearch-pop" id={listId} role="listbox" aria-label="Search results">
          {groups.length === 0 && (
            <div className="psearch-empty">
              No page matches “{query.trim()}”. Use * or ? as wildcards, e.g. <code>conf*</code>.
            </div>
          )}
          {partial && <div className="psearch-note">No exact match for every word. Closest matches:</div>}
          {groups.map((g, gi) => (
            <div key={g.group} className="psearch-group" role="group" aria-label={g.group}>
              {gi > 0 && <div className="psearch-sep" />}
              <div className="psearch-head">{g.group}</div>
              {g.items.map((item) => {
                idx += 1
                const i = idx
                return (
                  <div
                    key={item.id}
                    id={`${listId}-${i}`}
                    data-idx={i}
                    role="option"
                    aria-selected={i === active}
                    className={`psearch-item${i === active ? ' is-active' : ''}`}
                    onMouseEnter={() => setActive(i)}
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => choose(item)}
                  >
                    <span className="psearch-item-ico" aria-hidden="true">
                      {item.icon ?? <PageGlyph />}
                    </span>
                    <span className="psearch-item-text">
                      <span className="psearch-item-title">
                        {highlight(item.title, query)}
                        {item.trail.length > 0 && <span className="psearch-item-trail">{item.trail.join(' › ')}</span>}
                      </span>
                      {item.desc && <span className="psearch-item-desc">{highlight(item.desc, query)}</span>}
                      {item.keywords.length > 0 && (
                        <span className="psearch-item-kw">{item.keywords.slice(0, 5).join(' · ')}</span>
                      )}
                    </span>
                  </div>
                )
              })}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
