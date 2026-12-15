// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useContext, useState } from 'react'
import { post, when } from '../api'
import { AuthCtx, PageHead, useAction } from '../components/ui'

export const PASSWORD_RULE = '10+ characters with three of: lower case, upper case, digits, symbols'

export function strongEnough(pw: string) {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  return pw.length >= 10 && pw.length <= 256 && classes >= 3 && pw !== '12345678'
}

export function ChangePassword({ onDone }: { onDone?: () => void }) {
  const run = useAction()
  const [cur, setCur] = useState('')
  const [pw, setPw] = useState('')
  const [pw2, setPw2] = useState('')
  return (
    <div className="stack">
      <label>
        Current password
        <input type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" />
      </label>
      <label>
        New password
        <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
        <span className="help">{PASSWORD_RULE}.</span>
      </label>
      <label>
        Repeat new password
        <input type="password" value={pw2} onChange={(e) => setPw2(e.target.value)} autoComplete="new-password" />
      </label>
      <div className="row end">
        <button
          className="primary"
          disabled={!cur || !strongEnough(pw) || pw !== pw2}
          onClick={() =>
            run(() => post('/tlb_api/v1/auth/password', { current_password: cur, new_password: pw }), 'Password changed', () => {
              setCur('')
              setPw('')
              setPw2('')
              onDone?.()
            })
          }
        >
          Change password
        </button>
      </div>
    </div>
  )
}

export default function Account() {
  const { me, logout } = useContext(AuthCtx)
  return (
    <div className="stack" style={{ maxWidth: 560 }}>
      <PageHead title="My Account" sub={me ? `${me.username} · ${me.role} · session until ${when(me.expires_at)}` : ''}>
        <button onClick={logout}>Sign out</button>
      </PageHead>
      <div className="panel stack">
        <h2>Change Password</h2>
        <ChangePassword />
      </div>
    </div>
  )
}
