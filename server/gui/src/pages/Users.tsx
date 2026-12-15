// Organization: Data in Peta
// Author: Arpana Shrivastva

import { useState } from 'react'
import { Link } from 'react-router-dom'
import { del, enc, patch, post, when, type Role, type User } from '../api'
import { Badge, Confirm, Modal, PageHead, useAction, useCan, useMe, usePoll } from '../components/ui'
import { PASSWORD_RULE, strongEnough } from './Account'

export default function Users() {
  const admin = useCan('admin')
  const me = useMe()
  const { data, error, reload } = usePoll<User[]>(admin ? '/tlb_api/v1/users' : null, 30000)
  const run = useAction()
  const [adding, setAdding] = useState(false)
  const [resetting, setResetting] = useState<User | null>(null)
  const [deleting, setDeleting] = useState<User | null>(null)

  if (!admin) return <p>Only administrators manage users. <Link to="/account">Change your own password</Link>.</p>
  return (
    <div className="stack">
      <PageHead title="Users">
        <Link to="/account">My account</Link>
        <button className="primary" onClick={() => setAdding(true)}>
          New user
        </button>
      </PageHead>
      {error && <div className="error">{error}</div>}
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>State</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data?.map((u) => (
              <tr key={u.id}>
                <td>
                  <b>{u.username}</b> {u.id === me?.id && <Badge kind="info">you</Badge>}
                </td>
                <td>
                  <select value={u.role} disabled={u.id === me?.id} aria-label="role" onChange={(e) => run(() => patch(`/tlb_api/v1/users/${enc(u.id)}`, { role: e.target.value }), 'Role changed', reload)}>
                    <option value="admin">admin</option>
                    <option value="operator">operator</option>
                    <option value="viewer">viewer</option>
                  </select>
                </td>
                <td>{u.disabled ? <Badge kind="warn">disabled</Badge> : <Badge kind="good">active</Badge>}</td>
                <td>{when(u.created_at)}</td>
                <td>
                  {u.id !== me?.id && (
                    <div className="row end">
                      <button className="small" onClick={() => setResetting(u)}>
                        Set password
                      </button>
                      <button className="small" onClick={() => run(() => patch(`/tlb_api/v1/users/${enc(u.id)}`, { disabled: !u.disabled }), u.disabled ? 'User enabled' : 'User disabled', reload)}>
                        {u.disabled ? 'Enable' : 'Disable'}
                      </button>
                      <button className="small danger" onClick={() => setDeleting(u)}>
                        Delete
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {adding && <UserForm onClose={() => setAdding(false)} onSaved={reload} />}
      {resetting && <PasswordForm user={resetting} onClose={() => setResetting(null)} />}
      {deleting && (
        <Confirm title="Delete" danger text={`Delete user ${deleting.username}? Their sessions end.`} onYes={() => run(() => del(`/tlb_api/v1/users/${enc(deleting.id)}`), 'User deleted', reload)} onClose={() => setDeleting(null)} />
      )}
    </div>
  )
}

function UserForm({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const run = useAction()
  const [v, setV] = useState<{ username: string; password: string; role: Role }>({ username: '', password: '', role: 'viewer' })
  return (
    <Modal
      title="New user"
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!v.username || !strongEnough(v.password)} onClick={() => run(() => post('/tlb_api/v1/users', v), 'User created', () => (onSaved(), onClose()))}>
            Create
          </button>
        </>
      }
    >
      <div className="form">
        <label>
          User name
          <input value={v.username} onChange={(e) => setV({ ...v, username: e.target.value })} autoComplete="off" />
        </label>
        <label>
          Role
          <select value={v.role} onChange={(e) => setV({ ...v, role: e.target.value as Role })}>
            <option value="viewer">viewer</option>
            <option value="operator">operator</option>
            <option value="admin">admin</option>
          </select>
        </label>
        <label className="full">
          Password
          <input type="password" value={v.password} onChange={(e) => setV({ ...v, password: e.target.value })} autoComplete="new-password" />
          <span className="help">{PASSWORD_RULE}. The user must change it at first sign-in.</span>
        </label>
      </div>
    </Modal>
  )
}

function PasswordForm({ user, onClose }: { user: User; onClose: () => void }) {
  const run = useAction()
  const [pw, setPw] = useState('')
  return (
    <Modal
      title={`Set password for ${user.username}`}
      onClose={onClose}
      actions={
        <>
          <button onClick={onClose}>Cancel</button>
          <button className="primary" disabled={!strongEnough(pw)} onClick={() => run(() => patch(`/tlb_api/v1/users/${enc(user.id)}`, { password: pw }), 'Password set', onClose)}>
            Save
          </button>
        </>
      }
    >
      <label>
        New password
        <input type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
      </label>
    </Modal>
  )
}
