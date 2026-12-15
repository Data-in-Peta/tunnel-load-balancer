// Organization: Data in Peta
// Author: Arpana Shrivastva

// TunnelLB server entries for the header page search.
import { useNavigate } from 'react-router-dom'
import { Icon, useCan } from '../ui'
import PageSearch from './PageSearch'
import { info, type SearchInfo, type SearchItem } from './pageSearchEngine'

type Page = { path: string; title: string; icon: string; group: string; trail: string[]; adminOnly?: boolean } & SearchInfo

const PAGES: Page[] = [
  { path: '/', title: 'Overview', icon: 'overview', group: 'Dashboard', trail: ['Dashboard'], ...info('Clients, services, tunnels and traffic at a glance', 'overview, dashboard, home, status, summary') },
  { path: '/traffic', title: 'Traffic', icon: 'traffic', group: 'Dashboard', trail: ['Dashboard'], ...info('Throughput and requests per service and client', 'traffic, throughput, bandwidth, bytes, requests, chart') },
  { path: '/security', title: 'Security', icon: 'security', group: 'Dashboard', trail: ['Dashboard'], ...info('Blocked attempts, failed sign-ins and denied connections', 'security, blocked, denied, attack, failed login') },
  { path: '/system', title: 'System', icon: 'system', group: 'Dashboard', trail: ['Dashboard'], ...info('Server health: CPU, memory, disk, fast path', 'system, health, cpu, memory, disk, fast path') },
  { path: '/transactions', title: 'Transactions', icon: 'transactions', group: 'Logs', trail: ['Logs'], ...info('Every connection and request through the server', 'transactions, connections, requests, log, history') },
  { path: '/audit', title: 'Audit log', icon: 'audit', group: 'Logs', trail: ['Logs'], ...info('Who changed what and when', 'audit, change, who, history, login') },
  { path: '/clients', title: 'Clients', icon: 'clients', group: 'Pages', trail: [], ...info('Agents enrolled with this server and their tunnels', 'client, agent, tunnel, enrol, join') },
  { path: '/services', title: 'Services', icon: 'services', group: 'Pages', trail: [], ...info('Services published through the tunnels, with load balancing', 'service, publish, backend, load balancer, upstream') },
  { path: '/requests', title: 'Requests', icon: 'requests', group: 'Pages', trail: [], ...info('Join and service requests waiting for approval', 'request, approve, pending, join, grant') },
  { path: '/routes', title: 'Public ports', icon: 'routes', group: 'Pages', trail: [], ...info('Public ports and addresses of the services', 'public port, route, listener, address, domain') },
  { path: '/users', title: 'Users', icon: 'users', group: 'Pages', trail: [], adminOnly: true, ...info('Console users and their roles', 'user, account, role, admin, access') },
  { path: '/settings', title: 'Settings', icon: 'settings', group: 'Pages', trail: [], adminOnly: true, ...info('Server settings: listeners, log store, fast path', 'settings, configuration, listener, log store, tls') },
  { path: '/account', title: 'Account', icon: 'key', group: 'Pages', trail: [], ...info('Your password and sign-in', 'account, password, profile') },
]

/** The page search, for the page header (left of the title). */
export default function ServerPageSearch() {
  const admin = useCan('admin')
  const navigate = useNavigate()
  const items: SearchItem[] = PAGES.filter((p) => admin || !p.adminOnly).map((p) => ({
    id: p.path,
    title: p.title,
    trail: p.trail,
    desc: p.desc,
    keywords: p.keywords,
    group: p.group,
    icon: <Icon name={p.icon} />,
    run: () => navigate(p.path),
  }))
  return <PageSearch items={items} />
}
