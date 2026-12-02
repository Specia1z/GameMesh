export type ApiSource = 'api' | 'mock' | 'unavailable'

export interface AuthUser {
  id: string
  name: string
  email: string
  role: string
}

export interface AuthSession {
  token: string
  user: AuthUser
}

export class ApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message)
    this.name = 'ApiError'
  }
}

export const demoModeEnabled = import.meta.env.DEV && import.meta.env.VITE_ENABLE_DEMO_MODE === 'true'
export const demoAdminEnabled = demoModeEnabled && import.meta.env.VITE_DEMO_ADMIN === 'true'

const SESSION_KEY = 'lanmesh.auth.session'

function readStoredSession(): AuthSession | null {
  try {
    const raw = localStorage.getItem(SESSION_KEY)
    if (!raw) return null
    const value = JSON.parse(raw) as Partial<AuthSession>
    if (!value.token || !value.user?.id || !value.user.name || !value.user.email || !value.user.role) return null
    return { token: value.token, user: value.user as AuthUser }
  } catch {
    return null
  }
}

let accessToken = readStoredSession()?.token ?? null

function saveSession(session: AuthSession | null): void {
  accessToken = session?.token ?? null
  try {
    if (session) localStorage.setItem(SESSION_KEY, JSON.stringify(session))
    else localStorage.removeItem(SESSION_KEY)
  } catch {
    // Keep the in-memory token for this tab if browser storage is unavailable.
  }
}

function unwrap(value: unknown): unknown {
  if (value && typeof value === 'object' && 'data' in value) return (value as { data: unknown }).data
  return value
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}

function first(value: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) if (value[key] !== undefined && value[key] !== null) return value[key]
  return undefined
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : fallback
}

function number(value: unknown, fallback = 0): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : fallback
}

function optionalNumber(value: unknown): number | null {
  if (value === undefined || value === null || value === '') return null
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : null
}

function isAdminRole(role: string): boolean {
  return ['admin', 'administrator', '管理员'].includes(role.toLowerCase())
}

function normalizeSession(value: unknown): AuthSession {
  const body = record(unwrap(value))
  const rawUser = record(body.user)
  const user: AuthUser = {
    id: text(rawUser.id),
    name: text(rawUser.name),
    email: text(rawUser.email),
    role: text(rawUser.role),
  }
  const token = text(body.token)
  if (!token || !user.id || !user.name || !user.email || !user.role) {
    throw new ApiError('登录响应缺少有效的 token 或用户信息。')
  }
  return { token, user }
}

export interface Game {
  id: string
  name: string
  subtitle: string
  category: string
  players: number
  color: string
  initials: string
  online: boolean
  protocol?: string
  discovery?: string
  defaultPort?: number
  maxMembers?: number
}

export interface Room {
  id: string
  name: string
  gameId: string
  gameName: string
  region: string
  host: string
  players: number
  capacity: number
  ping: number
  locked: boolean
  status: '开放中' | '即将开始'
  network?: string
  myIP?: string
  joined?: boolean
}

export interface DashboardData {
  games: Game[]
  rooms: Room[]
  relays?: RelayLine[]
  onlinePlayers: number | null
  avgLatency: number | null
  relayHealth: number | null
}

export interface AdminUser {
  id: string
  name: string
  email: string
  role: '管理员' | '玩家'
  status: '正常' | '已封禁'
  joined: string
}

export interface RelayLine {
  id: string
  name: string
  region: string
  endpoint: string
  latency: number
  health: number
  status: '运行中' | '维护中' | '离线'
}

export interface AdminData {
  users: AdminUser[]
  games: Game[]
  relays: RelayLine[]
  metrics: { todaySessions: number; activeRooms: number; avgLatency: number; uptime: string; users: number; onlinePlayers: number }
}

export interface CreateRoomInput {
  name: string
  gameId: string
  region: string
  capacity: number
  password?: string
}

export interface SaveGameInput {
  id: string
  name: string
  subtitle: string
  category: string
  protocol: string
  discovery: string
  default_port: number
  max_members: number
  enabled: boolean
}

export interface SaveRelayInput {
  id: string
  name: string
  region: string
  endpoint: string
  status: 'active' | 'maintenance' | 'offline'
  capacity_mbps: number
  health: number
  latency_ms: number
}

const mockGames: Game[] = [
  { id: 'minecraft', name: 'Minecraft', subtitle: '我的世界', category: '沙盒建造', players: 1284, color: 'game-minecraft', initials: 'MC', online: true },
  { id: 'terraria', name: 'Terraria', subtitle: '泰拉瑞亚', category: '冒险探索', players: 836, color: 'game-terraria', initials: 'TR', online: true },
  { id: 'stardew', name: '星露谷物语', subtitle: 'Stardew Valley', category: '农场模拟', players: 492, color: 'game-stardew', initials: 'SV', online: true },
  { id: 'dont-starve', name: "Don't Starve Together", subtitle: '饥荒联机版', category: '生存合作', players: 367, color: 'game-dontstarve', initials: 'DS', online: true },
]

let mockRooms: Room[] = [
  { id: 'room-01', name: '周末生存 · 欢迎萌新', gameId: 'minecraft', gameName: 'Minecraft', region: '上海', host: '方块旅人', players: 3, capacity: 8, ping: 24, locked: false, status: '开放中' },
  { id: 'room-02', name: '大师模式开荒小队', gameId: 'terraria', gameName: 'Terraria', region: '香港', host: '月球领主', players: 2, capacity: 4, ping: 38, locked: true, status: '开放中' },
  { id: 'room-03', name: '春天第一年，一起种田', gameId: 'stardew', gameName: '星露谷物语', region: '上海', host: '小镇居民', players: 2, capacity: 4, ping: 21, locked: false, status: '即将开始' },
  { id: 'room-04', name: '不打蜘蛛的饥荒局', gameId: 'dont-starve', gameName: "Don't Starve Together", region: '东京', host: '薇洛', players: 5, capacity: 6, ping: 67, locked: false, status: '开放中' },
]

const mockUsers: AdminUser[] = [
  { id: 'U-10482', name: '林间晚风', email: 'wind@example.com', role: '玩家', status: '正常', joined: '2025-11-28' },
  { id: 'U-10481', name: '方块旅人', email: 'cube@example.com', role: '玩家', status: '正常', joined: '2025-11-27' },
  { id: 'U-10480', name: '管理员', email: 'admin@lanmesh.local', role: '管理员', status: '正常', joined: '2025-10-02' },
  { id: 'U-10479', name: '夜猫子', email: 'night@example.com', role: '玩家', status: '已封禁', joined: '2025-10-01' },
]

const mockRelays: RelayLine[] = [
  { id: 'relay-sha-01', name: '华东 · 上海 01', region: '上海', endpoint: 'sha-01.lanmesh.net', latency: 24, health: 99.98, status: '运行中' },
  { id: 'relay-hkg-01', name: '港澳 · 香港 01', region: '香港', endpoint: 'hkg-01.lanmesh.net', latency: 38, health: 99.94, status: '运行中' },
  { id: 'relay-tyo-01', name: '亚太 · 东京 01', region: '东京', endpoint: 'tyo-01.lanmesh.net', latency: 67, health: 98.72, status: '运行中' },
  { id: 'relay-sin-01', name: '亚太 · 新加坡 01', region: '新加坡', endpoint: 'sin-01.lanmesh.net', latency: 86, health: 96.31, status: '维护中' },
]

const mockDashboard: DashboardData = {
  games: mockGames,
  rooms: mockRooms,
  onlinePlayers: 2847,
  avgLatency: 36,
  relayHealth: 99.8,
}

const mockAdmin: AdminData = {
  users: mockUsers,
  games: mockGames,
  relays: mockRelays,
  metrics: { todaySessions: 18432, activeRooms: 216, avgLatency: 36, uptime: '99.98%', users: mockUsers.length, onlinePlayers: 0 },
}

async function request<T>(path: string, init: RequestInit = {}, fallback?: () => T): Promise<{ data: T; source: ApiSource }> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`)

  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, { ...init, headers })
  } catch (error) {
    if (demoModeEnabled && fallback) return { data: fallback(), source: 'mock' }
    throw new ApiError(error instanceof Error ? error.message : '无法连接 API。')
  }

  let body: unknown = null
  try {
    body = await response.json()
  } catch {
    // Some successful API operations may return an empty body.
  }
  if (!response.ok) {
    const payload = record(body)
    const message = text(first(payload, 'message', 'error', 'detail'), `API 请求失败（${response.status}）`)
    throw new ApiError(message, response.status)
  }
  return { data: unwrap(body) as T, source: 'api' }
}

function mockSession(email: string, name: string, password: string): AuthSession {
  const wantsDemoAdmin = demoAdminEnabled && email.trim().toLowerCase() === 'admin@lanmesh.local' && password === 'demo-admin'
  return {
    token: `local-demo-${globalThis.crypto?.randomUUID?.() ?? Date.now()}`,
    user: {
      id: wantsDemoAdmin ? 'demo-admin' : `demo-${email.trim().toLowerCase()}`,
      name: wantsDemoAdmin ? '本地演示管理员' : name.trim() || email.split('@')[0] || '新玩家',
      email: email.trim(),
      role: wantsDemoAdmin ? 'admin' : 'player',
    },
  }
}

function normalizeGame(value: unknown): Game {
  const item = record(value)
  const id = text(item.id, 'unknown')
  const name = text(item.name, '未命名游戏')
  const initials = text(first(item, 'initials', 'code'), name.slice(0, 2).toUpperCase())
  return {
    id,
    name,
    subtitle: text(first(item, 'subtitle', 'description'), name),
    category: text(first(item, 'category', 'genre'), '游戏'),
    players: number(first(item, 'players', 'playerCount', 'player_count', 'onlinePlayers', 'online_players')),
    color: text(item.color, `game-${id}`),
    initials,
    online: Boolean(first(item, 'online', 'enabled') ?? true),
    protocol: text(item.protocol, 'udp'),
    discovery: text(item.discovery, 'manual'),
    defaultPort: number(first(item, 'defaultPort', 'default_port')),
    maxMembers: number(first(item, 'maxMembers', 'max_members'), 8),
  }
}

function normalizeRoom(value: unknown): Room {
  const item = record(value)
  const game = record(item.game)
  const gameId = text(first(item, 'gameId', 'game_id') ?? game.id, 'unknown')
  const gameName = text(first(item, 'gameName', 'game_name') ?? game.name, gameId)
  const statusValue = text(item.status)
  const host = record(item.host)
  return {
    id: text(item.id, `room-${Math.random().toString(36).slice(2, 8)}`),
    name: text(first(item, 'name', 'title'), '联机房间'),
    gameId,
    gameName,
    region: text(first(item, 'region', 'relayRegion', 'relay_region'), '自动'),
    host: text(first(item, 'hostName', 'host_name') ?? host.name ?? item.host, '玩家'),
    players: number(first(item, 'players', 'playerCount', 'player_count')),
    capacity: number(first(item, 'capacity', 'maxPlayers', 'max_players'), 4),
    ping: number(first(item, 'ping', 'latency', 'latencyMs', 'latency_ms')),
    locked: Boolean(first(item, 'locked', 'isLocked', 'is_locked') ?? item.passwordProtected),
    status: ['即将开始', 'starting', 'waiting'].includes(statusValue.toLowerCase()) ? '即将开始' : '开放中',
    network: text(first(item, 'virtual_network', 'network')),
    myIP: text(first(item, 'my_ip', 'myIP')),
    joined: Boolean(item.joined),
  }
}

function normalizeDashboard(value: unknown): DashboardData {
  const body = record(value)
  const metrics = record(body.metrics ?? body.stats)
  const games = first(body, 'games', 'supportedGames', 'supported_games')
  const rooms = first(body, 'rooms', 'activeRooms', 'active_rooms')
  return {
    games: Array.isArray(games) ? games.map(normalizeGame) : [],
    rooms: Array.isArray(rooms) ? rooms.map(normalizeRoom) : [],
    relays: Array.isArray(body.relays) ? body.relays.map((value) => {
      const item = record(value)
      const status = text(item.status)
      return { id:text(item.id), name:text(item.name), region:text(item.region), endpoint:text(item.endpoint), latency:number(first(item,'latency','latency_ms')), health:number(item.health,100), status:status==='offline'?'离线':status==='active'?'运行中':'维护中' } as RelayLine
    }) : [],
    onlinePlayers: optionalNumber(first(body, 'onlinePlayers', 'online_players', 'activePlayers', 'active_players') ?? first(metrics, 'onlinePlayers', 'online_players')),
    avgLatency: optionalNumber(first(body, 'avgLatency', 'avg_latency', 'averageLatency', 'average_latency') ?? first(metrics, 'avgLatency', 'avg_latency', 'averageLatency', 'average_latency')),
    relayHealth: optionalNumber(first(body, 'relayHealth', 'relay_health', 'relayAvailability', 'relay_availability') ?? first(metrics, 'relayHealth', 'relay_health')),
  }
}

function normalizeAdmin(value: unknown): AdminData {
  const body = record(value)
  const metrics = record(body.metrics ?? body)
  const users = Array.isArray(body.users) ? body.users.map((entry): AdminUser => {
    const item = record(entry)
    const role = text(item.role, 'player')
    return {
      id: text(item.id, '—'),
      name: text(item.name, '未知用户'),
      email: text(item.email),
      role: isAdminRole(role) ? '管理员' : '玩家',
      status: ['blocked', 'banned', 'suspended', '已封禁'].includes(text(item.status).toLowerCase()) ? '已封禁' : '正常',
      joined: text(first(item, 'joined', 'joinedAt', 'joined_at', 'createdAt', 'created_at'), '—').slice(0, 10),
    }
  }) : []
  const relays = Array.isArray(body.relays) ? body.relays.map((entry): RelayLine => {
    const item = record(entry)
    const status = text(item.status)
    return {
      id: text(item.id, 'relay'),
      name: text(item.name, '中继线路'),
      region: text(item.region, '未知地区'),
      endpoint: text(first(item, 'endpoint', 'address', 'host'), '—'),
      latency: number(first(item, 'latency', 'ping', 'latencyMs', 'latency_ms')),
      health: number(first(item, 'health', 'availability', 'uptime'), 100),
      status: ['offline', '离线'].includes(status.toLowerCase()) ? '离线' : ['maintenance', '维护中'].includes(status.toLowerCase()) ? '维护中' : '运行中',
    }
  }) : []
  return {
    users,
    games: Array.isArray(body.games) ? body.games.map(normalizeGame) : [],
    relays,
    metrics: {
      todaySessions: number(first(metrics, 'todaySessions', 'today_sessions', 'sessionsToday', 'sessions_today')),
      activeRooms: number(first(metrics, 'activeRooms', 'active_rooms')),
      avgLatency: number(first(metrics, 'avgLatency', 'avg_latency', 'averageLatency', 'average_latency')),
      uptime: text(first(metrics, 'uptime', 'availability'), '—'),
      users: number(first(metrics, 'users', 'user_count')),
      onlinePlayers: number(first(metrics, 'onlinePlayers', 'online_players')),
    },
  }
}

export const api = {
  getStoredSession: readStoredSession,
  clearSession: () => saveSession(null),
  login: async (email: string, password: string) => {
    const result = await request<unknown>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }, () => mockSession(email, '', password))
    const session = normalizeSession(result.data)
    saveSession(session)
    return { data: session, source: result.source }
  },
  register: async (name: string, email: string, password: string) => {
    const result = await request<unknown>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    }, () => mockSession(email, name, password))
    const session = normalizeSession(result.data)
    saveSession(session)
    return { data: session, source: result.source }
  },
  getDashboard: async () => {
    const result = await request<unknown>('/dashboard', {}, () => ({
      ...mockDashboard,
      rooms: mockRooms.map((room) => ({ ...room })),
    }))
    return { ...result, data: normalizeDashboard(result.data) }
  },
  getAdmin: async () => {
    const session = readStoredSession()
    const allowDemoAdminFallback = demoAdminEnabled && Boolean(session && isAdminRole(session.user.role))
    const result = await request<unknown>('/admin/overview', {}, allowDemoAdminFallback ? () => ({
      ...mockAdmin,
      users: [...mockUsers],
      games: [...mockGames],
      relays: [...mockRelays],
    }) : undefined)
    return { ...result, data: normalizeAdmin(result.data) }
  },
  setUserStatus: (userId: string, status: 'active' | 'suspended') => request<unknown>(`/admin/users/${encodeURIComponent(userId)}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  createRoom: async (input: CreateRoomInput, game: Game) => {
    const makeRoom = (): Room => ({
      id: `room-${Date.now()}`,
      name: input.name,
      gameId: game.id,
      gameName: game.name,
      region: input.region,
      host: readStoredSession()?.user.name ?? '新玩家',
      players: 1,
      capacity: input.capacity,
      ping: input.region === '上海' ? 24 : input.region === '香港' ? 38 : 67,
      locked: Boolean(input.password),
      status: '开放中',
    })
    const fallback = (): Room => {
      const room = makeRoom()
      mockRooms = [room, ...mockRooms]
      return room
    }
    const result = await request<unknown>('/rooms', {
      method: 'POST',
      body: JSON.stringify(input),
    }, fallback)
    return { ...result, data: result.data ? normalizeRoom(result.data) : makeRoom() }
  },
  joinRoom: async (roomId: string, password = '') => {
    const result = await request<unknown>(`/rooms/${roomId}/join`, {
      method: 'POST',
      body: JSON.stringify({ password }),
    }, () => {
      const room = mockRooms.find((entry) => entry.id === roomId)
      const joined = Boolean(room && room.players < room.capacity)
      if (joined && room) room.players += 1
      return { roomId, joined }
    })
    const body = record(result.data)
    return {
      ...result,
      data: {
        roomId: text(first(body, 'roomId', 'room_id'), roomId),
        joined: Boolean(first(body, 'joined', 'success') ?? true),
        myIP: text(first(record(body.room), 'my_ip', 'myIP')),
        network: text(first(record(body.room), 'virtual_network', 'network')),
      },
    }
  },
  saveGame: async (game: SaveGameInput) => {
    const result = await request<unknown>(`/admin/games/${encodeURIComponent(game.id)}`, { method: 'PUT', body: JSON.stringify(game) }, () => {
    const normalized = normalizeGame({ ...game, initials: game.name.slice(0, 2).toUpperCase(), color: `game-${game.id}`, players: 0 })
    const idx = mockGames.findIndex((item) => item.id === game.id)
    if (idx >= 0) mockGames[idx] = normalized; else mockGames.push(normalized)
    return normalized
    })
    return { ...result, data: normalizeGame(result.data) }
  },
  saveRelay: (relay: SaveRelayInput) => request<unknown>(`/admin/relays/${encodeURIComponent(relay.id)}`, { method: 'PUT', body: JSON.stringify(relay) }, () => {
    const normalized: RelayLine = { id: relay.id, name: relay.name, region: relay.region, endpoint: relay.endpoint, latency: relay.latency_ms, health: relay.health, status: relay.status === 'active' ? '运行中' : relay.status === 'offline' ? '离线' : '维护中' }
    const idx = mockRelays.findIndex((item) => item.id === relay.id)
    if (idx >= 0) mockRelays[idx] = normalized; else mockRelays.push(normalized)
    return normalized
  }),
  heartbeat: () => request<unknown>('/client/heartbeat', { method: 'POST', body: JSON.stringify({}) }),
  getNetworkStatus: () => request<Record<string, unknown>>('/client/network'),
  get sourceHint() {
    return 'API: /api/v1'
  },
}
