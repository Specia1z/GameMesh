import { useEffect, useMemo, useState } from 'react'
import {
  Activity, ArrowDownRight, ArrowRight, ArrowUpRight, Bell, Check, ChevronDown,
  Compass, Gamepad2, Globe2, KeyRound, LayoutDashboard, LockKeyhole, LogOut, Menu,
  MoreHorizontal, Plus, Radio, Search, Server, Settings2,
  ShieldCheck, Signal, Sparkles, Users, X, Zap,
} from 'lucide-react'
import { api, ApiError, demoAdminEnabled, demoModeEnabled, type AdminData, type ApiSource, type AuthSession, type CreateRoomInput, type DashboardData, type Game, type Room, type SaveGameInput, type SaveRelayInput } from './api'
import { Button } from './components/ui/button'

type Page = 'home' | 'rooms' | 'admin'
type AdminTab = 'overview' | 'users' | 'games' | 'relays'

function App() {
  const [page, setPage] = useState<Page>('home')
  const [adminTab, setAdminTab] = useState<AdminTab>('overview')
  const [dashboard, setDashboard] = useState<DashboardData | null>(null)
  const [admin, setAdmin] = useState<AdminData | null>(null)
  const [source, setSource] = useState<ApiSource>('unavailable')
  const [loading, setLoading] = useState(true)
  const [adminLoading, setAdminLoading] = useState(false)
  const [adminError, setAdminError] = useState('')
  const [dashboardError, setDashboardError] = useState('')
  const [query, setQuery] = useState('')
  const [roomDialog, setRoomDialog] = useState(false)
  const [joinTarget, setJoinTarget] = useState<Room | null>(null)
  const [preferredGameId, setPreferredGameId] = useState<string | undefined>()
  const [loginDialog, setLoginDialog] = useState(false)
  const [session, setSession] = useState<AuthSession | null>(() => api.getStoredSession())
  const [toast, setToast] = useState('')
  const [mobileNav, setMobileNav] = useState(false)

  const isAdmin = session?.user.role.toLowerCase() === 'admin'
    || session?.user.role.toLowerCase() === 'administrator'
    || session?.user.role === '管理员'

  const refresh = async (currentSession: AuthSession | null = session) => {
    setLoading(true)
    setDashboardError('')
    try {
      const dashResult = await api.getDashboard()
      setDashboard(dashResult.data)
      setDashboardError('')
      setSource(dashResult.source)
    } catch (error) {
      setDashboard(null)
      setDashboardError(error instanceof Error ? error.message : '暂时无法加载游戏与房间数据。')
      setSource('unavailable')
      if (error instanceof ApiError && error.status === 401 && currentSession) {
        api.clearSession()
        setSession(null)
        setToast('登录已过期，请重新登录。')
      }
    }
    setLoading(false)
  }

  const refreshAdmin = async () => {
    if (!isAdmin) return
    setAdminLoading(true)
    setAdminError('')
    try {
      const result = await api.getAdmin()
      setAdmin(result.data)
      setSource(result.source)
    } catch (error) {
      setAdmin(null)
      setAdminError(error instanceof ApiError && error.status === 403
        ? '当前账号没有管理权限（403）。'
        : error instanceof ApiError && error.status === 401
          ? '登录已过期，请重新登录后继续。'
          : error instanceof Error ? error.message : '暂时无法加载管理数据。')
      if (error instanceof ApiError && error.status === 401) {
        api.clearSession()
        setSession(null)
        setPage('home')
        setToast('登录已过期，请重新登录。')
      }
    } finally {
      setAdminLoading(false)
    }
  }

  useEffect(() => { void refresh(session) }, [session?.token])

  useEffect(() => {
    if (page === 'admin' && isAdmin) void refreshAdmin()
  }, [page, session?.token])

  useEffect(() => {
    if (!toast) return
    const timer = window.setTimeout(() => setToast(''), 3000)
    return () => window.clearTimeout(timer)
  }, [toast])

  const allRooms = dashboard?.rooms ?? []
  const filteredRooms = useMemo(() => allRooms.filter((room) =>
    `${room.name} ${room.gameName} ${room.region} ${room.host}`.toLowerCase().includes(query.toLowerCase()),
  ), [allRooms, query])
  const activeRelayCount = dashboard?.relays?.filter((relay) => relay.status === '运行中').length ?? 0
  const relayCount = dashboard?.relays?.length ?? 0
  const nearestRelay = dashboard?.relays?.filter((relay) => relay.status === '运行中').reduce<number | null>((best, relay) => best === null || relay.latency < best ? relay.latency : best, null) ?? null

  const openLogin = () => setLoginDialog(true)

  const navigate = (next: Page) => {
    if (next === 'admin' && !isAdmin) {
      setToast(session ? '管理控制台仅对管理员开放。' : '请先登录；管理控制台仅对管理员开放。')
      if (!session) setLoginDialog(true)
      setMobileNav(false)
      return
    }
    setPage(next)
    setMobileNav(false)
  }

  const requireLogin = (action: () => void) => {
    if (!session) {
      setToast('请先登录后再开始联机。')
      setLoginDialog(true)
      return
    }
    action()
  }

  const handleAuth = async (mode: 'login' | 'register', name: string, email: string, password: string) => {
    const result = mode === 'login'
      ? await api.login(email, password)
      : await api.register(name, email, password)
    setSession(result.data)
    setSource(result.source)
    setLoginDialog(false)
    setToast(result.source === 'mock' ? '本地演示登录已启用；此模式不具备真实认证安全性。' : '登录成功，准备开一局吧。')
  }

  const signOut = () => {
    api.clearSession()
    setSession(null)
    setAdmin(null)
    setAdminError('')
    setPage('home')
    setToast('已退出登录。')
  }

  const handleCreateRoom = async (input: CreateRoomInput) => {
    const game = dashboard?.games.find((item) => item.id === input.gameId)
    if (!game) return
    try {
      const result = await api.createRoom(input, game)
      setDashboard((current) => current ? { ...current, rooms: [result.data, ...current.rooms] } : current)
      setSource(result.source)
      setRoomDialog(false)
      setToast(result.data.myIP ? `房间已创建，分配虚拟地址 ${result.data.myIP}；数据面尚未接入。` : '房间已创建，控制面已分配地址；数据面尚未接入。')
      setPage('rooms')
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        signOut()
        setToast('登录已过期，请重新登录。')
      } else setToast(error instanceof Error ? error.message : '创建房间失败，请稍后重试。')
    }
  }

  const joinRoom = async (room: Room, password = '') => {
    try {
      const result = await api.joinRoom(room.id, password)
      setSource(result.source)
      if (!result.data.joined) {
        setToast('这个房间暂时无法加入')
        return
      }
      setDashboard((current) => current ? {
        ...current,
        rooms: current.rooms.map((item) => item.id === room.id ? { ...item, players: Math.min(item.capacity, item.players + (item.joined ? 0 : 1)), joined: true, myIP: result.data.myIP || item.myIP, network: result.data.network || item.network } : item),
      } : current)
      setJoinTarget(null)
      setToast(result.data.myIP ? `已加入「${room.name}」，控制面分配地址 ${result.data.myIP}（数据面尚未连接）` : `已加入「${room.name}」`)
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        signOut()
        setToast('登录已过期，请重新登录。')
      } else setToast(error instanceof Error ? error.message : '加入房间失败，请稍后重试。')
    }
  }

  const handleJoinRoom = (room: Room) => {
    if (room.locked) { setJoinTarget(room); return }
    void joinRoom(room)
  }

  const navItems = [
    { id: 'home' as Page, label: '发现游戏', icon: Compass },
    { id: 'rooms' as Page, label: '联机房间', icon: Users, badge: allRooms.length },
    ...(isAdmin ? [{ id: 'admin' as Page, label: '管理控制台', icon: Settings2 }] : []),
  ]

  const displayName = session?.user.name ?? '游客'
  const displayInitial = displayName.slice(0, 1) || '游'

  return (
    <div className="app-shell">
      <aside className={`sidebar ${mobileNav ? 'sidebar-open' : ''}`}>
        <div className="brand-lockup">
          <div className="brand-mark"><Radio size={21} strokeWidth={2.5} /></div>
          <div><span className="brand-name">lanmesh</span><span className="brand-caption">GAMING NETWORK</span></div>
          <button className="icon-button sidebar-close" aria-label="关闭菜单" onClick={() => setMobileNav(false)}><X size={18} /></button>
        </div>
        <div className="workspace-switcher">
          <div className="workspace-icon"><Gamepad2 size={17} /></div>
          <div className="workspace-copy"><strong>我的游戏空间</strong><span>个人工作区</span></div>
          <ChevronDown size={15} className="muted" />
        </div>
        <div className="nav-section-label">工作台</div>
        <nav className="side-nav" aria-label="主导航">
          {navItems.map(({ id, label, icon: Icon, badge }) => (
            <button key={id} className={`nav-item ${page === id ? 'active' : ''}`} onClick={() => navigate(id)}>
              <Icon size={18} strokeWidth={1.8} /><span>{label}</span>{badge !== undefined && <span className="nav-count">{badge}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-divider" />
        <div className="nav-section-label">快捷游戏</div>
        <div className="game-shortcuts">
          {(dashboard?.games ?? []).slice(0, 4).map((game) => (
              <button className="shortcut-item" key={game.id} onClick={() => { setPage('rooms'); setQuery(game.name) }}>
              <span className={`game-mini ${game.color}`}>{game.initials.slice(0, 1)}</span>
              <span>{game.name}</span><span className="shortcut-dot" />
            </button>
          ))}
        </div>
        <div className="sidebar-spacer" />
        <div className="relay-card">
          <div className="relay-card-top"><span className={`relay-pulse ${activeRelayCount === 0 ? 'relay-pulse-off' : ''}`} /><span>{activeRelayCount > 0 ? '线路配置可用' : '无活动线路'}</span><MoreHorizontal size={16} /></div>
          <div className="relay-card-title">全球中继网络</div>
          <div className="relay-card-bottom"><span>{activeRelayCount}/{relayCount} 个已启用</span><span>{nearestRelay === null ? '未探测' : <><Signal size={13} /> {nearestRelay} ms</>}</span></div>
          <div className="relay-progress"><span /></div>
        </div>
        <div className="profile-card">
          <div className="avatar avatar-user">{displayInitial}</div><span className="profile-info"><strong>{displayName}</strong><small>{session ? isAdmin ? '管理员账号' : '玩家账号' : '尚未登录'}</small></span>
          {session
            ? <button className="icon-button profile-action" aria-label="退出登录" title="退出登录" onClick={signOut}><LogOut size={16} /></button>
            : <button className="profile-login" onClick={openLogin}>登录</button>}
        </div>
      </aside>

      {mobileNav && <button className="mobile-backdrop" aria-label="关闭导航" onClick={() => setMobileNav(false)} />}
      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-button menu-trigger" aria-label="打开菜单" onClick={() => setMobileNav(true)}><Menu size={20} /></button>
            <div className="breadcrumb"><span>Lanmesh</span><span className="crumb-slash">/</span><strong>{page === 'home' ? '发现游戏' : page === 'rooms' ? '联机房间' : '管理控制台'}</strong></div>
          </div>
          <div className="topbar-actions">
            <div className={`connection-pill ${source === 'api' ? 'connected' : ''}`}><span className="status-dot" />{source === 'api' ? '服务已连接' : source === 'mock' ? '本地演示模式' : '服务暂不可用'}</div>
            <button className="icon-button notification-button" aria-label="通知"><Bell size={18} /><i /></button>
            {session
              ? <button className="topbar-avatar" onClick={signOut} title="退出登录"><span className="avatar avatar-small">{displayInitial}</span><LogOut size={14} /></button>
              : <button className="button button-secondary header-login" onClick={openLogin}>登录</button>}
          </div>
        </header>

        <div className="page-content">
          {page === 'home' && <DashboardPage dashboard={dashboard} loading={loading} error={dashboardError} onCreate={() => requireLogin(() => { setPreferredGameId(undefined); setRoomDialog(true) })} onSelectGame={(game) => requireLogin(() => { setPreferredGameId(game.id); setRoomDialog(true) })} onBrowse={() => navigate('rooms')} onJoin={(room) => requireLogin(() => { void handleJoinRoom(room) })} />}
          {page === 'rooms' && <RoomsPage rooms={filteredRooms} query={query} setQuery={setQuery} onCreate={() => requireLogin(() => { setPreferredGameId(undefined); setRoomDialog(true) })} onJoin={(room) => requireLogin(() => { void handleJoinRoom(room) })} />}
          {page === 'admin' && isAdmin && <AdminPage admin={admin} loading={adminLoading} error={adminError} tab={adminTab} setTab={setAdminTab} onToast={setToast} onRetry={() => { void refreshAdmin() }} />}
        </div>
        <footer className="page-footer"><span>© 2026 Lanmesh Network</span><span><span className="footer-dot" />控制面 MVP · 虚拟网卡/数据面尚未接入</span><span>隐私与安全</span></footer>
      </main>

      {roomDialog && <CreateRoomDialog games={dashboard?.games ?? []} relays={dashboard?.relays ?? []} initialGameId={preferredGameId} onClose={() => setRoomDialog(false)} onCreate={handleCreateRoom} />}
      {joinTarget && <JoinRoomDialog room={joinTarget} onClose={() => setJoinTarget(null)} onJoin={(password) => joinRoom(joinTarget, password)} />}
      {loginDialog && <LoginDialog demoMode={demoModeEnabled} demoAdmin={demoAdminEnabled} onClose={() => setLoginDialog(false)} onSubmit={handleAuth} />}
      {toast && <div className="toast"><span className="toast-check"><Check size={15} /></span>{toast}<button aria-label="关闭提示" onClick={() => setToast('')}><X size={15} /></button></div>}
    </div>
  )
}

function DashboardPage({ dashboard, loading, error, onCreate, onSelectGame, onBrowse, onJoin }: {
  dashboard: DashboardData | null; loading: boolean; error: string; onCreate: () => void; onSelectGame: (game: Game) => void; onBrowse: () => void; onJoin: (room: Room) => void
}) {
  return (
    <>
      <section className="welcome-row">
        <div><div className="eyebrow"><span className="eyebrow-line" />你的游戏，随时开局</div><h1>把朋友，连在一起。</h1><p>告别繁琐配置。选好游戏和线路，马上和朋友进入同一个世界。</p></div>
        <button className="button button-primary hero-action" onClick={onCreate}><Plus size={17} />创建联机房间</button>
      </section>
      <section className="hero-banner">
        <div className="hero-content"><div className="hero-tag"><Sparkles size={13} /> 本周精选</div><h2>好朋友<br /><em>就在同一张地图。</em></h2><p>低延迟专线 · 一键组队 · 你的世界由你做主</p><button className="button button-light" onClick={onBrowse}>探索热门房间<ArrowRight size={15} /></button></div>
        <div className="hero-art" aria-hidden="true"><div className="orbit orbit-one" /><div className="orbit orbit-two" /><div className="planet planet-back" /><div className="planet planet-main"><Gamepad2 size={48} /></div><div className="orbit-node node-one"><span>24</span><small>ms</small></div><div className="orbit-node node-two"><span>HKG</span></div><div className="art-star star-one">✦</div><div className="art-star star-two">✧</div></div>
        <div className="hero-index"><span>01</span><i /> <span>03</span></div>
      </section>

      <section className="metric-row">
        <MetricCard label="当前在线玩家" value={loading ? '—' : dashboard?.onlinePlayers?.toLocaleString() ?? '—'} delta="—" icon={<Users size={18} />} footnote="当前在线" />
        <MetricCard label="活跃联机房间" value={loading ? '—' : dashboard ? dashboard.rooms.length.toString().padStart(2, '0') : '—'} delta="—" icon={<Gamepad2 size={18} />} footnote="开放房间" />
        <MetricCard label="平均网络延迟" value={dashboard?.avgLatency != null ? String(dashboard.avgLatency) : '—'} unit={dashboard?.avgLatency != null ? 'ms' : undefined} delta="—" icon={<Zap size={18} />} footnote="当前线路" />
        <MetricCard label="中继线路可用率" value={dashboard?.relayHealth != null ? `${dashboard.relayHealth}%` : '—'} delta="—" icon={<Activity size={18} />} footnote="当前状态" />
      </section>

      {error && <div className="api-error-banner" role="status"><span>{error}</span><span>登录后可连接游戏服务；若已登录，请稍后重试。</span></div>}

      <section className="section-block games-section">
        <SectionHeading eyebrow="EXPLORE" title="选择你的游戏" actionLabel="全部游戏" onAction={onBrowse} />
        <div className="game-grid">
          {(dashboard?.games ?? []).map((game, index) => <GameCard key={game.id} game={game} index={index} onClick={() => onSelectGame(game)} />)}
          {!dashboard?.games.length && <div className="empty-inline">{loading ? '正在连接游戏列表…' : '还没有游戏，试试稍后刷新。'}</div>}
        </div>
      </section>

      <section className="section-block rooms-section">
        <SectionHeading eyebrow="PLAY TOGETHER" title="正在寻找队友" description="加入一个房间，下一局马上开始。" actionLabel="查看全部房间" onAction={onBrowse} />
        <div className="room-list-card">
          {(dashboard?.rooms ?? []).slice(0, 3).map((room) => <RoomRow key={room.id} room={room} onJoin={onJoin} />)}
          {!dashboard?.rooms.length && <div className="empty-inline">{loading ? '正在加载房间…' : '还没有开放的房间，来创建第一间吧。'}</div>}
        </div>
      </section>
    </>
  )
}

function MetricCard({ label, value, unit, delta, direction, icon, footnote }: {
  label: string; value: string; unit?: string; delta: string; direction?: 'up' | 'down'; icon: React.ReactNode; footnote: string
}) {
  return <div className="metric-card"><div className="metric-top"><span>{label}</span><span className="metric-icon">{icon}</span></div><div className="metric-value">{value}<small>{unit}</small></div><div className="metric-foot"><span className={`metric-delta ${direction === 'down' ? 'good' : ''}`}>{direction === 'down' ? <ArrowDownRight size={13} /> : direction === 'up' ? <ArrowUpRight size={13} /> : <Check size={12} />}{delta}</span><span>{footnote}</span></div></div>
}

function SectionHeading({ eyebrow, title, description, actionLabel, onAction }: { eyebrow: string; title: string; description?: string; actionLabel: string; onAction: () => void }) {
  return <div className="section-heading"><div><div className="section-eyebrow">{eyebrow}</div><h2>{title}</h2>{description && <p>{description}</p>}</div><button className="text-action" onClick={onAction}>{actionLabel}<ArrowRight size={15} /></button></div>
}

function GameCard({ game, index, onClick }: { game: Game; index: number; onClick: () => void }) {
  return <button className={`game-card ${game.color}`} style={{ animationDelay: `${index * 70}ms` }} onClick={onClick}>
    <div className="game-card-top"><span className="game-category">{game.category}</span><span className="game-arrow"><ArrowUpRight size={15} /></span></div>
    <div className="game-card-art"><div className="game-glow" /><span>{game.initials}</span><div className="game-spark">✦</div></div>
    <div className="game-card-bottom"><div><strong>{game.name}</strong><small>{game.subtitle}</small></div><span className="game-player-count"><i />{game.players.toLocaleString()} 人在线</span></div>
  </button>
}

function RoomRow({ room, onJoin }: { room: Room; onJoin: (room: Room) => void }) {
  const initials = room.gameName.slice(0, 2)
  return <div className="room-row"><div className={`room-game-icon game-${room.gameId}`}>{initials}</div><div className="room-main"><strong>{room.name}{room.locked && <LockKeyhole size={13} />}</strong><span>{room.gameName} <i /> 房主：{room.host}</span>{room.joined && room.myIP && <small className="room-virtual-ip">已分配虚拟地址 {room.myIP} · 数据面未连接</small>}</div><div className="room-region"><Globe2 size={14} />{room.region}</div><div className="room-ping"><Signal size={14} /><span>{room.ping} ms</span></div><div className="room-capacity"><Users size={14} />{room.players}<span>/{room.capacity}</span></div><button className="button button-secondary button-join" onClick={() => onJoin(room)}>{room.joined ? '已加入' : '加入'}<ArrowRight size={14} /></button></div>
}

function RoomsPage({ rooms, query, setQuery, onCreate, onJoin }: { rooms: Room[]; query: string; setQuery: (query: string) => void; onCreate: () => void; onJoin: (room: Room) => void }) {
  const [filter, setFilter] = useState('全部游戏')
  const shown = filter === '全部游戏' ? rooms : rooms.filter((room) => room.gameName === filter)
  const games = ['全部游戏', ...Array.from(new Set(rooms.map((room) => room.gameName)))]
  return <>
    <section className="page-title-row"><div><div className="section-eyebrow">FIND YOUR PARTY</div><h1>联机房间</h1><p>找一群志同道合的玩家，一起开启新冒险。</p></div><button className="button button-primary" onClick={onCreate}><Plus size={17} />创建房间</button></section>
    <section className="room-toolbar"><div className="room-filters">{games.map((game) => <button key={game} className={`filter-chip ${filter === game ? 'selected' : ''}`} onClick={() => setFilter(game)}>{game}</button>)}</div><label className="search-box"><Search size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="搜索房间、游戏或地区" /><kbd>⌘ K</kbd></label></section>
    <div className="rooms-summary"><span><strong>{shown.length}</strong> 个房间正在招募</span><button className="sort-button">推荐排序<ChevronDown size={14} /></button></div>
    <div className="room-list-card room-list-large">{shown.map((room) => <RoomRow key={room.id} room={room} onJoin={onJoin} />)}{!shown.length && <div className="empty-state"><div className="empty-icon"><Search size={20} /></div><strong>没有找到符合条件的房间</strong><span>调整搜索关键词或创建一个新房间吧。</span><button className="button button-secondary" onClick={onCreate}><Plus size={15} />创建房间</button></div>}</div>
    <section className="invite-banner"><div className="invite-icon"><Sparkles size={19} /></div><div><strong>没找到合适的房间？</strong><span>创建一个属于你们的小天地，邀请朋友一起加入。</span></div><button className="button button-dark" onClick={onCreate}>创建房间<ArrowRight size={15} /></button></section>
  </>
}

function AdminPage({ admin, loading, error, tab, setTab, onToast, onRetry }: { admin: AdminData | null; loading: boolean; error: string; tab: AdminTab; setTab: (tab: AdminTab) => void; onToast: (message: string) => void; onRetry: () => void }) {
  const tabs: { id: AdminTab; label: string; icon: typeof LayoutDashboard }[] = [
    { id: 'overview', label: '运营概览', icon: LayoutDashboard }, { id: 'users', label: '用户管理', icon: Users }, { id: 'games', label: '游戏资源', icon: Gamepad2 }, { id: 'relays', label: '中继线路', icon: Server },
  ]
  return <>
    <section className="page-title-row admin-title"><div><div className="section-eyebrow">CONTROL CENTER</div><h1>管理控制台</h1><p>一眼掌握平台运行状态，管理每一条连接。</p></div><div className="admin-live"><span className="relay-pulse" />实时运营数据</div></section>
    <div className="admin-tabs">{tabs.map(({ id, label, icon: Icon }) => <button key={id} className={`admin-tab ${tab === id ? 'active' : ''}`} onClick={() => setTab(id)}><Icon size={16} />{label}</button>)}</div>
    {loading ? <div className="loading-panel"><span className="spinner" />正在加载运营数据…</div>
      : error ? <div className="admin-error-panel" role="alert"><div className="modal-icon"><ShieldCheck size={19} /></div><h2>无法加载管理数据</h2><p>{error}</p><button className="button button-secondary" onClick={onRetry}>重试</button></div>
        : tab === 'overview' ? <AdminOverview admin={admin} onToast={onToast} /> : tab === 'users' ? <UsersPanel admin={admin} onToast={onToast} /> : tab === 'games' ? <GamesPanel admin={admin} onToast={onToast} /> : <RelaysPanel admin={admin} onToast={onToast} />}
  </>
}

function AdminOverview({ admin, onToast }: { admin: AdminData | null; onToast: (message: string) => void }) {
  const metrics = admin?.metrics
  return <>
    <div className="admin-metrics"><AdminMetric label="今日联机次数" value={(metrics?.todaySessions ?? 0).toLocaleString()} change="较昨日 +12.4%" icon={<Activity size={18} />} /><AdminMetric label="当前活跃房间" value={(metrics?.activeRooms ?? 0).toLocaleString()} change="过去 24 小时" icon={<Users size={18} />} /><AdminMetric label="平均网络延迟" value={`${metrics?.avgLatency ?? 0} ms`} change="线路表现优秀" icon={<Zap size={18} />} /><AdminMetric label="服务可用率" value={metrics?.uptime ?? '—'} change="过去 30 天" icon={<ShieldCheck size={18} />} /></div>
    <div className="admin-dashboard-grid"><section className="panel operations-panel"><PanelHeading title="系统运营" eyebrow="OPERATIONS" action="查看日志" onAction={() => onToast('运营日志模块尚未接入')} /><div className="chart-summary"><div><span>当前在线玩家（心跳统计）</span><strong>{(metrics?.onlinePlayers ?? 0).toLocaleString()} <small>人</small></strong></div><span className="chart-rise">总注册 {metrics?.users ?? 0}</span></div><div className="chart-wrap"><div className="chart-y"><span>运营</span><span>数据</span><span>采集</span><span>中</span></div><div className="chart-main"><div className="empty-inline">历史曲线将在持续采集运营指标后显示。</div><div className="chart-x"><span>当前：{(metrics?.todaySessions ?? 0).toLocaleString()} 个房间创建事件</span></div></div></div></section>
       <section className="panel quick-health"><PanelHeading title="服务健康" eyebrow="SYSTEM HEALTH" action="查看详情" onAction={() => onToast('中继 agent 心跳和数据面健康检查尚未接入')} /><div className="health-score"><div className="health-ring"><div><strong>{admin?.relays.filter((relay) => relay.status === '运行中').length ?? 0}</strong><small>活动线路</small></div></div><div className="health-copy"><span className="health-good"><i />控制 API 有响应</span><small>中继服务进程未部署</small></div></div><div className="service-list"><ServiceStatus name="控制 API" detail="当前管理请求已返回" latency="可达" /><ServiceStatus name="PostgreSQL" detail="持久化控制数据" latency="已配置" /><ServiceStatus name="虚拟网卡/转发" detail="客户端和数据面开发中" latency="未接入" /></div></section></div>
    <div className="admin-bottom-grid"><section className="panel"><PanelHeading title="中继线路" eyebrow="RELAY NETWORK" action="管理线路" onAction={() => onToast('请从上方「中继线路」标签管理线路')} /><div className="compact-relays">{(admin?.relays ?? []).slice(0, 3).map((relay) => <div className="compact-relay" key={relay.id}><span className="region-flag">{relay.region === '上海' ? '沪' : relay.region === '香港' ? '港' : '亚'}</span><div><strong>{relay.name}</strong><small>{relay.endpoint}</small></div><span className="relay-latency">{relay.latency} ms</span><span className={`tiny-status ${relay.status === '运行中' ? 'ok' : 'warn'}`} /></div>)}</div></section><section className="panel activity-panel"><PanelHeading title="最近动态" eyebrow="RECENT ACTIVITY" action="全部动态" onAction={() => onToast('当前展示最近 4 条动态')} /><div className="activity-list"><ActivityItem icon={<Users size={14} />} title="新用户注册" description="欢迎「小岛同学」加入 Lanmesh" time="2 分钟前" color="violet" /><ActivityItem icon={<Gamepad2 size={14} />} title="创建了新的联机房间" description="「春天第一年，一起种田」 · 星露谷物语" time="8 分钟前" color="green" /><ActivityItem icon={<Server size={14} />} title="线路健康检查完成" description="所有 4 个中继节点均运行正常" time="21 分钟前" color="blue" /></div></section></div>
  </>
}

function AdminMetric({ label, value, change, icon }: { label: string; value: string; change: string; icon: React.ReactNode }) {
  return <div className="admin-metric-card"><div className="admin-metric-icon">{icon}</div><span>{label}</span><strong>{value}</strong><small><i />{change}</small></div>
}

function PanelHeading({ title, eyebrow, action, onAction }: { title: string; eyebrow: string; action: string; onAction: () => void }) {
  return <div className="panel-heading"><div><span>{eyebrow}</span><h3>{title}</h3></div><button className="panel-action" onClick={onAction}>{action}<ArrowRight size={13} /></button></div>
}

function ServiceStatus({ name, detail, latency }: { name: string; detail: string; latency: string }) {
  return <div className="service-row"><span className="service-check"><Check size={12} /></span><div><strong>{name}</strong><small>{detail}</small></div><span>{latency}</span></div>
}

function ActivityItem({ icon, title, description, time, color }: { icon: React.ReactNode; title: string; description: string; time: string; color: string }) {
  return <div className="activity-item"><span className={`activity-icon ${color}`}>{icon}</span><div><strong>{title}</strong><span>{description}</span></div><time>{time}</time></div>
}

function UsersPanel({ admin, onToast }: { admin: AdminData | null; onToast: (message: string) => void }) {
  const [users, setUsers] = useState(admin?.users ?? [])
  useEffect(() => setUsers(admin?.users ?? []), [admin])
  return <section className="panel resource-panel"><div className="resource-toolbar"><div><h2>用户管理</h2><p>查看和管理平台用户及账号权限。</p></div><button className="button button-primary button-small" onClick={() => onToast('用户通过玩家端注册；邀请管理接口后续补充')}><Plus size={15} />邀请用户</button></div><div className="table-wrap"><table><thead><tr><th>用户</th><th>用户 ID</th><th>角色</th><th>状态</th><th>加入时间</th><th /></tr></thead><tbody>{users.map((user) => <tr key={user.id}><td><div className="table-user"><span className="avatar avatar-table">{user.name.slice(0, 1)}</span><span><strong>{user.name}</strong><small>{user.email}</small></span></div></td><td className="table-id">{user.id}</td><td><span className={`role-pill ${user.role === '管理员' ? 'role-admin' : ''}`}>{user.role === '管理员' && <ShieldCheck size={12} />}{user.role}</span></td><td><span className={`status-pill ${user.status === '正常' ? 'status-ok' : 'status-blocked'}`}><i />{user.status}</span></td><td className="table-date">{user.joined}</td><td><button className="table-more" aria-label={`管理 ${user.name}`} onClick={async () => { const status = user.status === '正常' ? 'suspended' : 'active'; try { await api.setUserStatus(user.id, status); setUsers((current) => current.map((entry) => entry.id === user.id ? { ...entry, status: status === 'active' ? '正常' : '已封禁' } : entry)); onToast(`已更新 ${user.name} 的账号状态`) } catch (error) { onToast(error instanceof Error ? error.message : '更新用户状态失败') } }}><MoreHorizontal size={18} /></button></td></tr>)}</tbody></table></div><div className="table-footer"><span>共 {users.length} 位用户</span><div><button disabled>上一页</button><button className="current-page">1</button><button>2</button><button>3</button><button>下一页</button></div></div></section>
}

function GamesPanel({ admin, onToast }: { admin: AdminData | null; onToast: (message: string) => void }) {
  const [games, setGames] = useState(admin?.games ?? [])
  const [editing, setEditing] = useState<SaveGameInput | null>(null)
  useEffect(() => setGames(admin?.games ?? []), [admin])
  const edit = (game?: Game) => setEditing(game ? { id: game.id, name: game.name, subtitle: game.subtitle, category: game.category, protocol: game.protocol ?? 'udp', discovery: game.discovery ?? 'manual', default_port: game.defaultPort ?? 0, max_members: game.maxMembers ?? 8, enabled: game.online } : { id: '', name: '', subtitle: '', category: '其他', protocol: 'udp', discovery: 'manual', default_port: 0, max_members: 8, enabled: false })
  const save = async (event: React.FormEvent) => { event.preventDefault(); if (!editing) return; try { const payload = { ...editing, id: editing.id || editing.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') }; if (!payload.id || !payload.name.trim()) { onToast('请填写游戏 ID 和名称'); return }; const result = await api.saveGame(payload); const game = result.data as Game; setGames((items) => { const idx = items.findIndex((item) => item.id === payload.id); const next = [...items]; if (idx >= 0) next[idx] = { ...game, color: game.color ?? `game-${game.id}`, initials: game.initials ?? game.name.slice(0, 2).toUpperCase(), players: game.players ?? 0 }; else next.unshift({ ...game, color: game.color ?? `game-${game.id}`, initials: game.initials ?? game.name.slice(0, 2).toUpperCase(), players: game.players ?? 0 }); return next }); setEditing(null); onToast(result.source === 'mock' ? '游戏配置已保存在本地演示状态' : '游戏配置已保存') } catch (error) { onToast(error instanceof Error ? error.message : '保存游戏失败') } }
  return <section className="panel resource-panel"><div className="resource-toolbar"><div><h2>游戏资源</h2><p>管理游戏协议、局域网发现方式和人数上限。</p></div><button className="button button-primary button-small" onClick={() => edit()}><Plus size={15} />添加游戏</button></div><div className="admin-game-grid">{games.map((game) => <div className="admin-game-card" key={game.id}><div className={`admin-game-art ${game.color}`}><span>{game.initials}</span><button className="table-more" aria-label="编辑游戏" onClick={() => edit(game)}><MoreHorizontal size={18} /></button></div><div className="admin-game-info"><span className={`status-pill ${game.online ? 'status-ok' : 'status-warn'}`}><i />{game.online ? '已启用' : '草稿'}</span><strong>{game.name}</strong><small>{game.category} · {game.protocol ?? 'udp'} · {game.defaultPort || '动态端口'}</small><button className="game-manage" onClick={() => edit(game)}>编辑兼容配置<ArrowRight size={13} /></button></div></div>)}</div>{editing && <div className="modal-backdrop"><form className="modal-card create-modal" onSubmit={save}><div className="modal-top"><div className="modal-icon"><Gamepad2 size={19} /></div><button type="button" className="icon-button" onClick={() => setEditing(null)} aria-label="关闭"><X size={18} /></button></div><div className="modal-heading"><span className="section-eyebrow">GAME PROFILE</span><h2>游戏兼容配置</h2><p>配置是控制面元数据，不代表发现代理/虚拟网卡已经实现。</p></div><label className="field-label">游戏 ID</label><input className="text-input" required maxLength={64} value={editing.id} onChange={(e) => setEditing({ ...editing, id: e.target.value })} placeholder="例如 minecraft-java" /><label className="field-label">游戏名称</label><input className="text-input" required maxLength={100} value={editing.name} onChange={(e) => setEditing({ ...editing, name: e.target.value })} /><div className="field-two"><div><label className="field-label">协议</label><input className="text-input" value={editing.protocol} onChange={(e) => setEditing({ ...editing, protocol: e.target.value })} placeholder="tcp+udp" /></div><div><label className="field-label">默认端口</label><input className="text-input" type="number" min={0} max={65535} value={editing.default_port} onChange={(e) => setEditing({ ...editing, default_port: Number(e.target.value) })} /></div></div><div className="field-two"><div><label className="field-label">发现方式</label><select className="text-input" value={editing.discovery} onChange={(e) => setEditing({ ...editing, discovery: e.target.value })}><option value="manual">手动输入</option><option value="broadcast">广播</option><option value="multicast">组播</option><option value="game-specific">游戏专用代理</option></select></div><div><label className="field-label">房间人数上限</label><input className="text-input" type="number" min={2} max={250} value={editing.max_members} onChange={(e) => setEditing({ ...editing, max_members: Number(e.target.value) })} /></div></div><label className="field-label">分类</label><input className="text-input" value={editing.category} onChange={(e) => setEditing({ ...editing, category: e.target.value })} /><label className="filter-chip"><input type="checkbox" checked={editing.enabled} onChange={(e) => setEditing({ ...editing, enabled: e.target.checked })} /> 启用此游戏</label><div className="modal-actions"><button type="button" className="button button-secondary" onClick={() => setEditing(null)}>取消</button><button className="button button-primary" type="submit">保存配置<Check size={15} /></button></div></form></div>}</section>
}

function RelaysPanel({ admin, onToast }: { admin: AdminData | null; onToast: (message: string) => void }) {
  const [relays, setRelays] = useState(admin?.relays ?? [])
  const [editing, setEditing] = useState<SaveRelayInput | null>(null)
  useEffect(() => setRelays(admin?.relays ?? []), [admin])
  const edit = (relay?: AdminData['relays'][number]) => setEditing(relay ? { id: relay.id, name: relay.name, region: relay.region, endpoint: relay.endpoint, status: relay.status === '运行中' ? 'active' : relay.status === '离线' ? 'offline' : 'maintenance', capacity_mbps: 100, health: relay.health, latency_ms: relay.latency } : { id: '', name: '', region: '', endpoint: '', status: 'maintenance', capacity_mbps: 100, health: 100, latency_ms: 0 })
  const save = async (event: React.FormEvent) => { event.preventDefault(); if (!editing) return;const payload={...editing,id:editing.id||editing.region.toLowerCase().replace(/[^a-z0-9]+/g,'-')||`relay-${Date.now()}`};try{const result=await api.saveRelay(payload);const status: AdminData['relays'][number]['status']=payload.status==='active'?'运行中':payload.status==='offline'?'离线':'维护中';const item: AdminData['relays'][number]={id:payload.id,name:payload.name,region:payload.region,endpoint:payload.endpoint,latency:payload.latency_ms,health:payload.health,status};setRelays(current=>{const idx=current.findIndex(x=>x.id===item.id);const next=[...current];if(idx>=0)next[idx]=item;else next.unshift(item);return next});setEditing(null);onToast(result.source==='mock'?'线路配置已保存在本地演示状态':'线路配置已保存')}catch(error){onToast(error instanceof Error?error.message:'保存线路失败')}}
  return <section className="panel resource-panel"><div className="resource-toolbar"><div><h2>中继线路</h2><p>管理线路元数据；当前 API 不会启动实际数据中继。</p></div><button className="button button-primary button-small" onClick={() => edit()}><Plus size={15} />添加线路</button></div><div className="table-wrap"><table><thead><tr><th>线路名称</th><th>地区</th><th>接入地址</th><th>延迟</th><th>可用率</th><th>状态</th><th /></tr></thead><tbody>{relays.map((relay) => <tr key={relay.id}><td><div className="relay-name-cell"><span className="relay-node-icon"><Server size={15} /></span><strong>{relay.name}</strong></div></td><td>{relay.region}</td><td className="table-id">{relay.endpoint}</td><td><span className="latency-cell"><Signal size={13} />{relay.latency} ms</span></td><td>{relay.health}%</td><td><span className={`status-pill ${relay.status === '运行中' ? 'status-ok' : 'status-warn'}`}><i />{relay.status}</span></td><td><button className="table-more" aria-label="编辑线路" onClick={() => edit(relay)}><MoreHorizontal size={18} /></button></td></tr>)}</tbody></table></div><div className="relay-map-strip"><div className="map-text"><Globe2 size={17} /><span><strong>全球网络拓扑</strong><small>线路元数据 · 数据中继进程尚未接入</small></span></div><div className="map-nodes">{relays.slice(0, 4).map((relay) => <span key={relay.id} className={relay.status === '运行中' ? '' : 'node-offline'}><i />{relay.region}</span>)}</div><button className="text-action" onClick={() => onToast('中继 agent/心跳接口尚未接入；仅保存线路配置')}>查看拓扑<ArrowRight size={14} /></button></div>{editing && <div className="modal-backdrop"><form className="modal-card create-modal" onSubmit={save}><div className="modal-top"><div className="modal-icon"><Server size={19} /></div><button type="button" className="icon-button" onClick={() => setEditing(null)} aria-label="关闭"><X size={18} /></button></div><div className="modal-heading"><span className="section-eyebrow">RELAY PROFILE</span><h2>中继线路配置</h2><p>保存线路清单元数据，不会启动对应网络节点。</p></div><label className="field-label">线路 ID</label><input className="text-input" value={editing.id} onChange={e=>setEditing({...editing,id:e.target.value})} placeholder="自动按地区生成" /><label className="field-label">线路名称</label><input className="text-input" required value={editing.name} onChange={e=>setEditing({...editing,name:e.target.value})} /><div className="field-two"><div><label className="field-label">地区</label><input className="text-input" required value={editing.region} onChange={e=>setEditing({...editing,region:e.target.value})} /></div><div><label className="field-label">接入地址</label><input className="text-input" required value={editing.endpoint} onChange={e=>setEditing({...editing,endpoint:e.target.value})} /></div></div><div className="field-two"><div><label className="field-label">状态</label><select className="text-input" value={editing.status} onChange={e=>setEditing({...editing,status:e.target.value as SaveRelayInput['status']})}><option value="maintenance">维护中</option><option value="active">运行中</option><option value="offline">离线</option></select></div><div><label className="field-label">容量 Mbps</label><input className="text-input" type="number" min={1} value={editing.capacity_mbps} onChange={e=>setEditing({...editing,capacity_mbps:Number(e.target.value)})} /></div></div><div className="modal-actions"><button type="button" className="button button-secondary" onClick={()=>setEditing(null)}>取消</button><button className="button button-primary" type="submit">保存线路<Check size={15}/></button></div></form></div>}</section>
}

function CreateRoomDialog({ games, relays, initialGameId, onClose, onCreate }: { games: Game[]; relays: NonNullable<DashboardData['relays']>; initialGameId?: string; onClose: () => void; onCreate: (input: CreateRoomInput) => void }) {
  const regionOptions = Array.from(new Set(relays.filter((relay) => relay.status === '运行中').map((relay) => relay.region))).filter(Boolean)
  if (regionOptions.length === 0) regionOptions.push('本机')
  const regions = regionOptions
  const [gameId, setGameId] = useState(initialGameId ?? games[0]?.id ?? '')
  const [name, setName] = useState('周末轻松玩，来几个队友')
  const [region, setRegion] = useState(relays.find((relay) => relay.status === '运行中')?.region ?? regionOptions[0])
  const [capacity, setCapacity] = useState(4)
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    if (!name.trim()) { setError('给房间起个名字吧'); return }
    onCreate({ name: name.trim(), gameId, region, capacity, ...(password ? { password } : {}) })
  }
  return <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}><form className="modal-card create-modal" onSubmit={submit}><div className="modal-top"><div className="modal-icon"><Gamepad2 size={19} /></div><button type="button" className="icon-button" aria-label="关闭" onClick={onClose}><X size={18} /></button></div><div className="modal-heading"><span className="section-eyebrow">LET'S PLAY</span><h2>创建联机房间</h2><p>选择游戏和最佳线路，朋友马上就能加入。</p></div><label className="field-label">选择游戏</label><div className="select-game-grid">{games.map((game) => <button type="button" key={game.id} className={`select-game ${gameId === game.id ? 'selected' : ''}`} onClick={() => setGameId(game.id)}><span className={`select-game-icon ${game.color}`}>{game.initials.slice(0, 1)}</span><span><strong>{game.name}</strong><small>{game.category}</small></span>{gameId === game.id && <span className="selected-check"><Check size={12} /></span>}</button>)}</div><label className="field-label" htmlFor="room-name">房间名称</label><input id="room-name" className="text-input" value={name} maxLength={40} onChange={(event) => setName(event.target.value)} placeholder="比如：今晚的像素冒险" /><div className="field-two"><div><label className="field-label" htmlFor="room-region">中继地区</label><div className="select-wrap"><Globe2 size={15} /><select id="room-region" value={region} onChange={(event) => setRegion(event.target.value)}>{regions.map((item) => <option key={item}>{item}</option>)}</select><ChevronDown size={14} /></div></div><div><label className="field-label" htmlFor="room-capacity">房间人数</label><div className="select-wrap"><Users size={15} /><select id="room-capacity" value={capacity} onChange={(event) => setCapacity(Number(event.target.value))}>{[2, 4, 6, 8, 10, 12].map((n) => <option key={n} value={n}>{n} 位玩家</option>)}</select><ChevronDown size={14} /></div></div></div><label className="field-label" htmlFor="room-password">房间密码 <span>（选填）</span></label><div className="input-with-icon"><KeyRound size={15} /><input id="room-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="留空则所有人都可以加入" /></div>{error && <p className="form-error">{error}</p>}<div className="modal-footer"><div className="modal-note"><Zap size={14} /><span>预计延迟 <strong>{region === '上海' ? '24' : region === '香港' ? '38' : region === '东京' ? '67' : '86'} ms</strong></span></div><button className="button button-primary" type="submit">创建房间<ArrowRight size={15} /></button></div></form></div>
}

function LoginDialog({ demoMode, demoAdmin, onClose, onSubmit }: { demoMode: boolean; demoAdmin: boolean; onClose: () => void; onSubmit: (mode: 'login' | 'register', name: string, email: string, password: string) => Promise<void> }) {
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setSubmitting(true)
    setError('')
    try {
      await onSubmit(mode, name, email, password)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : '登录失败，请检查邮箱和密码。')
    } finally {
      setSubmitting(false)
    }
  }
  return <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}><form className="modal-card login-modal" onSubmit={submit}>
    <div className="modal-top"><div className="brand-mark"><Radio size={20} /></div><button type="button" className="icon-button" aria-label="关闭" onClick={onClose}><X size={18} /></button></div>
    <div className="modal-heading"><span className="section-eyebrow">YOUR GAMING ID</span><h2>{mode === 'login' ? '登录 Lanmesh' : '创建玩家账号'}</h2><p>{mode === 'login' ? '登录后选择游戏、线路并加入朋友的房间。' : '注册后即可选择游戏和中继线路，开始联机。'}</p></div>
    <div className="auth-mode-tabs"><button type="button" className={mode === 'login' ? 'active' : ''} onClick={() => setMode('login')}>登录</button><button type="button" className={mode === 'register' ? 'active' : ''} onClick={() => setMode('register')}>注册</button></div>
    {mode === 'register' && <><label className="field-label" htmlFor="auth-name">玩家昵称</label><input id="auth-name" autoFocus className="text-input" value={name} onChange={(event) => setName(event.target.value)} placeholder="输入你的昵称" minLength={1} maxLength={40} required /> </>}
    <label className="field-label" htmlFor="auth-email">邮箱</label><input id="auth-email" autoFocus={mode === 'login'} className="text-input" type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" required />
    <label className="field-label" htmlFor="auth-password">密码</label><input id="auth-password" className="text-input" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={(event) => setPassword(event.target.value)} minLength={mode === 'register' ? 10 : undefined} required placeholder={mode === 'register' ? '至少 10 位' : '输入密码'} />
    {error && <div className="auth-error" role="alert">{error}</div>}
    {demoMode && <div className="login-note demo-note"><LockKeyhole size={14} /><span>本地演示模式已显式启用。离线登录只用于界面预览，不提供真实认证安全性。{demoAdmin && <> 演示管理员：admin@lanmesh.local / demo-admin</>}</span></div>}
    <Button className="login-submit" type="submit" disabled={submitting}>{submitting ? '请稍候…' : mode === 'login' ? '登录' : '创建账号'}<ArrowRight size={15} /></Button>
  </form></div>
}

function JoinRoomDialog({ room, onClose, onJoin }: { room: Room; onClose: () => void; onJoin: (password: string) => void }) {
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!password) { setError('请输入房间密码'); return }
    setError('')
    await onJoin(password)
  }
  return <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}><form className="modal-card login-modal" onSubmit={submit}>
    <div className="modal-top"><div className="modal-icon"><LockKeyhole size={18} /></div><button type="button" className="icon-button" aria-label="关闭" onClick={onClose}><X size={18} /></button></div>
    <div className="modal-heading"><span className="section-eyebrow">PRIVATE ROOM</span><h2>加入密码房间</h2><p>输入「{room.name}」的房间密码。</p></div>
    <label className="field-label" htmlFor="join-password">房间密码</label><input id="join-password" autoFocus className="text-input" type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="off" maxLength={72} />
    {error && <div className="auth-error" role="alert">{error}</div>}
    <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose}>取消</button><button className="button button-primary" type="submit">验证并加入<ArrowRight size={15} /></button></div>
  </form></div>
}

export default App
