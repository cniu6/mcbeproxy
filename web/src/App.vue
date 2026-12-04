<template>
  <n-config-provider :theme="darkTheme" :theme-overrides="themeOverrides">
    <n-global-style />
    <n-message-provider>
      <n-dialog-provider>
        <!-- 未登录访问后台时由 api.js 的 401 事件弹出，遮罩层不可关闭 -->
        <n-modal
          v-model:show="showLoginModal"
          preset="card"
          size="small"
          title="登录管理面板"
          :mask-closable="false"
          :close-on-esc="false"
          :bordered="false"
          style="width: min(420px, 92vw)"
        >
          <n-space vertical :size="12">
            <n-alert v-if="authError" type="error" size="small">{{ authError }}</n-alert>
            <n-alert v-else type="info" size="small">
              当前管理面板已设置密码，请输入密码后继续。
            </n-alert>
            <n-input
              v-model:value="loginPassword"
              type="password"
              show-password-on="click"
              placeholder="请输入管理密码"
              :input-props="{ autocomplete: 'current-password' }"
              @keyup.enter="submitLogin"
            />
            <n-space justify="end">
              <n-button type="primary" :loading="loginSubmitting" @click="submitLogin">登录</n-button>
            </n-space>
          </n-space>
        </n-modal>
        <n-layout style="min-height: 100vh">
          <!-- TopBar for mobile -->
          <n-layout-header v-if="isMobile" bordered style="height: 54px; padding: 0 14px; display: flex; align-items: center; justify-content: space-between; position: sticky; top: 0; z-index: 20;">
            <n-button quaternary circle @click="showMobileMenu = true">
              <template #icon><n-icon :component="MenuOutline" /></template>
            </n-button>
            <n-text strong>MCPE Proxy</n-text>
            <div style="width: 34px"></div>
          </n-layout-header>

          <n-layout has-sider style="flex: 1;">
            <!-- Desktop Sider -->
            <n-layout-sider
              v-if="!isMobile"
              bordered
              collapse-mode="width"
              :collapsed-width="64"
              :width="216"
              :collapsed="siderCollapsed"
              :native-scrollbar="false"
              show-trigger
              @collapse="siderCollapsed = true"
              @expand="siderCollapsed = false"
              style="height: 100vh; position: sticky; top: 0;"
            >
              <n-menu :value="currentPage" :options="siderCollapsed ? flatMenuOptions : menuOptions" :collapsed="siderCollapsed" :collapsed-width="64" :collapsed-icon-size="20" @update:value="navigateTo" />
              <div v-if="!siderCollapsed" style="text-align: center; padding: 8px 0">
                <n-tooltip trigger="hover" placement="top">
                  <template #trigger>
                    <n-text depth="3" style="font-size: 12px">{{ versionLabel }}</n-text>
                  </template>
                  <div>版本：{{ versionInfo.version }}</div>
                  <div>提交：{{ versionInfo.git_commit }}</div>
                  <div>构建：{{ versionInfo.build_time }}</div>
                </n-tooltip>
              </div>
            </n-layout-sider>

            <!-- Mobile Drawer -->
            <n-drawer v-model:show="showMobileMenu" :width="248" placement="left">
              <n-drawer-content body-content-style="padding: 0;">
                <n-menu :value="currentPage" :options="menuOptions" @update:value="handleMobileNav" />
              </n-drawer-content>
            </n-drawer>

            <n-layout-content :style="{ padding: isMobile ? '8px' : '10px' }">
              <Suspense>
                  <template #default>
                    <component
                      :is="currentView"
                      v-bind="currentViewProps"
                      :key="currentViewKey"
                    />
                  </template>
                  <template #fallback>
                    <div style="display: flex; justify-content: center; padding: 64px 0">
                      <n-spin size="small" />
                    </div>
                  </template>
              </Suspense>
            </n-layout-content>
          </n-layout>
        </n-layout>
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<script setup>
import { ref, h, onMounted, onUnmounted, computed, defineAsyncComponent } from 'vue'
import { darkTheme, useMessage } from 'naive-ui'
import { api, validateApiKey, getApiKey, setApiKey, AUTH_REQUIRED_EVENT } from './api'
import { HomeOutline, ServerOutline, PeopleOutline, BanOutline, CheckmarkCircleOutline, TimeOutline, SettingsOutline, DocumentTextOutline, GitNetworkOutline, MenuOutline, BugOutline, SwapHorizontalOutline, GlobeOutline } from '@vicons/ionicons5'
import { NIcon } from 'naive-ui'

// 全局紧凑：只收紧统计数字与小卡片内边距，配色仍用 naive-ui 默认深色。
const themeOverrides = {
  common: { fontFamily: '"Twemoji Country Flags", ' + darkTheme.common.fontFamily },
  Card: { paddingSmall: '8px 10px' },
  Statistic: { valueFontSize: '18px', labelFontSize: '12px' },
  Table: { fontSizeSmall: '12px', tdPaddingSmall: '4px 8px', thPaddingSmall: '4px 8px' },
  Dialog: { titleFontSize: '16px', padding: '12px 16px 16px', iconSize: '24px' }
}

// 视图按需加载（每个页面一个 chunk），减小入口体积
const Dashboard = defineAsyncComponent(() => import('./views/Dashboard.vue'))
const ServiceStatus = defineAsyncComponent(() => import('./views/ServiceStatus.vue'))
const Servers = defineAsyncComponent(() => import('./views/Servers.vue'))
const Players = defineAsyncComponent(() => import('./views/Players.vue'))
const Blacklist = defineAsyncComponent(() => import('./views/Blacklist.vue'))
const Whitelist = defineAsyncComponent(() => import('./views/Whitelist.vue'))
const Sessions = defineAsyncComponent(() => import('./views/Sessions.vue'))
const Disconnects = defineAsyncComponent(() => import('./views/Disconnects.vue'))
const Logs = defineAsyncComponent(() => import('./views/Logs.vue'))
const Settings = defineAsyncComponent(() => import('./views/Settings.vue'))
const ProxyOutbounds = defineAsyncComponent(() => import('./views/ProxyOutbounds.vue'))
const ProxyPorts = defineAsyncComponent(() => import('./views/ProxyPorts.vue'))
const Debug = defineAsyncComponent(() => import('./views/Debug.vue'))
const NetworkRoute = defineAsyncComponent(() => import('./views/NetworkRoute.vue'))

const versionInfo = ref({ version: 'dev', build_time: 'unknown', git_commit: 'unknown' })

const versionLabel = computed(() => {
  const v = versionInfo.value || {}
  const commit = v.git_commit && v.git_commit !== 'unknown' ? ` (${v.git_commit})` : ''
  return `${v.version || 'dev'}${commit}`
})

const currentPage = ref('dashboard')
const searchParam = ref('')
const searchKey = ref(0)
const siderCollapsed = ref(false)
const showMobileMenu = ref(false)
const windowWidth = ref(window.innerWidth)
const message = useMessage()

// 登录模态框状态：任何受保护 API 返回 401 都会打开，输入密码即尝试验证并保存。
const showLoginModal = ref(false)
const loginPassword = ref('')
const loginSubmitting = ref(false)
const authError = ref('')

const openLogin = () => {
  showLoginModal.value = true
  authError.value = ''
}

const submitLogin = async () => {
  const password = loginPassword.value
  if (!password) {
    authError.value = '请输入密码'
    return
  }
  loginSubmitting.value = true
  authError.value = ''
  try {
    // 用一个受保护的只读接口校验密码：服务端验证 X-API-Key 后才返回 200。
    const valid = await validateApiKey(password, '/api/auth/check?strict=1')
    if (!valid) {
      authError.value = '密码错误，请重试'
      setApiKey('')
      return
    }
    setApiKey(password)
    message.success('登录成功')
    showLoginModal.value = false
    loginPassword.value = ''
    // 重新加载当前页面，让此前被 401 打断的数据请求重新发起。
    window.location.reload()
  } catch (err) {
    authError.value = '网络错误：' + (err.message || err)
  } finally {
    loginSubmitting.value = false
  }
}

const isMobile = computed(() => windowWidth.value < 768)

const renderIcon = (icon) => () => h(NIcon, null, { default: () => h(icon) })

const menuOptions = [
  {
    type: 'group',
    label: '概览',
    key: 'g-overview',
    children: [
      { label: '仪表盘', key: 'dashboard', icon: renderIcon(HomeOutline) },
      { label: '服务状态展示', key: 'service-status', icon: renderIcon(ServerOutline) }
    ]
  },
  {
    type: 'group',
    label: '代理',
    key: 'g-proxy',
    children: [
      { label: '代理服务器', key: 'servers', icon: renderIcon(ServerOutline) },
      { label: '代理节点', key: 'proxy-outbounds', icon: renderIcon(GitNetworkOutline) },
      { label: '代理端口', key: 'proxy-ports', icon: renderIcon(SwapHorizontalOutline) },
      { label: '路由网络', key: 'network', icon: renderIcon(GlobeOutline) }
    ]
  },
  {
    type: 'group',
    label: '管控',
    key: 'g-control',
    children: [
      { label: '玩家', key: 'players', icon: renderIcon(PeopleOutline) },
      { label: '黑名单', key: 'blacklist', icon: renderIcon(BanOutline) },
      { label: '白名单', key: 'whitelist', icon: renderIcon(CheckmarkCircleOutline) },
      { label: '连接记录', key: 'sessions', icon: renderIcon(TimeOutline) },
      { label: '断线记录', key: 'disconnects', icon: renderIcon(BugOutline) }
    ]
  },
  {
    type: 'group',
    label: '系统',
    key: 'g-system',
    children: [
      { label: '日志', key: 'logs', icon: renderIcon(DocumentTextOutline) },
      { label: '调试', key: 'debug', icon: renderIcon(BugOutline) },
      { label: '设置', key: 'settings', icon: renderIcon(SettingsOutline) }
    ]
  }
]

// 折叠成图标栏时分组标题与子项缩进会让图标右偏，所以折叠态改用无分组的扁平菜单
const flatMenuOptions = menuOptions.flatMap(group => group.children)

const pageKeys = flatMenuOptions.map(item => item.key)

const highlightParam = ref('')

// 页面映射 + 每页特定 props（保留原 :key 重置语义）
const pageComponentMap = {
  'dashboard': Dashboard,
  'service-status': ServiceStatus,
  'servers': Servers,
  'proxy-outbounds': ProxyOutbounds,
  'proxy-ports': ProxyPorts,
  'network': NetworkRoute,
  'players': Players,
  'blacklist': Blacklist,
  'whitelist': Whitelist,
  'sessions': Sessions,
  'disconnects': Disconnects,
  'logs': Logs,
  'debug': Debug,
  'settings': Settings
}

const currentView = computed(() => pageComponentMap[currentPage.value] || Dashboard)

const currentViewProps = computed(() => {
  switch (currentPage.value) {
    case 'proxy-outbounds':
      return { initialSearch: searchParam.value, initialHighlight: highlightParam.value }
    case 'players':
    case 'sessions':
    case 'disconnects':
      return { initialSearch: searchParam.value }
    default:
      return {}
  }
})

const currentViewKey = computed(() => {
  // 仅对依赖搜索参数的页面附加 searchKey，避免无关页面被销毁重建
  if (['proxy-outbounds', 'players', 'sessions', 'disconnects'].includes(currentPage.value)) {
    return `${currentPage.value}-${searchKey.value}`
  }
  return currentPage.value
})

const normalizePage = (page) => {
  return pageKeys.includes(page) ? page : 'dashboard'
}

const buildHash = (page, search, highlight) => {
  const params = new URLSearchParams()
  if (search) params.set('search', search)
  if (highlight) params.set('highlight', highlight)
  const qs = params.toString()
  return `#/${page}${qs ? `?${qs}` : ''}`
}

const parseHash = () => {
  const raw = window.location.hash || ''
  if (!raw) return { page: 'dashboard', search: '', highlight: '' }
  let hash = raw.startsWith('#') ? raw.slice(1) : raw
  if (hash.startsWith('/')) hash = hash.slice(1)
  const [path, query] = hash.split('?')
  const params = new URLSearchParams(query || '')
  return {
    page: normalizePage(path || 'dashboard'),
    search: params.get('search') || '',
    highlight: params.get('highlight') || ''
  }
}

const MAX_QUERY_LENGTH = 128

const normalizeQuery = (val) => {
  if (typeof val !== 'string') return ''
  const trimmed = val.trim()
  return trimmed.length > MAX_QUERY_LENGTH ? trimmed.slice(0, MAX_QUERY_LENGTH) : trimmed
}

const navigateTo = (page, search, highlight, skipHash = false) => {
  const normalized = normalizePage(page)
  // 为避免 URL 过长，对前端跳转参数做长度上限裁剪
  searchParam.value = normalizeQuery(search)
  highlightParam.value = normalizeQuery(highlight)
  searchKey.value++
  currentPage.value = normalized
  if (!skipHash) {
    const nextHash = buildHash(normalized, searchParam.value, highlightParam.value)
    if (window.location.hash !== nextHash) window.location.hash = nextHash
  }
}

const handleMobileNav = (page) => {
  navigateTo(page)
  showMobileMenu.value = false
}

const handleNavigate = (e) => {
  const { page, search, highlight } = e.detail || {}
  navigateTo(page, search || '', highlight || '')
}

const handleResize = () => {
  windowWidth.value = window.innerWidth
}

const handleHashChange = () => {
  const parsed = parseHash()
  navigateTo(parsed.page, parsed.search, parsed.highlight, true)
}

onMounted(() => {
  window.addEventListener('navigate', handleNavigate)
  window.addEventListener('resize', handleResize)
  window.addEventListener('hashchange', handleHashChange)
  window.addEventListener(AUTH_REQUIRED_EVENT, openLogin)
  const parsed = parseHash()
  navigateTo(parsed.page, parsed.search, parsed.highlight, true)
  if (!window.location.hash) {
    window.location.hash = buildHash(currentPage.value, searchParam.value, highlightParam.value)
  }
  api('/api/public/version').then(res => {
    if (res && res.success && res.data) versionInfo.value = res.data
  }).catch(() => {})
  // 进入后台即检查凭据：服务端设了密码且浏览器没有有效凭据时立即弹登录框。
  validateApiKey(getApiKey(), '/api/auth/check').then(ok => {
    if (!ok) openLogin()
  }).catch(() => {})
})

onUnmounted(() => {
  window.removeEventListener('navigate', handleNavigate)
  window.removeEventListener('resize', handleResize)
  window.removeEventListener('hashchange', handleHashChange)
  window.removeEventListener(AUTH_REQUIRED_EVENT, openLogin)
})
</script>
