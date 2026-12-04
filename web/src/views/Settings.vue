<template>
  <div>
    <n-h3>设置</n-h3>

    <n-card size="small" title="页面自动刷新（当前浏览器全局）" style="margin-bottom: 16px">
      <n-space vertical :size="6">
        <n-text depth="3">统一控制仪表盘、服务状态、订阅列表、代理节点及服务器概览的状态读取频率；不修改订阅更新时间或节点测速计划。</n-text>
        <n-space align="center" :size="6">
          <n-text>刷新间隔</n-text>
          <n-select size="small" :value="pageRefreshSeconds" :options="pageRefreshOptions" style="width: 120px" @update:value="savePageRefresh" />
          <n-text depth="3">选择后立即保存，无需重启；关闭后仍可手动刷新。</n-text>
        </n-space>
      </n-space>
    </n-card>

    <!-- 动态入口路径 -->
    <n-card size="small" title="管理面板入口 (动态)" style="margin-bottom: 24px">
      <n-alert size="small" type="warning" style="margin-bottom: 16px">
        修改入口路径后立即生效，无需重启。修改后请使用新路径访问管理面板。
      </n-alert>
      <n-space vertical>
        <n-form-item label="当前入口路径">
          <n-input-group>
            <n-input size="small" v-model:value="entryPath" placeholder="/mc_admin_114514" style="width: 300px" />
            <n-button size="small" type="primary" @click="updateEntryPath">立即更新</n-button>
          </n-input-group>
        </n-form-item>
        <n-text depth="3">当前访问地址: http://服务器IP:{{ config.api_port }}{{ entryPath }}</n-text>
      </n-space>
    </n-card>

    <!-- 本地 API Key 设置 -->
    <n-card size="small" title="API 认证 (本地)" style="margin-bottom: 24px">
      <n-alert size="small" type="info" style="margin-bottom: 16px">
        此 API Key 保存在浏览器本地，用于访问需要认证的 API。如果服务器未设置 API Key，则无需填写。
      </n-alert>
      <n-space vertical>
        <n-form-item label="API Key">
          <n-input-group>
            <n-input size="small" v-model:value="localApiKey" type="password" show-password-on="click" placeholder="输入 API Key" style="width: 400px" />
            <n-button size="small" type="primary" @click="saveLocalApiKey">保存到本地</n-button>
            <n-button size="small" @click="clearLocalApiKey">清除</n-button>
          </n-input-group>
        </n-form-item>
        <n-text v-if="hasLocalApiKey" type="success">✓ 已设置本地 API Key</n-text>
        <n-text v-else depth="3">未设置本地 API Key</n-text>
      </n-space>
    </n-card>
    
    <!-- ACL 设置 -->
    <n-card size="small" title="访问控制 (ACL)" style="margin-bottom: 24px">
      <n-alert size="small" type="info" style="margin-bottom: 16px">
        这些设置将应用到所有服务器。黑名单提示消息用于封禁玩家时显示，白名单提示消息用于非白名单玩家连接时显示。
      </n-alert>
      <n-space vertical size="small">
        <n-form-item label="启用黑名单拦截">
          <n-switch size="small" v-model:value="aclSettings.blacklist_enabled" />
        </n-form-item>
        <n-form-item label="启用白名单模式">
          <n-switch size="small" v-model:value="aclSettings.whitelist_enabled" />
        </n-form-item>
        <n-form-item label="黑名单提示消息">
          <n-input size="small"
            v-model:value="aclSettings.default_ban_message"
            placeholder="你已被封禁"
            :maxlength="200"
            show-count
          />
          <template #feedback>
            <n-text depth="3">当玩家被加入黑名单时，会显示此消息</n-text>
          </template>
        </n-form-item>
        <n-form-item label="白名单提示消息">
          <n-input size="small"
            v-model:value="aclSettings.whitelist_message"
            placeholder="你不在白名单中"
            :maxlength="200"
            show-count
          />
          <template #feedback>
            <n-text depth="3">当白名单模式启用且玩家不在白名单时，会显示此消息</n-text>
          </template>
        </n-form-item>
        <n-button size="small" type="primary" @click="saveACL" :loading="savingACL">保存 ACL 设置</n-button>
      </n-space>
    </n-card>

    <!-- 系统配置 -->
    <n-card size="small" title="系统配置" style="margin-bottom: 24px">
      <n-alert size="small" type="warning" style="margin-bottom: 16px">
        修改以下配置后将自动重启服务，请确保配置正确
      </n-alert>
      <n-form size="small" :model="config" label-placement="left" label-width="150">
        <n-grid :cols="2" :x-gap="24">
          <n-gi>
            <n-form-item label="API 端口">
              <n-input-number size="small" v-model:value="config.api_port" :min="1" :max="65535" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="API 入口路径">
              <n-input size="small" v-model:value="config.api_entry_path" placeholder="/mcpe-admin" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="管理密码">
              <n-input-group>
                <n-input size="small" v-model:value="config.api_key" type="password" show-password-on="click" placeholder="留空表示未设置" />
                <n-button size="small" type="primary" :loading="savingPassword" @click="savePassword">保存密码</n-button>
              </n-input-group>
              <template #feedback>
                <n-text depth="3">{{ config.api_key_configured ? '已设置密码；留空后点“保存密码”可清除。' : '未设置密码，后台无需登录。' }}</n-text>
              </template>
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="数据库路径">
              <n-input size="small" v-model:value="config.database_path" placeholder="data.db" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="最大会话记录">
              <n-input-number size="small" v-model:value="config.max_session_records" :min="10" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="最大访问日志">
              <n-input-number size="small" v-model:value="config.max_access_log_records" :min="10" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="Pass offline timeout (s)">
              <n-input-number size="small" v-model:value="config.passthrough_idle_timeout" :min="0" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="Public ping timeout (s)">
              <n-input-number size="small" v-model:value="config.public_ping_timeout_seconds" :min="0" style="width: 100%" />
            </n-form-item>
          </n-gi>
        </n-grid>
      </n-form>
    </n-card>

    <n-card size="small" title="新建默认值" style="margin-bottom: 24px">
      <n-alert size="small" type="info" style="margin-bottom: 16px">
        这里控制“新建代理服务器 / 新建代理端口”时自动带出的默认测速参数。不会强制覆盖你已经创建好的现有配置。
      </n-alert>
      <n-form size="small" :model="config" label-placement="left" label-width="180">
        <n-grid :cols="2" :x-gap="24">
          <n-gi :span="2">
            <n-divider size="small" style="margin-top: 0">新建代理服务器默认值</n-divider>
          </n-gi>
          <n-gi>
            <n-form-item label="服务器 Ping 间隔 (分钟)">
              <n-input-number size="small" v-model:value="config.server_auto_ping_interval_minutes_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="服务器 Top N 候选">
              <n-input-number size="small" v-model:value="config.server_auto_ping_top_candidates_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="服务器全量扫描模式">
              <n-select size="small" v-model:value="config.server_auto_ping_full_scan_mode_default" :options="autoPingFullScanModeOptions" />
            </n-form-item>
          </n-gi>
          <n-gi v-if="config.server_auto_ping_full_scan_mode_default === 'daily'">
            <n-form-item label="服务器扫描时间">
              <n-input size="small" v-model:value="config.server_auto_ping_full_scan_time_default" placeholder="04:00" />
            </n-form-item>
          </n-gi>
          <n-gi v-else-if="config.server_auto_ping_full_scan_mode_default === 'interval'">
            <n-form-item label="服务器扫描间隔 (小时)">
              <n-input-number size="small" v-model:value="config.server_auto_ping_full_scan_interval_hours_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>

          <n-gi :span="2">
            <n-divider>新建代理端口默认值</n-divider>
          </n-gi>
          <n-gi>
            <n-form-item label="端口 Ping 间隔 (分钟)">
              <n-input-number size="small" v-model:value="config.proxy_port_auto_ping_interval_minutes_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="端口 Top N 候选">
              <n-input-number size="small" v-model:value="config.proxy_port_auto_ping_top_candidates_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="端口全量扫描模式">
              <n-select size="small" v-model:value="config.proxy_port_auto_ping_full_scan_mode_default" :options="autoPingFullScanModeOptions" />
            </n-form-item>
          </n-gi>
          <n-gi v-if="config.proxy_port_auto_ping_full_scan_mode_default === 'daily'">
            <n-form-item label="端口扫描时间">
              <n-input size="small" v-model:value="config.proxy_port_auto_ping_full_scan_time_default" placeholder="04:00" />
            </n-form-item>
          </n-gi>
          <n-gi v-else-if="config.proxy_port_auto_ping_full_scan_mode_default === 'interval'">
            <n-form-item label="端口扫描间隔 (小时)">
              <n-input-number size="small" v-model:value="config.proxy_port_auto_ping_full_scan_interval_hours_default" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
        </n-grid>
      </n-form>
    </n-card>

    <n-card size="small" title="历史延迟限制" style="margin-bottom: 24px">
      <n-alert size="small" type="info" style="margin-bottom: 16px">
        统一控制服务器历史延迟、代理节点历史延迟以及相关趋势图的采样间隔、渲染上限、后端保留数量和最长保留周期。对于自动Ping历史，实际记录间隔会自动取“采样最小间隔”和对应自动Ping间隔中的较小值，避免 1 分钟自动Ping 只显示一个点。
      </n-alert>
      <n-form size="small" :model="config" label-placement="left" label-width="170">
        <n-grid :cols="2" :x-gap="24">
          <n-gi>
            <n-form-item label="采样最小间隔 (分钟)">
              <n-input-number size="small" v-model:value="config.latency_history_min_interval_minutes" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="前端渲染上限">
              <n-input-number size="small" v-model:value="config.latency_history_render_limit" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="后端存储上限">
              <n-input-number size="small" v-model:value="config.latency_history_storage_limit" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="最长保留周期 (天)">
              <n-input-number size="small" v-model:value="config.latency_history_retention_days" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
        </n-grid>
      </n-form>
    </n-card>

    <!-- 日志配置 -->
    <n-card size="small" title="日志配置" style="margin-bottom: 24px">
      <n-form size="small" :model="config" label-placement="left" label-width="150">
        <n-grid :cols="2" :x-gap="24">
          <n-gi>
            <n-form-item label="日志目录">
              <n-input size="small" v-model:value="config.log_dir" placeholder="logs" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="日志保留天数">
              <n-input-number size="small" v-model:value="config.log_retention_days" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="日志最大大小 (MB)">
              <n-input-number size="small" v-model:value="config.log_max_size_mb" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="调试模式">
              <n-switch size="small" v-model:value="config.debug_mode" />
            </n-form-item>
          </n-gi>
        </n-grid>
      </n-form>
    </n-card>

    <!-- 外部验证配置 -->
    <n-card size="small" title="外部验证配置" style="margin-bottom: 24px">
      <n-form size="small" :model="config" label-placement="left" label-width="150">
        <n-grid :cols="2" :x-gap="24">
          <n-gi>
            <n-form-item label="启用外部验证">
              <n-switch size="small" v-model:value="config.auth_verify_enabled" />
            </n-form-item>
          </n-gi>
          <n-gi>
            <n-form-item label="缓存时间 (分钟)">
              <n-input-number size="small" v-model:value="config.auth_cache_minutes" :min="1" style="width: 100%" />
            </n-form-item>
          </n-gi>
          <n-gi :span="2">
            <n-form-item label="验证 URL">
              <n-input size="small" v-model:value="config.auth_verify_url" placeholder="http://..." />
            </n-form-item>
          </n-gi>
        </n-grid>
      </n-form>
    </n-card>

    <n-space>
      <n-popconfirm @positive-click="saveConfigAndRestart">
        <template #trigger>
          <n-button type="primary" size="small">保存配置</n-button>
        </template>
        确认保存配置？
      </n-popconfirm>
      <n-button size="small" @click="loadConfig">重新加载</n-button>
    </n-space>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted, onUnmounted } from 'vue'
import { useMessage, useDialog } from 'naive-ui'
import { api, getApiKey, setApiKey, hasApiKey } from '../api'
import { autoPingFullScanModeOptions } from '../composables/selectOptions.js'
import { pageRefreshOptions, getPageRefreshSeconds, setPageRefreshSeconds, subscribePageRefresh } from '../composables/pageRefreshSettings'

const message = useMessage()
const dialog = useDialog()

const pageRefreshSeconds = ref(getPageRefreshSeconds())
const unsubscribeRefresh = subscribePageRefresh(value => { pageRefreshSeconds.value = value })
onUnmounted(unsubscribeRefresh)
const savePageRefresh = value => {
  try {
    setPageRefreshSeconds(value)
    message.success('页面刷新设置已保存（当前浏览器全局生效）')
  } catch {
    message.error('保存失败，请检查浏览器本地存储是否可用')
  }
}

// 本地 API Key
const localApiKey = ref('')
const hasLocalApiKey = ref(false)

// 动态入口路径
const entryPath = ref('/mc_admin_114514')

const loadLocalApiKey = () => {
  localApiKey.value = getApiKey()
  hasLocalApiKey.value = hasApiKey()
}

const saveLocalApiKey = () => {
  setApiKey(localApiKey.value)
  hasLocalApiKey.value = hasApiKey()
  message.success('API Key 已保存到本地')
}

const clearLocalApiKey = () => {
  setApiKey('')
  localApiKey.value = ''
  hasLocalApiKey.value = false
  message.success('已清除本地 API Key')
}

const updateEntryPath = async () => {
  if (!entryPath.value) {
    message.error('入口路径不能为空')
    return
  }
  let path = entryPath.value
  if (!path.startsWith('/')) path = '/' + path
  
  const res = await api('/api/config/entry-path', 'PUT', { entry_path: path })
  if (res.success) {
    message.success('入口路径已更新，请使用新路径访问: ' + path)
    entryPath.value = path
  } else {
    message.error(res.msg || '更新失败')
  }
}

// 管理密码（config.json api_key）单独保存，立即生效，无需重启。
const savingPassword = ref(false)
const savePassword = async () => {
  savingPassword.value = true
  try {
    const res = await api('/api/config', 'PUT', { api_key: config.api_key || '' })
    if (res.success) {
      message.success(config.api_key ? '管理密码已设置，下次进入后台需登录' : '管理密码已清除')
      config.api_key_configured = !!config.api_key
      // 同步浏览器本地凭据：清除密码时清掉旧的 key，设置密码时保存刚输入的密码，
      // 这样当前浏览器不会立刻被自己设的密码挡在门外。
      setApiKey(config.api_key || '')
    } else {
      message.error(res.msg || res.error || '保存失败')
    }
  } catch (err) {
    message.error('保存密码失败: ' + (err.message || err))
  } finally {
    savingPassword.value = false
  }
}

const aclSettings = reactive({
  server_id: '', // 空字符串表示全局设置
  blacklist_enabled: true,
  whitelist_enabled: false,
  default_ban_message: '你已被封禁',
  whitelist_message: '你不在白名单中'
})
const savingACL = ref(false)


const config = reactive({
  api_port: 8080,
  api_entry_path: '/mcpe-admin',
  api_key: '',
  api_key_configured: false,
  database_path: 'data.db',
  max_session_records: 100,
  max_access_log_records: 100,
  passthrough_idle_timeout: 30,
  public_ping_timeout_seconds: 5,
  server_auto_ping_interval_minutes_default: 10,
  server_auto_ping_top_candidates_default: 10,
  server_auto_ping_full_scan_mode_default: '',
  server_auto_ping_full_scan_time_default: '04:00',
  server_auto_ping_full_scan_interval_hours_default: 24,
  proxy_port_auto_ping_interval_minutes_default: 10,
  proxy_port_auto_ping_top_candidates_default: 10,
  proxy_port_auto_ping_full_scan_mode_default: '',
  proxy_port_auto_ping_full_scan_time_default: '04:00',
  proxy_port_auto_ping_full_scan_interval_hours_default: 24,
  latency_history_min_interval_minutes: 10,
  latency_history_render_limit: 100,
  latency_history_storage_limit: 1000,
  latency_history_retention_days: 5,
  log_dir: 'logs',
  log_retention_days: 7,
  log_max_size_mb: 100,
  debug_mode: false,
  auth_verify_enabled: false,
  auth_verify_url: '',
  auth_cache_minutes: 15
})

const loadConfig = async () => {
  try {
    const [acl, cfg] = await Promise.all([
      api('/api/acl/settings'), // 获取全局 ACL 设置（不传 server_id）
      api('/api/config')
    ])
    if (acl.success && acl.data) {
      // 确保字段名匹配后端返回的 DTO
      aclSettings.server_id = acl.data.server_id || ''
      aclSettings.blacklist_enabled = acl.data.blacklist_enabled ?? true
      aclSettings.whitelist_enabled = acl.data.whitelist_enabled || false
      aclSettings.default_ban_message = acl.data.default_ban_message || '你已被封禁'
      aclSettings.whitelist_message = acl.data.whitelist_message || '你不在白名单中'
    }
    if (cfg.success) {
      Object.assign(config, cfg.data)
      if (cfg.data.api_entry_path) entryPath.value = cfg.data.api_entry_path
    }
  } catch (err) {
    message.error('加载配置失败: ' + (err.message || err))
  }
}

onMounted(() => {
  loadLocalApiKey()
  loadConfig()
})

const saveACL = async () => {
  savingACL.value = true
  try {
    // 确保发送的数据格式与后端 DTO 一致
    const payload = {
      server_id: aclSettings.server_id || '', // 空字符串表示全局设置
      blacklist_enabled: aclSettings.blacklist_enabled,
      whitelist_enabled: aclSettings.whitelist_enabled,
      default_ban_message: aclSettings.default_ban_message || '你已被封禁',
      whitelist_message: aclSettings.whitelist_message || '你不在白名单中'
    }
    const res = await api('/api/acl/settings', 'PUT', payload)
    if (res.success) {
      message.success('ACL 设置已保存')
      // 重新加载以确保显示最新数据
      await loadConfig()
    } else {
      message.error(res.msg || res.error || '保存失败')
    }
  } catch (err) {
    message.error('保存 ACL 设置失败: ' + (err.message || err))
  } finally {
    savingACL.value = false
  }
}

const saveConfigAndRestart = async () => {
  if (config.server_auto_ping_full_scan_mode_default === 'daily' && !/^([01]\d|2[0-3]):([0-5]\d)$/.test(String(config.server_auto_ping_full_scan_time_default || '').trim())) {
    message.error('服务器默认扫描时间格式应为 HH:mm')
    return
  }
  if (config.proxy_port_auto_ping_full_scan_mode_default === 'daily' && !/^([01]\d|2[0-3]):([0-5]\d)$/.test(String(config.proxy_port_auto_ping_full_scan_time_default || '').trim())) {
    message.error('端口默认扫描时间格式应为 HH:mm')
    return
  }
  if (Number(config.latency_history_min_interval_minutes || 0) < 1) {
    message.error('采样最小间隔必须大于等于 1 分钟')
    return
  }
  if (Number(config.latency_history_render_limit || 0) < 1) {
    message.error('前端渲染上限必须大于等于 1')
    return
  }
  if (Number(config.latency_history_storage_limit || 0) < 1) {
    message.error('后端存储上限必须大于等于 1')
    return
  }
  if (Number(config.latency_history_render_limit || 0) > Number(config.latency_history_storage_limit || 0)) {
    message.error('前端渲染上限不能超过后端存储上限')
    return
  }
  if (Number(config.latency_history_retention_days || 0) < 1) {
    message.error('最长保留周期必须大于等于 1 天')
    return
  }
  // api_key 有独立的“保存密码”按钮，不能随整表配置保存：
  // 服务端 GET 不返回密码，这里的表单值始终为空，一并提交会误清密码。
  const { api_key: _ignoredKey, ...configPayload } = config
  const res = await api('/api/config', 'PUT', configPayload)
  if (res.success) {
    message.success('配置已保存')
    // 等待几秒后刷新页面
    setTimeout(() => {
      message.info('正在刷新页面...')
      setTimeout(() => window.location.reload(), 2000)
    }, 3000)
  } else {
    message.error(res.error || '保存失败')
  }
}
</script>
