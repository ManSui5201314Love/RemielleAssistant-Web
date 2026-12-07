import { messageFor, request } from './auth.mjs';

const SVG_NS = 'http://www.w3.org/2000/svg';
const UNKNOWN = '未知';
const integer = new Intl.NumberFormat('zh-CN');
const fraction = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 2 });
const dateTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium', hour12: false });
const timeOnly = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false });
const roles = { owner: '所有者', admin: '管理员', auditor: '审计员' };
const environments = { local: '本机环境', production: '生产环境' };
const countries = { CN: '中国大陆', TW: '台湾', HK: '香港', MO: '澳门', SG: '新加坡' };
const networks = { residential: '家用网络', isp: '互联网服务商', mobile: '移动网络', hosting: '托管机房', business: '企业网络', unknown: UNKNOWN };
const alertStatuses = { open: '待处理', acknowledged: '已确认', resolved: '已解决' };
const logScopes = { public: '官网', auth: '身份验证', admin: '运维后台', integration: '集成', security: '安全', quarantine: '隔离日志' };
const nav = document.querySelector('#navigation');
const heading = document.querySelector('#page-title');
const actions = document.querySelector('#page-actions');
const content = document.querySelector('#page-content');
const notice = document.querySelector('#page-notice');
const dialog = document.querySelector('#dialog');
const dialogTitle = document.querySelector('#dialog-title');
const dialogContent = document.querySelector('#dialog-content');
const logout = document.querySelector('#logout');

let session;
let activePage;
let renderVersion = 0;
let stepUpPending;

function node(tag, attributes = {}, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) {
    if (value !== undefined && value !== false) element.setAttribute(name, value === true ? '' : value);
  }
  element.append(...children.filter(child => child !== undefined && child !== null));
  return element;
}

function svgNode(tag, attributes = {}) {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  return element;
}

function icon(name) {
  const element = svgNode('svg', { class: 'nav-icon', 'aria-hidden': 'true' });
  element.append(svgNode('use', { href: `#icon-${name}` }));
  return element;
}

function value(data) { return data === null || data === undefined || data === '' ? UNKNOWN : String(data); }
function number(data) { return Number.isFinite(data) ? integer.format(data) : UNKNOWN; }
function decimal(data, suffix = '') { return Number.isFinite(data) ? `${fraction.format(data)}${suffix}` : UNKNOWN; }
function time(data, format = dateTime) {
  if (!data || Number.isNaN(new Date(data).getTime())) return UNKNOWN;
  return format.format(new Date(data));
}
function bytes(data) {
  if (!Number.isFinite(data) || data < 0) return UNKNOWN;
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let index = 0;
  while (data >= 1024 && index < units.length - 1) {
    data /= 1024;
    index += 1;
  }
  return decimal(data, ` ${units[index]}`);
}
function duration(seconds) {
  if (!Number.isFinite(seconds)) return UNKNOWN;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds % 86400 / 3600);
  const minutes = Math.floor(seconds % 3600 / 60);
  if (days) return `${days} 天 ${hours} 小时`;
  if (hours) return `${hours} 小时 ${minutes} 分钟`;
  return `${minutes} 分钟 ${Math.floor(seconds % 60)} 秒`;
}
function translation(mapping, key) { return Object.hasOwn(mapping, key) ? mapping[key] : value(key); }
function place(record) {
  return [record.countryCode && translation(countries, record.countryCode), record.region, record.city].filter(Boolean).join(' · ') || UNKNOWN;
}
function badge(text, tone = '') { return node('span', { class: `badge ${tone}` }, text); }
function severity(level) { return badge(value(level), { P0: 'bad', P1: 'warn', P2: '' }[level] ?? ''); }
function bool(value, yes = '已启用', no = '未启用') { return value == null ? badge(UNKNOWN) : badge(value ? yes : no, value ? 'good' : ''); }
function flag(value, yes = '已配置', no = '未配置') { return value == null ? badge(UNKNOWN) : badge(value ? yes : no, value ? 'good' : 'warn'); }
function editable() { return ['owner', 'admin'].includes(session?.user.role); }
function owner() { return session?.user.role === 'owner'; }
function empty(text = '暂无记录。') { return node('p', { class: 'empty' }, text); }
function button(text, handler, variant = '', extra = {}) {
  const control = node('button', { type: 'button', class: `button ${variant}`, ...extra }, text);
  if (handler) control.addEventListener('click', handler);
  return control;
}

function report(text = '', error = false) {
  notice.hidden = !text;
  notice.textContent = text;
  notice.classList.toggle('error', error);
}

function redirectLogin() {
  window.location.replace('/ops/login');
}

async function api(path, options = {}, retry = true) {
  try {
    return await request(path, { ...options, session });
  } catch (error) {
    const credentialRejected = ['AUTH_FAILED', 'STEP_UP_FAILED'].includes(error.code);
    if ((error.status === 401 && !credentialRejected) || (error.status === 428 && error.code === 'MFA_REQUIRED')) redirectLogin();
    if (retry && error.status === 428 && error.code === 'STEP_UP_REQUIRED') {
      stepUpPending ??= stepUp().finally(() => { stepUpPending = undefined; });
      if (await stepUpPending) return api(path, options, false);
      return undefined;
    }
    throw error;
  }
}

function perform(task) {
  return async event => {
    const control = event.currentTarget;
    control.disabled = true;
    report();
    try {
      await task();
    } catch (error) {
      report(messageFor(error), true);
    } finally {
      control.disabled = false;
    }
  };
}

function setActions(version, ...controls) {
  if (version === renderVersion) actions.replaceChildren(...controls);
}

function pane(title, body, controls = []) {
  const section = node('section', { class: 'pane' });
  if (title) {
    const header = node('header', { class: 'section-head' }, node('h2', {}, title));
    if (controls.length) header.append(node('div', { class: 'actions' }, ...controls));
    section.append(header);
  }
  section.append(body);
  return section;
}

function table(title, items, columns, blank = '暂无记录。') {
  if (!items.length) return empty(blank);
  const labels = columns.map(([label]) => node('th', { scope: 'col' }, label));
  const rows = items.map(item => node('tr', {}, ...columns.map(([, format, className]) => node('td', { class: className }, format(item)))));
  const head = node('thead', {}, node('tr', {}, ...labels));
  const body = node('tbody', {}, ...rows);
  const accessibleTitle = node('caption', { class: 'sr-only' }, title);
  return node('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': title }, node('table', {}, accessibleTitle, head, body));
}

function facts(entries) {
  const list = node('dl', { class: 'facts' });
  for (const [label, data] of entries) list.append(node('dt', {}, label), node('dd', {}, data instanceof Node ? data : value(data)));
  return list;
}

function checks(items) {
  if (!items.length) return empty('暂无检查结果。');
  const statuses = { ok: ['正常', 'good'], warning: ['需关注', 'warn'], blocked: ['已阻止', 'bad'] };
  return node('ul', { class: 'checklist' }, ...items.map(item => {
    const [label, tone] = statuses[item.status] ?? [UNKNOWN, ''];
    return node('li', {}, node('strong', {}, value(item.label)), badge(label, tone), item.detail ? node('p', {}, item.detail) : null);
  }));
}

function input(label, name, attributes = {}, initial = '', choices = null) {
  const { type, class: labelClass, ...rest } = attributes;
  let control;
  if (choices) {
    control = node('select', { name, ...rest }, ...choices.map(([key, text]) => node('option', { value: key }, text)));
  } else if (type === 'textarea') {
    control = node('textarea', { name, ...rest });
  } else {
    control = node('input', { type: type ?? 'text', name, ...rest });
  }
  if (type === 'checkbox') control.checked = Boolean(initial);
  else control.value = initial ?? '';
  return { control, label: node('label', { class: `${type === 'checkbox' ? 'check' : 'field'} ${labelClass ?? ''}` }, type === 'checkbox' ? control : label, type === 'checkbox' ? label : control) };
}

function openDialog(title, body, initialFocus) {
  dialogTitle.textContent = title;
  dialogContent.replaceChildren(body);
  dialog.showModal();
  initialFocus?.focus();
  return new Promise(resolve => dialog.addEventListener('close', () => {
    dialogTitle.textContent = '';
    dialogContent.replaceChildren();
    resolve();
  }, { once: true }));
}

async function ask(title, fields, { text, confirm = '确认', submit } = {}) {
  const cancel = button('取消', () => dialog.close(), 'quiet');
  const confirmButton = button(confirm, null, 'primary', { type: 'submit' });
  const errorView = node('p', { class: 'notice error', role: 'alert', hidden: true });
  const form = node('form', { class: 'dialog-form' }, text ? node('p', {}, text) : null,
    ...fields.map(field => field.label), errorView, node('div', { class: 'dialog-actions' }, cancel, confirmButton));
  let result;
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (confirmButton.disabled) return;
    errorView.hidden = true;
    const values = Object.fromEntries(fields.map(({ control }) => [control.name, control.type === 'checkbox' ? control.checked : control.value]));
    if (!submit) {
      result = values;
      dialog.close();
      return;
    }
    confirmButton.disabled = true;
    cancel.disabled = true;
    try {
      result = await submit(values);
      if (dialog.open) dialog.close();
    } catch (error) {
      errorView.textContent = messageFor(error);
      errorView.hidden = false;
    } finally {
      confirmButton.disabled = false;
      cancel.disabled = false;
    }
  });
  form.addEventListener('keydown', event => {
    if (event.key === 'Escape' && confirmButton.disabled) event.preventDefault();
  });
  await openDialog(title, form, fields[0]?.control ?? cancel);
  return result;
}

async function showDetail(title, body, choices = []) {
  let selected;
  const close = button('关闭', () => dialog.close(), 'quiet');
  const controls = choices.map(([label, key]) => button(label, () => {
    selected = key;
    dialog.close();
  }));
  await openDialog(title, node('div', { class: 'dialog-detail' }, body, node('div', { class: 'dialog-actions' }, ...controls, close)), close);
  return selected;
}

async function stepUp() {
  const password = input('当前密码', 'password', { type: 'password', autocomplete: 'current-password', required: true });
  const otp = input(session.user.mfaEnabled ? '动态验证码或恢复码' : '动态验证码或恢复码（如已绑定）', 'otp', { autocomplete: 'one-time-code', spellcheck: 'false', required: session.user.mfaEnabled });
  const result = await ask('二次认证', [password, otp], {
    confirm: '验证',
    submit: async ({ password, otp }) => {
      const data = { password, ...(otp.trim() ? { otp: otp.trim() } : {}) };
      const authenticated = await api('/step-up', { method: 'POST', data }, false);
      session.stepUpUntil = authenticated.stepUpUntil;
      return true;
    }
  });
  return result === true;
}

function filters(query, fields, label = '筛选') {
  const submit = button(label, null, '', { type: 'submit' });
  const reset = button('清除', () => {
    for (const { control } of fields) delete query[control.name];
    query.page = 1;
    void renderPage();
  }, 'quiet');
  const form = node('form', { class: 'filters', 'aria-label': `${heading.textContent}筛选` }, ...fields.map(field => field.label), node('div', { class: 'actions' }, submit, reset));
  form.addEventListener('submit', event => {
    event.preventDefault();
    for (const { control } of fields) {
      const selection = control.value.trim();
      if (selection) query[control.name] = selection;
      else delete query[control.name];
    }
    query.page = 1;
    void renderPage();
  });
  return form;
}

function paged(title, data, query, columns, form) {
  const page = data.page;
  const pages = Math.max(1, Math.ceil(data.total / data.limit));
  const previous = button('上一页', () => { query.page = page - 1; void renderPage(); }, 'small quiet', { disabled: page <= 1 });
  const next = button('下一页', () => { query.page = page + 1; void renderPage(); }, 'small quiet', { disabled: page >= pages });
  const paging = node('div', { class: 'pagination' }, `共 ${number(data.total)} 条 · 第 ${number(page)} / ${number(pages)} 页`, node('div', { class: 'actions' }, previous, next));
  return pane(null, node('div', {}, form, table(title, data.items, columns), paging));
}

function params(query) {
  const result = new URLSearchParams({ ...query, limit: 20 });
  for (const key of ['from', 'to']) {
    if (query[key]) result.set(key, new Date(query[key]).toISOString());
  }
  return result.toString();
}

function reasonField(name = 'reason', required = true, minlength = 3) {
  return input(name === 'note' ? '处理备注' : '原因', name, { type: 'textarea', required, minlength });
}

async function mutate(path, data, success, method = 'POST') {
  const result = await api(path, { method, data });
  if (result === undefined) return;
  await renderPage();
  report(success);
}

async function download(path, filename) {
  const response = await api(path, { file: true });
  if (!response) return;
  const url = URL.createObjectURL(await response.blob());
  const anchor = node('a', { href: url, download: filename, hidden: true });
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function metric(label, data) { return node('div', { class: 'metric' }, node('span', {}, label), node('strong', {}, data)); }

function chart(traffic) {
  const data = [...traffic].filter(item => item.hour && !Number.isNaN(new Date(item.hour).getTime())).sort((a, b) => new Date(a.hour) - new Date(b.hour));
  if (!data.length) return empty('暂无流量记录。');
  const series = [['requests', '请求'], ['blocked', '拦截'], ['errors', '错误']];
  const ceiling = Math.max(1, ...data.flatMap(point => series.map(([key]) => point[key] ?? 0)));
  const x = index => 52 + index * 567 / Math.max(1, data.length - 1);
  const y = count => 184 - count * 155 / ceiling;
  const plot = svgNode('svg', { viewBox: '0 0 650 219', role: 'img', 'aria-label': '按小时汇总的请求、拦截和错误。下方提供数据表。' });
  for (const level of [0, .5, 1]) {
    const position = y(ceiling * level);
    plot.append(svgNode('line', { x1: 52, x2: 619, y1: position, y2: position, class: 'grid' }));
    const label = svgNode('text', { x: 43, y: position + 4, class: 'axis-label', 'text-anchor': 'end' });
    label.textContent = decimal(ceiling * level);
    plot.append(label);
  }
  const indices = [...new Set([0, Math.floor((data.length - 1) / 2), data.length - 1])];
  for (const index of indices) {
    const label = svgNode('text', { x: x(index), y: 207, class: 'axis-label', 'text-anchor': 'middle' });
    label.textContent = time(data[index].hour, timeOnly);
    plot.append(label);
  }
  const legend = node('div', { class: 'chart-key' });
  for (const [key, label] of series) {
    const points = data.map((point, index) => [x(index), y(point[key] ?? 0)]);
    if (points.length === 1) plot.append(svgNode('circle', { cx: points[0][0], cy: points[0][1], r: 3, class: `series-${key}` }));
    else plot.append(svgNode('polyline', { points: points.map(point => point.join(',')).join(' '), class: `line series-${key}` }));
    legend.append(node('span', { class: `series-${key}` }, label));
  }
  const detail = node('details', { class: 'chart-data' }, node('summary', {}, '查看每小时数据'), table('每小时流量', data, [
    ['时间', item => time(item.hour)], ...series.map(([key, label]) => [label, item => number(item[key])])
  ]));
  return node('div', {}, node('div', { class: 'chart' }, plot, legend), detail);
}

function systemFacts(system) {
  if (!system) return empty('暂无系统采样。');
  return facts([
    ['主机', system.hostname], ['系统', system.platform], ['CPU 核心数', number(system.cpus)], ['CPU 使用率', decimal(system.cpuPercent, '%')],
    ['内存总量 / 可用', `${bytes(system.totalMemoryBytes)} / ${bytes(system.freeMemoryBytes)}`], ['进程内存', bytes(system.processMemoryBytes)],
    ['磁盘总量 / 可用', `${bytes(system.storage?.total)} / ${bytes(system.storage?.free)}`], ['数据库', bytes(system.dbBytes)],
    ['进程运行时间', duration(system.processUptimeSeconds)], ['Node.js', system.nodeVersion]
  ]);
}

function alertSummary(stats) {
  return ['P0', 'P1', 'P2'].map(level => node('span', { class: 'severity-count' }, severity(level), number(stats?.[level])));
}

async function overview(version) {
  setActions(version, button('刷新', perform(() => renderPage())));
  const data = await api('/overview');
  const site = data.site;
  const metrics = node('section', { class: 'metrics', 'aria-label': '24 小时站点指标' },
    metric('请求量', number(site.requests)), metric('已拦截', number(site.blockedRequests)),
    metric('独立访客', number(site.uniqueVisitors)), metric('下载点击', number(site.downloadClicks)),
    metric('错误率', decimal(Number.isFinite(site.errorRate) ? site.errorRate * 100 : null, '%')),
    metric('平均耗时', decimal(site.averageLatencyMs, ' ms')));
  const recent = table('最近告警', data.recentAlerts, [
    ['级别', item => severity(item.severity)], ['告警', item => value(item.title), 'break'], ['状态', item => translation(alertStatuses, item.status)],
    ['时间', item => time(item.lastAt ?? item.at), 'time']
  ], '暂无告警。');
  const eventColumns = [
    ['时间', item => time(item.at), 'time'], ['请求', item => `${value(item.method)} ${value(item.path)}`, 'break'],
    ['状态', item => statusCode(item.status)]
  ];
  if (data.recentEvents.some(item => item.action)) eventColumns.push(['操作', item => item.action || '—']);
  const events = table('最近事件', data.recentEvents, eventColumns);
  return [metrics,
    node('div', { class: 'twocol' }, pane(`${number(data.windowHours)} 小时流量`, chart(data.traffic)), pane('最近告警', recent, alertSummary(data.alerts))),
    pane('最近事件', events),
    node('div', { class: 'twocol' }, pane('系统状态', systemFacts(data.system)), pane('服务检查', checks(data.readiness)))];
}

function statusCode(code) {
  return badge(value(code), code >= 500 ? 'bad' : code >= 400 ? 'warn' : code >= 200 && code < 300 ? 'good' : '');
}

const logQuery = { page: 1 };
const visitorQuery = { page: 1 };
const alertQuery = { page: 1 };
const banQuery = { page: 1 };

async function logs(version) {
  if (owner()) setActions(version, button('导出 JSONL', perform(() => download('/logs/export', 'remielle-ops-logs.jsonl'))));
  const data = await api(`/logs?${params(logQuery)}`);
  const form = filters(logQuery, [
    input('搜索', 'search', { class: 'wide', placeholder: '路径、请求编号或操作' }, logQuery.search),
    input('状态码', 'status', { type: 'number', min: 100, max: 599, placeholder: '例如 403' }, logQuery.status),
    input('地区', 'country', {}, logQuery.country ?? '', [['', '全部'], ...Object.entries(countries)]),
    input('范围', 'scope', {}, logQuery.scope ?? '', [['', '全部'], ...Object.entries(logScopes)]),
    input('开始时间', 'from', { type: 'datetime-local' }, logQuery.from),
    input('结束时间', 'to', { type: 'datetime-local' }, logQuery.to)
  ]);
  return [paged('访问日志', data, logQuery, [
    ['时间', item => time(item.at), 'time'],
    ['请求', item => node('div', { class: 'stack' }, `${value(item.method)} ${value(item.path)}`, node('small', {}, value(item.requestId))), 'break'],
    ['状态', item => statusCode(item.status)], ['耗时', item => decimal(item.durationMs, ' ms')],
    ['来源', item => node('div', { class: 'stack' }, value(item.ip), node('small', {}, place(item)))],
    ['范围', item => translation(logScopes, item.scope)], ['操作', item => value(item.action)],
    ['详情', item => button('查看', perform(() => logDetail(item.id)), 'small quiet', { 'aria-label': `查看日志 ${item.requestId ?? item.id}` })]
  ], form)];
}

async function logDetail(id) {
  const resource = `/logs/${encodeURIComponent(id)}`;
  const item = await api(resource);
  let detail = item.detail;
  if (typeof detail === 'object' && detail !== null) detail = node('pre', {}, JSON.stringify(detail, null, 2));
  const listing = facts([
    ['时间', time(item.at)], ['请求编号', item.requestId], ['方法与路径', `${value(item.method)} ${value(item.path)}`], ['状态码', statusCode(item.status)],
    ['耗时', decimal(item.durationMs, ' ms')], ['接收 / 发送', `${bytes(item.bytesIn)} / ${bytes(item.bytesOut)}`], ['操作人', item.actorLabel ?? item.actorId],
    ['访客编号', item.visitorId], ['脱敏 IP', item.ip], ['地区', place(item)], ['网络类型', translation(networks, item.networkType)],
    ['ASN', item.asn], ['网络名称', item.networkName], ['操作', item.action], ['范围', translation(logScopes, item.scope)], ['规则', item.rule], ['级别', item.severity], ['详情', detail]
  ]);
  const choice = await showDetail('日志详情', listing, editable() ? [['查看原始 IP', 'reveal'], ['封禁来源', 'ban']] : []);
  if (choice === 'reveal') {
    const details = await ask('查看原始 IP', [reasonField()], { text: '填写查看原因，操作将写入审计记录。', confirm: '继续' });
    if (!details) return;
    const result = await api(`${resource}/reveal`, { method: 'POST', data: { reason: details.reason.trim() } });
    if (result) await showDetail('原始 IP', node('code', { class: 'secret', tabindex: '0' }, value(result.ip)));
  }
  if (choice === 'ban') await createBan(id);
}

async function visitors() {
  const data = await api(`/visitors?${params(visitorQuery)}`);
  return [paged('访客', data, visitorQuery, [
    ['访客编号', item => value(item.id), 'mono'], ['首次访问', item => time(item.firstSeen), 'time'], ['最近访问', item => time(item.lastSeen), 'time'],
    ['请求', item => number(item.requests)], ['拦截', item => number(item.blocked)], ['脱敏 IP', item => value(item.ip), 'mono'],
    ['地区', place], ['网络类型', item => translation(networks, item.networkType)]
  ])];
}

async function handleAlert(item, action) {
  const resolving = action === 'resolve';
  const title = resolving ? '解决告警' : '确认告警';
  const values = await ask(title, [reasonField('note', resolving, resolving ? 3 : 0)], { text: value(item.title), confirm: resolving ? '标记为已解决' : '确认告警' });
  if (!values) return;
  const note = values.note.trim();
  await mutate(`/alerts/${encodeURIComponent(item.id)}/${action}`, note || resolving ? { note } : {}, resolving ? '告警已解决。' : '告警已确认。');
}

async function alerts() {
  const data = await api(`/alerts?${params(alertQuery)}`);
  const form = filters(alertQuery, [
    input('级别', 'severity', {}, alertQuery.severity ?? '', [['', '全部'], ['P0', 'P0'], ['P1', 'P1'], ['P2', 'P2']]),
    input('状态', 'status', {}, alertQuery.status ?? '', [['', '全部'], ...Object.entries(alertStatuses)])
  ]);
  const columns = [
    ['级别', item => severity(item.severity)], ['告警', item => node('div', { class: 'stack' }, value(item.title), node('small', {}, value(item.rule))), 'break'],
    ['状态', item => badge(translation(alertStatuses, item.status), item.status === 'resolved' ? 'good' : item.status === 'open' ? 'warn' : '')],
    ['首次出现', item => time(item.at), 'time'], ['最近出现', item => time(item.lastAt), 'time'], ['次数', item => number(item.occurrences)],
    ['脱敏来源', item => value(item.sourceIpMasked), 'mono'], ['备注', item => item.note || '—', 'break'],
    ['操作', item => node('div', { class: 'actions' },
      item.logId ? button('查看日志', perform(() => logDetail(item.logId)), 'small quiet') : null,
      editable() && item.status === 'open' ? button('确认', perform(() => handleAlert(item, 'ack')), 'small') : null,
      editable() && item.status !== 'resolved' ? button('解决', perform(() => handleAlert(item, 'resolve')), 'small') : null)]
  ];
  return [paged('告警', data, alertQuery, columns, form)];
}

async function createBan(sourceLogId = null) {
  const fields = [];
  const durations = [['15', '15 分钟'], ['60', '1 小时'], ['1440', '24 小时'], ['10080', '7 天']];
  if (owner()) durations.push(['0', '永久']);
  if (!sourceLogId) fields.push(input('IP 地址或 CIDR', 'cidr', { placeholder: '例如 192.0.2.0/24', required: true, spellcheck: 'false' }));
  fields.push(input('封禁时长', 'durationMinutes', {}, '60', durations), reasonField());
  const values = await ask(sourceLogId ? '封禁日志来源' : '添加 IP 封禁', fields, { confirm: '添加封禁' });
  if (!values) return;
  const target = sourceLogId ? { sourceLogId } : { cidr: values.cidr.trim() };
  await mutate('/ip-bans', { ...target, durationMinutes: Number(values.durationMinutes), reason: values.reason.trim() }, 'IP 已封禁。');
}

async function removeBan(item) {
  const data = await ask('解除 IP 封禁', [reasonField()], { text: value(item.cidr), confirm: '解除封禁' });
  if (data) await mutate(`/ip-bans/${encodeURIComponent(item.id)}`, { reason: data.reason.trim() }, '已解除封禁。', 'DELETE');
}

async function revealBan(item) {
  const data = await ask('查看封禁范围', [reasonField()], { text: '填写查看原因，操作将写入审计记录。', confirm: '继续' });
  if (!data) return;
  const result = await api(`/ip-bans/${encodeURIComponent(item.id)}/reveal`, { method: 'POST', data: { reason: data.reason.trim() } });
  if (result) await showDetail('封禁范围', node('code', { class: 'secret', tabindex: '0' }, value(result.cidr)));
}

async function bans(version) {
  if (editable()) setActions(version, button('添加封禁', perform(() => createBan()), 'primary'));
  const data = await api(`/ip-bans?${params(banQuery)}`);
  const columns = [
    ['脱敏 IP / CIDR', item => value(item.cidr), 'mono'], ['原因', item => value(item.reason), 'break'], ['创建时间', item => time(item.createdAt), 'time'],
    ['到期时间', item => item.expiresAt === null ? '永久' : time(item.expiresAt), 'time'], ['来源', item => value(item.source)], ['创建者', item => value(item.createdBy)]
  ];
  if (editable()) columns.push(['操作', item => node('div', { class: 'actions' },
    button('查看范围', perform(() => revealBan(item)), 'small quiet'), button('解除', perform(() => removeBan(item)), 'small danger'))]);
  return [paged('IP 封禁', data, banQuery, columns)];
}

async function changePassword() {
  const current = input('当前密码', 'currentPassword', { type: 'password', autocomplete: 'current-password', required: true });
  const next = input('新密码（至少 14 个字符）', 'newPassword', { type: 'password', autocomplete: 'new-password', minlength: '14', maxlength: '256', required: true });
  const repeat = input('确认新密码', 'confirmation', { type: 'password', autocomplete: 'new-password', required: true });
  const otp = input(session.user.mfaEnabled ? '动态验证码或恢复码' : '动态验证码或恢复码（如已绑定）', 'otp', { autocomplete: 'one-time-code', spellcheck: 'false', required: session.user.mfaEnabled });
  function updateValidity() { repeat.control.setCustomValidity(repeat.control.value === next.control.value ? '' : '两次输入的密码不一致。'); }
  next.control.addEventListener('input', updateValidity);
  repeat.control.addEventListener('input', updateValidity);
  const values = await ask('更改密码', [current, next, repeat, otp], { text: '更改密码将撤销此账户的所有会话。', confirm: '更改密码' });
  if (!values) return;
  const { currentPassword, newPassword } = values;
  const result = await api('/password', { method: 'POST', data: { currentPassword, newPassword, ...(values.otp.trim() ? { otp: values.otp.trim() } : {}) } });
  if (result?.reauthenticate) redirectLogin();
}

async function revokeSession(item) {
  const answer = await ask('撤销会话', [], { text: item.isCurrent ? '撤销当前会话会退出后台。' : `撤销 ${value(item.username)} 的会话？`, confirm: '撤销会话' });
  if (!answer) return;
  const result = await api(`/sessions/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
  if (result === undefined) return;
  if (item.isCurrent) redirectLogin();
  else {
    await renderPage();
    report('会话已撤销。');
  }
}

async function revokeOthers() {
  const data = await ask('撤销其他会话', [], { text: '当前账户的其他登录会话将立即失效。', confirm: '撤销其他会话' });
  if (data) await mutate('/sessions/revoke-others', {}, '其他会话已撤销。');
}

async function sessions(version) {
  setActions(version, button('更改密码', perform(changePassword)), button('撤销其他会话', perform(revokeOthers), 'danger'));
  const data = await api('/sessions');
  return [pane(null, table('会话', data.items, [
    ['账户', item => node('div', { class: 'actions' }, value(item.username), item.isCurrent ? badge('当前会话', 'good') : null)],
    ['脱敏 IP', item => value(item.ip), 'mono'], ['创建时间', item => time(item.createdAt), 'time'], ['最近活动', item => time(item.lastSeen), 'time'],
    ['到期时间', item => time(item.expiresAt), 'time'], ['客户端', item => value(item.userAgent), 'break'],
    ['操作', item => button('撤销', perform(() => revokeSession(item)), 'small danger')]
  ]))];
}

async function createAccount() {
  const data = await ask('创建账户', [
    input('用户名', 'username', { required: true, autocomplete: 'off' }),
    input('初始密码（至少 14 个字符）', 'password', { type: 'password', autocomplete: 'new-password', minlength: '14', maxlength: '256', required: true }),
    input('角色', 'role', {}, 'auditor', Object.entries(roles))
  ], { confirm: '创建账户' });
  if (data) await mutate('/accounts', { ...data, username: data.username.trim() }, '账户已创建。');
}

async function editAccount(item) {
  const enable = input('启用账户', 'enabled', { type: 'checkbox', disabled: item.id === session.user.id }, item.enabled);
  const data = await ask('编辑账户', [input('角色', 'role', {}, item.role, Object.entries(roles)), enable], { text: value(item.username), confirm: '保存' });
  if (!data) return;
  const patch = {};
  if (data.role !== item.role) patch.role = data.role;
  if (data.enabled !== item.enabled && item.id !== session.user.id) patch.enabled = data.enabled;
  if (!Object.keys(patch).length) return;
  const result = await api(`/accounts/${encodeURIComponent(item.id)}`, { method: 'PATCH', data: patch });
  if (result === undefined) return;
  if (item.id === session.user.id) {
    session = await api('/session');
    renderIdentity();
    renderNav();
  }
  await renderPage();
  report('账户已更新。');
}

async function accounts(version) {
  setActions(version, button('创建账户', perform(createAccount), 'primary'));
  const data = await api('/accounts');
  return [pane(null, table('账户', data.items, [
    ['用户名', item => value(item.username), 'break'], ['角色', item => translation(roles, item.role)], ['账户状态', item => bool(item.enabled)],
    ['多因素认证', item => bool(item.mfaEnabled, '已绑定', '待绑定')], ['创建时间', item => time(item.createdAt), 'time'],
    ['最近登录', item => time(item.lastLoginAt), 'time'], ['操作', item => button('编辑', perform(() => editAccount(item)), 'small')]
  ]))];
}

const scopes = { 'metrics:read': '读取指标', 'alerts:read': '读取告警', 'events:write': '写入集成事件' };

async function createKey() {
  const scopeFields = Object.entries(scopes).map(([key, label]) => input(label, key, { type: 'checkbox' }));
  function validateScopes() {
    scopeFields[0].control.setCustomValidity(scopeFields.some(({ control }) => control.checked) ? '' : '请至少选择一个权限。');
  }
  scopeFields.forEach(({ control }) => control.addEventListener('change', validateScopes));
  validateScopes();
  const data = await ask('创建 API 密钥', [
    input('名称', 'name', { required: true }),
    input('有效天数', 'expiresDays', { type: 'number', min: '1', required: true }, '30'),
    input('允许的 IP 或 CIDR（逗号或换行分隔）', 'cidrs', { type: 'textarea', spellcheck: 'false' }),
    ...scopeFields
  ], { confirm: '创建密钥' });
  if (!data) return;
  const result = await api('/keys', { method: 'POST', data: {
    name: data.name.trim(), scopes: Object.keys(scopes).filter(key => data[key]), expiresDays: Number(data.expiresDays), cidrs: data.cidrs.split(/[,，\s]+/).filter(Boolean)
  } });
  if (!result) return;
  const secret = node('div', {}, node('p', {}, '请保存密钥。关闭此窗口后无法再次查看。'), node('code', { class: 'secret', tabindex: '0' }, value(result.token)));
  await showDetail('保存 API 密钥', secret);
  await renderPage();
  report('API 密钥已创建。');
}

async function removeKey(item) {
  const data = await ask('撤销 API 密钥', [], { text: `撤销后，使用 ${value(item.name)} 的集成将无法继续访问。`, confirm: '撤销密钥' });
  if (data) await mutate(`/keys/${encodeURIComponent(item.id)}`, {}, 'API 密钥已撤销。', 'DELETE');
}

async function keys(version) {
  setActions(version, button('创建密钥', perform(createKey), 'primary'));
  const data = await api('/keys');
  return [pane(null, table('API 密钥', data.items, [
    ['名称', item => value(item.name), 'break'], ['前缀', item => value(item.prefix), 'mono'], ['权限', item => item.scopes.map(key => translation(scopes, key)).join('、'), 'break'],
    ['IP 范围', item => item.cidrs?.join('、') || '不限', 'break'], ['创建时间', item => time(item.createdAt), 'time'],
    ['到期时间', item => time(item.expiresAt), 'time'], ['最近使用', item => time(item.lastUsedAt), 'time'],
    ['操作', item => button('撤销', perform(() => removeKey(item)), 'small danger')]
  ]))];
}

const policyLabels = {
  requestLimitPerMinute: '每分钟请求上限', loginFailureLimit: '登录失败阈值', banMinutes: '自动封禁时长（分钟）',
  retentionDays: '记录保留期限（天）', blockHosting: '拦截托管机房网络', blockProxy: '拦截代理网络'
};

function securityPolicy(policy) {
  if (!owner()) return facts(Object.entries(policyLabels).map(([key, label]) => [label, typeof policy[key] === 'boolean' ? bool(policy[key]) : number(policy[key])]));
  const fields = Object.entries(policyLabels).map(([key, label]) => input(label, key,
    typeof policy[key] === 'boolean' ? { type: 'checkbox' } : { type: 'number', min: 1, required: true }, policy[key]));
  const save = button('保存策略', null, 'primary', { type: 'submit' });
  const form = node('form', { class: 'policy' }, ...fields.map(field => field.label), node('div', { class: 'actions' }, save));
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (save.disabled) return;
    const data = {};
    for (const { control } of fields) {
      const changed = control.type === 'checkbox' ? control.checked : control.valueAsNumber;
      if (changed !== policy[control.name]) data[control.name] = changed;
    }
    if (!Object.keys(data).length) return;
    save.disabled = true;
    report();
    try {
      await mutate('/security', data, '安全策略已保存。', 'PATCH');
    } catch (error) {
      report(messageFor(error), true);
    } finally {
      save.disabled = false;
    }
  });
  return form;
}

async function security() {
  const data = await api('/security');
  const firewall = data.firewall;
  const geo = data.geo;
  const general = facts([
    ['运行模式', translation(environments, data.mode)], ['允许地区', data.allowedRegions?.map(region => translation(countries, region)).join('、')],
    ['图片验证码', data.captcha?.provider === 'local' ? '本地一次性验证码' : value(data.captcha?.provider)],
    ['验证码状态', flag(data.captcha?.configured)], ['多因素认证', bool(data.mfaRequired, '必需', '可选')],
    ['HTTPS', bool(data.httpsRequired, '必需', '可选')], ['可信代理数', number(data.trustedProxyCount)],
    ['应用防护', bool(firewall?.application)], ['边缘防火墙', firewall?.edge === 'external-not-managed' ? '由部署环境管理' : value(firewall?.edge)]
  ]);
  const geography = facts([
    ['定位来源', geo?.provider], ['配置状态', flag(geo?.configured)], ['网络分类', typeof geo?.networkClassification === 'boolean' ? bool(geo.networkClassification) : value(geo?.networkClassification)],
    ['缓存条目', number(geo?.cacheEntries)], ['最近成功', time(geo?.lastSuccessAt)], ['最近错误', time(geo?.lastErrorAt)]
  ]);
  return [node('div', { class: 'twocol' }, pane('安全状态', general), pane('地区与网络识别', geography)), pane('应用策略', securityPolicy(data.policy)), pane('服务检查', checks(data.checks))];
}

function integrityFacts(state) {
  return pane('审计链状态', facts([
    ['校验结果', state?.lastCheckedAt ? flag(state.ok, '校验通过', '校验失败') : badge('待校验')],
    ['最近校验', time(state?.lastCheckedAt)], ['已校验记录', number(state?.verifiedRecords)]
  ]));
}

async function integrity(version) {
  if (owner()) setActions(version, button('运行校验', perform(async () => {
    const result = await api('/integrity/check', { method: 'POST' });
    if (!result || version !== renderVersion) return;
    content.replaceChildren(integrityFacts(result));
    report(result.ok ? '审计链校验通过。' : '审计链校验发现异常。', !result.ok);
  }), 'primary'));
  const data = await api('/overview');
  return [integrityFacts(data.integrity)];
}

async function backups(version) {
  const statuses = { ready: '可下载', completed: '已完成', success: '已完成', failed: '失败', pending: '等待中' };
  setActions(version, button('创建加密备份', perform(() => mutate('/backups', {}, '加密备份已创建。')), 'primary'));
  const data = await api('/backups');
  return [pane(null, table('加密备份', data.items, [
    ['编号', item => value(item.id), 'mono break'], ['创建时间', item => time(item.createdAt), 'time'], ['大小', item => bytes(item.bytes)],
    ['SHA-256', item => value(item.sha256), 'mono break'], ['状态', item => translation(statuses, item.status)],
    ['操作', item => ['failed', 'pending'].includes(item.status) ? null : button('下载', perform(() => download(`/backups/${encodeURIComponent(item.id)}/download`, `remielle-backup-${item.id}.enc`)), 'small')]
  ]))];
}

const pages = {
  overview: { label: '概览', icon: 'overview', render: overview },
  logs: { label: '访问日志', icon: 'list', render: logs },
  visitors: { label: '访客', icon: 'users', render: visitors },
  alerts: { label: '告警', icon: 'alert', render: alerts },
  bans: { label: 'IP 封禁', icon: 'block', render: bans },
  accounts: { label: '账户', icon: 'users', render: accounts, ownerOnly: true },
  sessions: { label: '会话', icon: 'session', render: sessions },
  keys: { label: 'API 密钥', icon: 'key', render: keys, ownerOnly: true },
  security: { label: '安全策略', icon: 'shield', render: security },
  integrity: { label: '审计校验', icon: 'audit', render: integrity },
  backups: { label: '加密备份', icon: 'backup', render: backups, ownerOnly: true }
};

function renderIdentity() {
  const environment = document.querySelector('#environment');
  environment.textContent = translation(environments, session.environment);
  environment.hidden = false;
  document.querySelector('#username').textContent = value(session.user.username);
  document.querySelector('#role').textContent = translation(roles, session.user.role);
  document.querySelector('#identity').hidden = false;
}

function renderNav() {
  nav.replaceChildren(...Object.entries(pages).filter(([, item]) => !item.ownerOnly || owner())
    .map(([key, item]) => node('a', { href: `#${key}`, class: 'nav-link' }, icon(item.icon), item.label)));
}

async function renderPage({ focus = false } = {}) {
  const version = ++renderVersion;
  const requested = window.location.hash.slice(1);
  const available = Object.hasOwn(pages, requested) && (!pages[requested].ownerOnly || owner());
  const key = available ? requested : 'overview';
  if (!available && requested) window.history.replaceState(null, '', '/ops/');
  const selected = pages[key];
  const focusHeading = focus && activePage !== key;
  activePage = key;
  for (const link of nav.querySelectorAll('a')) {
    if (link.hash === `#${key}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.title = `${selected.label} · 运维后台 · RemielleAssistant`;
  heading.textContent = selected.label;
  if (focusHeading) heading.focus();
  actions.replaceChildren();
  report(requested && !available && Object.hasOwn(pages, requested) ? '当前角色无法访问该页面。' : '');
  content.replaceChildren(empty('正在加载…'));
  content.setAttribute('aria-busy', 'true');
  try {
    const sections = await selected.render(version);
    if (version === renderVersion) content.replaceChildren(...sections);
  } catch (error) {
    if (version !== renderVersion) return;
    report(messageFor(error), true);
    content.replaceChildren();
    setActions(version, button('重试', perform(() => renderPage())));
  } finally {
    if (version === renderVersion) content.setAttribute('aria-busy', 'false');
  }
}

async function start() {
  try {
    session = await api('/session');
    if (session.mfaEnrollmentRequired) {
      redirectLogin();
      return;
    }
    if (!Object.hasOwn(roles, session.user.role)) {
      report('当前账户没有运维后台访问权限。', true);
      content.replaceChildren();
      content.setAttribute('aria-busy', 'false');
      return;
    }
    renderIdentity();
    renderNav();
    window.addEventListener('hashchange', () => void renderPage({ focus: true }));
    logout.addEventListener('click', perform(async () => {
      const result = await api('/auth/logout', { method: 'POST' });
      if (result !== undefined) redirectLogin();
    }));
    await renderPage();
  } catch (error) {
    report(messageFor(error), true);
    content.replaceChildren();
    content.setAttribute('aria-busy', 'false');
    actions.replaceChildren(button('重试', perform(start)));
  }
}

document.querySelector('.skip').addEventListener('click', event => {
  event.preventDefault();
  document.querySelector('#workspace').focus();
});
void start();
