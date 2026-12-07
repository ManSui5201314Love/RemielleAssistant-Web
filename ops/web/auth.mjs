export class OpsError extends Error {
  constructor(status, error = {}) {
    super(typeof error.message === 'string' ? error.message : '请求失败，请稍后重试。');
    this.status = status;
    this.code = error.code;
    this.requestId = error.requestId;
  }
}

export async function request(path, { method = 'GET', data = {}, session, file = false } = {}) {
  const headers = { Accept: file ? '*/*' : 'application/json' };
  const options = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (method !== 'GET') {
    headers['Content-Type'] = 'application/json';
    headers['X-Requested-With'] = 'RemielleOps';
    if (session?.csrfToken) headers['X-CSRF-Token'] = session.csrfToken;
    options.body = JSON.stringify(data);
  }

  const response = await fetch(`/api/ops${path}`, options);
  if (file && response.ok) return response;
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload?.ok) throw new OpsError(response.status, payload?.error);
  return payload.data;
}

export function messageFor(error) {
  if (!(error instanceof OpsError)) return '无法完成请求，请重试。';
  if (error.status === 403 && error.code === 'FORBIDDEN') return '当前账户或访问环境没有权限执行此操作。';
  if (error.status === 429) return '请求过于频繁，请稍后重试。';
  return error.requestId ? `${error.message}（请求编号 ${error.requestId}）` : error.message;
}

function make(tag, attributes = {}, text) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text !== undefined) element.textContent = text;
  return element;
}

function field(label, attributes) {
  const wrapper = make('label', {}, label);
  const input = make('input', attributes);
  wrapper.append(input);
  return { wrapper, input };
}

function imageFrom(data, attributes) {
  if (typeof data !== 'string' || !/^data:image\/(?:svg\+xml|png)(?:[;,])/i.test(data)) {
    throw new Error('Missing authentication image');
  }
  return make('img', { ...attributes, src: data });
}

function loginPage() {
  const title = document.querySelector('#auth-title');
  const description = document.querySelector('#auth-description');
  const content = document.querySelector('#auth-content');
  const notice = document.querySelector('#auth-notice');

  function showNotice(text = '') {
    notice.textContent = text;
    notice.hidden = !text;
    notice.classList.toggle('error', Boolean(text));
  }

  function layout(heading, detail) {
    title.textContent = heading;
    description.textContent = detail;
    content.replaceChildren();
    showNotice();
  }

  function enter() {
    window.location.replace('/ops/');
  }

  async function finishAuthentication(session) {
    if (!session.mfaEnrollmentRequired) {
      enter();
      return;
    }
    await enroll(session);
  }

  async function enroll(session) {
    layout('绑定验证器', '使用验证器扫描二维码，或手动输入密钥。');
    let enrollment;
    try {
      enrollment = await request('/mfa/enroll', { method: 'POST', session });
    } catch (error) {
      if (error.status === 401 || error.code === 'MFA_ENABLED') {
        await start();
        return;
      }
      showNotice(messageFor(error));
      const retry = make('button', { type: 'button' }, '重试');
      retry.addEventListener('click', () => enroll(session));
      content.replaceChildren(retry);
      return;
    }
    const section = make('div', { class: 'enrollment' });
    try {
      section.append(imageFrom(enrollment.qrImage, { alt: '验证器绑定二维码', class: 'qr' }));
    } catch {
      section.append(make('p', {}, '二维码不可用，请手动输入密钥。'));
    }
    section.append(make('code', { class: 'secret' }, enrollment.secret));
    const form = make('form');
    const code = field('验证器验证码', { name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9]{6}', maxlength: 6, required: '' });
    const confirm = make('button', { type: 'submit', class: 'primary' }, '确认绑定');
    form.append(code.wrapper, confirm);
    const logout = make('button', { type: 'button' }, '退出登录');
    const restart = make('button', { type: 'button' }, '重新生成绑定密钥');
    restart.addEventListener('click', () => enroll(session));
    logout.addEventListener('click', async () => {
      logout.disabled = true;
      try {
        await request('/auth/logout', { method: 'POST', session });
        await start();
      } catch (error) {
        if (error.status === 401) {
          await start();
          return;
        }
        showNotice(messageFor(error));
        logout.disabled = false;
      }
    });
    section.append(form, restart, logout);
    content.replaceChildren(section);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      confirm.disabled = true;
      logout.disabled = true;
      restart.disabled = true;
      showNotice();
      try {
        const result = await request('/mfa/confirm', { method: 'POST', session, data: { code: code.input.value.trim() } });
        recovery(result.recoveryCodes);
      } catch (error) {
        if (error.status === 401) {
          await start();
          return;
        }
        showNotice(messageFor(error));
        code.input.select();
      } finally {
        confirm.disabled = false;
        logout.disabled = false;
        restart.disabled = false;
      }
    });
  }

  function recovery(codes) {
    layout('保存恢复码', '恢复码只显示这一次，每个仅可使用一次。请将它们存放在安全的位置。');
    const section = make('div', { class: 'enrollment' });
    const heading = make('p', {}, '恢复码');
    const list = make('pre', { class: 'recovery', tabindex: '0' }, codes.join('\n'));
    const proceed = make('button', { type: 'button', class: 'primary' }, '已保存，进入后台');
    proceed.addEventListener('click', async () => {
      proceed.disabled = true;
      showNotice();
      try {
        await request('/session');
        enter();
      } catch (error) {
        if (error.status === 401) await start();
        else showNotice(messageFor(error));
      } finally {
        proceed.disabled = false;
      }
    });
    section.append(heading, list, proceed);
    content.replaceChildren(section);
    list.focus();
  }

  function credentials(setup) {
    layout(setup ? '初始化运维后台' : '登录运维后台', setup ? '创建本机的第一个所有者账户。' : '使用管理员账户登录。');
    const form = make('form');
    const username = field('用户名', { name: 'username', autocomplete: 'username', required: '' });
    const password = field(setup ? '密码（至少 14 个字符）' : '密码', { name: 'password', type: 'password', autocomplete: setup ? 'new-password' : 'current-password', ...(setup ? { minlength: 14, maxlength: 256 } : {}), required: '' });
    form.append(username.wrapper, password.wrapper);

    let confirmation;
    let otp;
    if (setup) {
      confirmation = field('确认密码', { name: 'confirmation', type: 'password', autocomplete: 'new-password', required: '' });
      form.append(confirmation.wrapper);
    } else {
      otp = field('动态验证码或恢复码（如已绑定）', { name: 'otp', autocomplete: 'one-time-code', spellcheck: 'false' });
      form.append(otp.wrapper);
    }

    const answer = field('图片验证码', { name: 'answer', autocomplete: 'off', spellcheck: 'false', maxlength: 32, required: '' });
    const challengeView = make('div', { class: 'challenge' });
    const refresh = make('button', { type: 'button' }, '刷新验证码');
    const submit = make('button', { type: 'submit', class: 'primary' }, setup ? '初始化' : '登录');
    challengeView.append(refresh);
    form.append(challengeView, answer.wrapper, submit);
    content.replaceChildren(form);

    let challengeId = null;
    async function loadChallenge(clearNotice = true) {
      if (clearNotice) showNotice();
      challengeId = null;
      answer.input.value = '';
      refresh.disabled = true;
      submit.disabled = true;
      challengeView.querySelector('img')?.remove();
      try {
        const challenge = await request('/auth/challenge');
        challengeView.prepend(imageFrom(challenge.image, { alt: '图片验证码，请输入图中的字符' }));
        challengeId = challenge.id;
        submit.disabled = false;
      } catch (error) {
        showNotice(messageFor(error));
      } finally {
        refresh.disabled = false;
      }
    }

    refresh.addEventListener('click', () => loadChallenge());
    form.addEventListener('submit', async event => {
      event.preventDefault();
      if (submit.disabled || !challengeId) return;
      if (setup && password.input.value !== confirmation.input.value) {
        showNotice('两次输入的密码不一致。');
        confirmation.input.focus();
        return;
      }
      showNotice();
      submit.disabled = true;
      refresh.disabled = true;
      const data = { username: username.input.value.trim(), password: password.input.value, captcha: { id: challengeId, answer: answer.input.value.trim() } };
      if (otp?.input.value.trim()) data.otp = otp.input.value.trim();
      try {
        const session = await request(setup ? '/auth/setup' : '/auth/login', { method: 'POST', data });
        form.reset();
        await finishAuthentication(session);
      } catch (error) {
        if (error.code === 'SETUP_DISABLED') {
          await start();
          return;
        }
        showNotice(messageFor(error));
        await loadChallenge(false);
        answer.input.focus();
      }
    });
    void loadChallenge();
  }

  async function start() {
    layout('运维后台', '正在检查服务状态…');
    try {
      const status = await request('/auth/status');
      if (!status.setupRequired) {
        try {
          await finishAuthentication(await request('/session'));
          return;
        } catch (error) {
          if (error.status !== 401 && error.status !== 403) throw error;
        }
      }
      credentials(status.setupRequired && status.environment === 'local');
    } catch (error) {
      layout('运维后台', '暂时无法打开登录页面。');
      showNotice(messageFor(error));
      const retry = make('button', { type: 'button' }, '重试');
      retry.addEventListener('click', start);
      content.append(retry);
    }
  }

  void start();
}

if (document.querySelector('#auth-root')) loginPage();
