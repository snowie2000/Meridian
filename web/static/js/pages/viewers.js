let selectedViewerSite = 0;
let selectedViewer = 0;
let viewerGeneration = 0;

function openViewerSite(id) {
  selectedViewerSite = id;
  if (Router.current === 'viewers') renderViewers();
  else Router.navigate('viewers');
}

function viewerOptions(rows, selected, label) {
  return rows.map(row => `<option value="${row.id}" ${row.id === selected ? 'selected' : ''}>${esc(label(row))}</option>`).join('');
}

async function renderViewers() {
  const root = document.getElementById('page-viewers');
  const generation = ++viewerGeneration;
  const base = '/api/meridian-accounts';
  const get = path => API.request('GET', path);
  const find = selector => root.querySelector(selector);
  root.innerHTML = '<p>正在读取账号…</p>';
  try {
    const [sites, viewers] = await Promise.all([API.listSites(), get(base)]);
    if (generation !== viewerGeneration) return;
    const site = sites.find(s => s.id === selectedViewerSite) || sites[0];
    const viewer = viewers.find(v => v.id === selectedViewer);
    const route = site && '/api/sites/' + site.id + '/mappings';
    const userRoute = viewer && base + '/' + viewer.id;
    const [mapping, sessions] = await Promise.all([
      site ? get(route) : {accounts: [], assignments: []},
      viewer ? get(userRoute + '/sessions') : [],
    ]);
    if (generation !== viewerGeneration) return;
    const accounts = mapping.accounts.filter(a => a.password_configured && a.username);
    const assignment = new Map(mapping.assignments.map(m => [m.viewer_id, m.account_id]));
    const checked = flag => flag ? 'checked' : '';
    root.innerHTML = `
      <div class="viewer-grid">
        <section class="viewer-panel">
          <h2>登录账号</h2>
          <p>用于 Emby 客户端登录，不授予管理面板权限。</p>
          <select class="form-input" id="viewer-select" aria-label="选择登录账号">
            <option value="0">＋ 新建 Meridian 账号</option>
            ${viewerOptions(viewers, viewer?.id, v => v.username + (v.enabled ? '' : '（已停用）'))}
          </select>
          <form id="viewer-edit">
            <label>用户名<input class="form-input" name="username" required maxlength="64" autocomplete="off" value="${esc(viewer?.username || '')}"></label>
            ${viewer ? '' : '<label>密码<input class="form-input" type="password" name="password" required minlength="6" autocomplete="new-password"></label>'}
            <label>备注<input class="form-input" maxlength="4096" name="note" value="${esc(viewer?.note || '')}"></label>
            <label><input type="checkbox" name="enabled" ${checked(!viewer || viewer.enabled)}> 启用账号</label>
            <div class="viewer-row"><button class="btn-primary">${viewer ? '保存修改' : '创建账号'}</button>
            ${viewer ? '<button type="button" class="btn-ghost" id="viewer-delete">删除账号</button>' : ''}</div>
          </form>
          ${viewer ? `
            <form id="viewer-reset">
              <label>新密码<input class="form-input" type="password" name="password" required minlength="6" autocomplete="new-password"></label>
              <button class="btn-ghost">重置密码并退出所有设备</button>
            </form>
            <div class="viewer-row"><h3>登录设备 · ${sessions.length}</h3>
            ${sessions.length ? '<button class="btn-ghost" data-revoke="">全部退出</button>' : ''}</div>
            ${sessions.map(s => `<div class="viewer-row"><div>${esc(s.device)} · ${esc(sites.find(row => row.id === s.site_id)?.name || '—')}
              <p>最近活动 ${esc(formatAccountCreatedAt(s.last_active + 'Z'))}</p></div>
              <button class="btn-ghost" data-revoke="${s.id}">退出</button></div>`).join('')}` : ''}
        </section>
        <section class="viewer-panel">
          <h2>站点账号映射</h2>
          ${site ? `
          <select class="form-input" id="viewer-site" aria-label="选择站点">${viewerOptions(sites, site.id, s => s.name)}</select>
          <form id="viewer-policy">
            <label><input type="checkbox" name="mapping" ${checked(site.account_mapping_enabled)}> 启用账号映射</label>
            <label><input type="checkbox" name="direct" ${checked(site.allow_direct_emby_login)} ${site.account_mapping_enabled ? '' : 'disabled'}> 允许 Emby 原始账号登录</label>
            <p>仅允许映射登录时，原始 Emby 令牌也会被拒绝。映射用户的视频始终经过代理。</p>
            <button class="btn-primary">保存登录设置</button>
          </form>
          <div class="viewer-row"><h3>分配 Emby 账号</h3><button class="btn-ghost" id="viewer-accounts">管理站点账号</button></div>
          <p>${accounts.length ? '共享同一账号的用户共享观看记录、收藏和权限。更改分配后需要重新登录。' : '请先在站点账号中添加带密码的非管理员 Emby 账号。'}</p>
          ${!site.account_mapping_enabled ? '<p>当前映射未启用，可先完成分配。</p>' : ''}
          ${!viewers.length ? '<p>创建 Meridian 账号后即可分配。</p>' : ''}
          ${viewers.map(v => `<form class="viewer-row" data-assign="${v.id}">
            <strong>${esc(v.username)}</strong>
            <select class="form-input" aria-label="${esc(v.username)} 的 Emby 账号"><option value="0">未分配</option>
              ${viewerOptions(accounts, assignment.get(v.id), a => a.account_name === a.username ? a.username : a.account_name + ' · ' + a.username)}
            </select><button class="btn-ghost">保存</button></form>`).join('')}` : '<p>请先在 <a href="#sites">站点管理</a> 中添加站点。</p>'}
        </section>
      </div>`;
    async function save(method, path, data, created = false) {
      try {
        const result = await API.request(method, path, data);
        if (created) selectedViewer = result.id;
        Toast.success('已保存');
        await renderViewers();
      } catch (error) { Toast.error(error.message); }
    }
    find('#viewer-select').onchange = e => { selectedViewer = Number(e.target.value); renderViewers(); };
    find('#viewer-edit').onsubmit = e => {
      e.preventDefault();
      const form = new FormData(e.target);
      const input = { username: form.get('username'), enabled: form.has('enabled'), note: form.get('note') };
      if (!viewer) input.password = form.get('password');
      save(viewer ? 'PUT' : 'POST', userRoute || base, input, !viewer);
    };
    if (viewer) {
      find('#viewer-delete').onclick = () => {
        if (confirm('删除该账号及全部分配和会话？')) save('DELETE', userRoute);
      };
      find('#viewer-reset').onsubmit = e => {
        e.preventDefault();
        save('PUT', userRoute + '/password', {password: new FormData(e.target).get('password')});
      };
      root.querySelectorAll('[data-revoke]').forEach(button => {
        button.onclick = () => save('DELETE', userRoute + '/sessions' + (button.dataset.revoke ? '?id=' + button.dataset.revoke : ''));
      });
    }
    if (!site) return;
    find('#viewer-site').onchange = e => { selectedViewerSite = Number(e.target.value); renderViewers(); };
    find('#viewer-accounts').onclick = () => showSiteModal(site);
    const policy = find('#viewer-policy');
    policy.elements.mapping.onchange = e => {
      policy.elements.direct.disabled = !e.target.checked;
      if (!e.target.checked) policy.elements.direct.checked = false;
    };
    policy.onsubmit = e => {
      e.preventDefault();
      save('PUT', route, {account_mapping_enabled: policy.elements.mapping.checked, allow_direct_emby_login: policy.elements.direct.checked});
    };
    root.querySelectorAll('[data-assign]').forEach(form => {
      form.onsubmit = e => {
        e.preventDefault();
        save('POST', route, {viewer_id: Number(form.dataset.assign), account_id: Number(form.querySelector('select').value)});
      };
    });
  } catch (error) {
    if (generation === viewerGeneration) root.textContent = '读取账号失败 · ' + error.message;
  }
}

