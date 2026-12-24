'use strict';

const $ = id => document.getElementById(id);
const PERM_R = 4, PERM_W = 2, PERM_X = 1;
const PARALLEL_FILES = 2;

let me = null;          // {id, root_id, username, display_name}
let view = 'mine';      // mine | shared | public | search
let path = [];          // các thư mục đã mở: [{id, name}]
let nextCursor = null;  // trang tiếp theo của danh sách
let clipboard = null;   // {cmd: 'COPY' | 'MOVE', item}
let shareItem = null;
let shareVisibility = 'PRIVATE';

const ERRORS = {
  BAD_REQUEST: 'Dữ liệu không hợp lệ', UNAUTHENTICATED: 'Sai tài khoản hoặc chưa đăng nhập',
  FORBIDDEN: 'Bạn không có quyền', NOT_FOUND: 'Không tìm thấy', CONFLICT: 'Tên đã tồn tại',
  BUSY: 'File đang được sử dụng, thử lại sau', TOO_LARGE: 'Vượt quá giới hạn',
  INTEGRITY_ERROR: 'Dữ liệu nhận được không khớp', SERVER_DISCONNECTED: 'Mất kết nối tới server',
};

/* ---------- Gọi server ---------- */

async function callApi(method, url, body) {
  const options = {method};
  if (body !== undefined) {
    options.headers = {'Content-Type': 'application/json'};
    options.body = JSON.stringify(body);
  }
  const reply = await (await fetch(url, options)).json();
  if (!reply.ok) {
    const error = new Error(ERRORS[reply.code] || reply.code);
    error.code = reply.code;
    throw error;
  }
  return reply.data;
}

const send = (cmd, args = {}) => callApi('POST', '/api/command', {cmd, args});

let messageTimer;
function showMessage(text) {
  $('message').textContent = text;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(() => { $('message').textContent = ''; }, 5000);
}

/* Gắn hàm xử lý sự kiện và hiện lỗi (nếu có) cho người dùng. */
function on(id, event, handler) {
  $(id).addEventListener(event, e => run(() => handler(e)));
}

async function run(action) {
  try {
    await action();
  } catch (error) {
    if (error.name !== 'AbortError') showMessage(error.message); // AbortError: bấm Hủy khi chọn file.
  }
}

/* ---------- Tài khoản ---------- */

const credentials = () => ({username: $('username').value, password: $('password').value});

async function login() {
  await enter(await callApi('POST', '/api/login', credentials()));
  $('password').value = '';
}

async function enter(profile) {
  me = profile;
  $('login-form').hidden = true;
  $('app').hidden = false;
  showProfile();
  await openView('mine');
}

function showProfile() {
  $('profile').textContent = `${me.display_name || me.username} (${me.username})`;
}

on('login-form', 'submit', e => { e.preventDefault(); return login(); });
on('register', 'click', async () => {
  await callApi('POST', '/api/register', credentials());
  await login();
});
/* Tải lại trang thì dùng tiếp phiên cũ, không phải đăng nhập lại. */
send('GET_PROFILE').then(enter).catch(() => {});
on('logout', 'click', async () => { await callApi('POST', '/api/logout'); location.reload(); });
on('edit-profile', 'click', async () => {
  const name = prompt('Tên hiển thị mới', me.display_name);
  if (name === null) return;
  me = await send('UPDATE_PROFILE', {display_name: name});
  showProfile();
});
on('change-password', 'click', () => {
  $('old-password').value = '';
  $('new-password').value = '';
  $('password-dialog').showModal();
});
on('close-password', 'click', () => $('password-dialog').close());
on('password-form', 'submit', async e => {
  e.preventDefault();
  await send('CHANGE_PASSWORD', {
    old_password: $('old-password').value,
    new_password: $('new-password').value,
  });
  $('old-password').value = '';
  $('new-password').value = '';
  $('password-dialog').close();
  showMessage('Đã đổi mật khẩu');
});

/* ---------- Danh sách file ---------- */

const currentFolder = () => path.length > 0 ? path[path.length - 1] : null;

async function openView(name) {
  view = name;
  path = (name === 'mine') ? [{id: me.root_id, name: 'My Files'}] : [];
  await refresh();
}

async function openFolder(item) {
  path.push({id: item.id, name: item.name});
  await refresh();
}

/* Đường dẫn dài có thể làm một trang vượt 16 KiB: xin lại trang nhỏ hơn. */
async function listPage(cursor) {
  for (let limit = 20; ; limit = Math.floor(limit / 2)) {
    try {
      return await requestPage(cursor, limit);
    } catch (error) {
      if (error.code !== 'TOO_LARGE' || limit === 1) throw error;
    }
  }
}

function requestPage(cursor, limit) {
  const args = cursor ? {limit, after_id: cursor} : {limit};
  if (currentFolder()) return send('LIST', {...args, parent_id: currentFolder().id});
  if (view === 'shared') return send('LIST_SHARED', args);
  if (view === 'public') return send('LIST_PUBLIC', args);
  return send('SEARCH', {...args, query: $('query').value});
}

async function refresh() {
  $('items').replaceChildren();
  nextCursor = null;
  await loadMore();
  showPath();
  document.querySelectorAll('nav [data-view]').forEach(b =>
    b.classList.toggle('active', b.dataset.view === view));
  $('folder-actions').hidden = !currentFolder();
  $('paste').hidden = !clipboard;
}

async function loadMore() {
  const page = await listPage(nextCursor);
  page.items.forEach(item => $('items').append(itemRow(item)));
  nextCursor = page.next_after_id;
  $('more').hidden = !nextCursor;
}

function showPath() {
  $('path').replaceChildren(...path.map((folder, i) => button(folder.name, () => {
    path = path.slice(0, i + 1);
    return refresh();
  })));
}

function button(text, action) {
  const b = document.createElement('button');
  b.textContent = text;
  b.addEventListener('click', () => run(action));
  return b;
}

function permissionText(p) {
  return (p & PERM_R ? 'r' : '-') + (p & PERM_W ? 'w' : '-') + (p & PERM_X ? 'x' : '-');
}

function itemRow(item) {
  const isFolder = item.kind === 'DIR';
  const isOwner = item.owner_id === me.id;
  const owner = item.owner || (isOwner ? me.username : `#${item.owner_id}`);
  const row = document.createElement('tr');
  for (const text of ['', owner, item.logical_path || '', isFolder ? '' : formatSize(item.size),
                      item.visibility, permissionText(item.permissions)]) {
    row.insertCell().textContent = text; // textContent để tên file không bị hiểu là HTML.
  }
  row.cells[0].append(isFolder ? button('📁 ' + item.name, () => openFolder(item)) : '📄 ' + item.name);

  const actions = row.insertCell();
  if (item.permissions & PERM_R) {
    actions.append(button('Tải về', () => isFolder ? downloadFolder(item) : downloadFile(item)));
    actions.append(button('Sao chép', () => pick('COPY', item)));
  }
  if (isOwner) {
    actions.append(button('Di chuyển', () => pick('MOVE', item)),
                   button('Đổi tên', () => renameItem(item)),
                   button('Xóa', () => deleteItem(item)),
                   button('Chia sẻ', () => openShare(item)));
  }
  return row;
}

function formatSize(bytes) {
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
  return `${bytes.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

document.querySelectorAll('nav [data-view]').forEach(b =>
  b.addEventListener('click', () => run(() => openView(b.dataset.view))));
on('search-form', 'submit', e => { e.preventDefault(); return openView('search'); });
on('more', 'click', loadMore);

/* ---------- Tạo, đổi tên, xóa, sao chép, di chuyển ---------- */

on('new-folder', 'click', async () => {
  const name = prompt('Tên thư mục');
  if (!name) return;
  await send('MKDIR', {parent_id: currentFolder().id, name});
  await refresh();
});

async function renameItem(item) {
  const name = prompt('Tên mới', item.name);
  if (!name) return;
  await send('RENAME', {id: item.id, name});
  await refresh();
}

async function deleteItem(item) {
  if (!confirm(`Xóa "${item.name}"?`)) return;
  try {
    await send('DELETE', {id: item.id});
  } catch (error) {
    if (error.code !== 'FORBIDDEN') throw error;
    throw new Error('Không xóa được: bên trong có thể có mục của người khác');
  }
  await refresh();
}

function pick(cmd, item) {
  clipboard = {cmd, item};
  $('paste').hidden = false;
  showMessage(`Mở thư mục đích rồi bấm "Dán vào đây" để đặt "${item.name}"`);
}

on('paste', 'click', async () => {
  await send(clipboard.cmd, {id: clipboard.item.id, dest_parent_id: currentFolder().id});
  clipboard = null;
  await refresh();
});

/* ---------- Chia sẻ ---------- */

async function openShare(item) {
  shareItem = item;
  $('share-name').textContent = `Chia sẻ "${item.name}"`;
  await loadAcl();
  if (!$('share').open) $('share').showModal();
}

async function loadAcl() {
  const acl = await send('GET_ACL', {id: shareItem.id});
  shareVisibility = acl.visibility;
  $('visibility').value = acl.visibility;
  $('acl').replaceChildren(...acl.entries.map(entry => {
    const line = document.createElement('li');
    line.append(`${entry.username}: ${permissionText(entry.permissions)} `,
                button('Thu hồi', () => changeAcl('REVOKE', {username: entry.username})));
    return line;
  }));
}

async function changeAcl(cmd, args) {
  await send(cmd, {id: shareItem.id, recursive: $('recursive').checked, ...args});
  await loadAcl();
}

on('save-visibility', 'click', () => changeAcl('SET_VISIBILITY', {visibility: $('visibility').value}));
on('grant', 'click', async () => {
  if (shareVisibility === 'PUBLIC' &&
      !confirm('Mục này đang là Public. Cấp quyền riêng sẽ chuyển sang Shared và người ngoài không còn đọc được nữa. Tiếp tục?')) {
    return;
  }
  await changeAcl('GRANT', {
    username: $('grant-user').value,
    permissions: ($('perm-r').checked ? PERM_R : 0) + ($('perm-w').checked ? PERM_W : 0) +
                 ($('perm-x').checked ? PERM_X : 0),
  });
});
on('close-share', 'click', () => { $('share').close(); return refresh(); });

/* ---------- Tiến độ ---------- */

/* Thêm một dòng tiến độ; trả các hàm cập nhật. */
function addTransfer(name, total) {
  const line = document.createElement('li');
  const bar = document.createElement('progress');
  const status = document.createElement('span');
  bar.max = total || 1;
  bar.value = 0;
  line.append(name + ' ', bar, ' ', status);
  $('transfers').prepend(line);
  return {
    update(done) { bar.value = done; status.textContent = `${formatSize(done)} / ${formatSize(total)}`; },
    finish(text) { bar.value = bar.max; status.textContent = text; },
    fail(error) { status.textContent = 'Lỗi: ' + error.message; },
  };
}

/* Chạy action cho từng phần tử, cùng lúc tối đa PARALLEL_FILES; trả danh sách lỗi {item, reason}. */
async function runParallel(list, action) {
  const waiting = [...list];
  const failures = [];
  async function worker() {
    while (waiting.length > 0) {
      const item = waiting.shift();
      try {
        await action(item);
      } catch (error) {
        failures.push({item, reason: error.message});
      }
    }
  }
  await Promise.all(Array.from({length: PARALLEL_FILES}, worker));
  return failures;
}

/* ---------- Upload ---------- */

/* Dùng XMLHttpRequest vì fetch không báo tiến độ upload. */
function uploadFile(parentId, file) {
  const transfer = addTransfer('⬆ ' + file.name, file.size);
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const fail = error => { transfer.fail(error); reject(error); };
    xhr.open('PUT', `/api/upload?parent_id=${parentId}&name=${encodeURIComponent(file.name)}`);
    xhr.upload.onprogress = e => transfer.update(e.loaded);
    xhr.onerror = () => fail(new Error('Mất kết nối'));
    xhr.onload = () => {
      const reply = JSON.parse(xhr.responseText);
      if (!reply.ok) return fail(new Error(ERRORS[reply.code] || reply.code));
      transfer.finish('Xong'); // Server đã kiểm tra SHA-256 và lưu file.
      resolve();
    };
    xhr.send(file);
  });
}

on('files', 'change', async () => {
  const folder = currentFolder().id;
  const failures = await runParallel($('files').files, file => uploadFile(folder, file));
  $('files').value = '';
  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.name} (${f.reason})`).join('; ');
    showMessage(`Tải lên lỗi ${failures.length} file: ${details}`);
  }
  await refresh();
});

/* Duyệt DFS thư mục trên máy; cha luôn đứng trước con, giữ cả thư mục rỗng. */
async function readLocalFolder(handle, prefix, entries) {
  const entryPath = prefix + handle.name;
  entries.push({path: entryPath, kind: 'DIR'});
  for await (const child of handle.values()) {
    if (child.kind === 'directory') await readLocalFolder(child, entryPath + '/', entries);
    else entries.push({path: `${entryPath}/${child.name}`, kind: 'FILE', handle: child});
  }
}

on('upload-folder', 'click', async () => {
  if (!window.showDirectoryPicker) throw new Error('Hãy dùng Chrome hoặc Edge để tải thư mục');
  const folder = await window.showDirectoryPicker();
  const entries = [];
  await readLocalFolder(folder, '', entries);
  if (entries.length > 5000 || entries.some(entry => entry.path.split('/').length > 64)) {
    throw new Error('Thư mục quá lớn: tối đa 5000 mục và 64 tầng');
  }
  const manifest = entries.map(({path, kind}) => ({path, kind}));
  let folder_ids;
  try {
    ({folder_ids} = await callApi('POST', '/api/manifest',
                                   {parent_id: currentFolder().id, entries: manifest}));
  } catch (error) {
    if (error.code === 'CONFLICT') {
      throw new Error(`Thư mục "${folder.name}" đã tồn tại (có thể do lần tải dở trước). Hãy xóa thư mục đó trước rồi tải lên lại.`);
    }
    throw error;
  }
  entries.forEach((entry, i) => { entry.folderId = folder_ids[i]; });
  const files = entries.filter(entry => entry.kind === 'FILE');
  const failures = await runParallel(files, async entry =>
    uploadFile(entry.folderId, await entry.handle.getFile()));
  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.path}: ${f.reason}`).join('; ');
    showMessage(`Thư mục "${folder.name}" chưa đủ (${failures.length}/${files.length} file lỗi): ${details}`);
  } else {
    showMessage(`Đã tải lên thư mục "${folder.name}" (${files.length} file)`);
  }
  await refresh();
});

/* ---------- Download ---------- */

/* Ghi thẳng từng khúc xuống đĩa nên file lớn không nằm trong RAM. */
async function saveFile(id, name, size, fileHandle) {
  const transfer = addTransfer('⬇ ' + name, size);
  let writer = null;
  try {
    const reply = await fetch(`/api/download/${id}`);
    if (!reply.ok) throw new Error(ERRORS[(await reply.json()).code] || 'Không tải được');
    writer = await fileHandle.createWritable();
    let done = 0;
    for await (const chunk of reply.body) {
      await writer.write(chunk);
      done += chunk.length;
      transfer.update(done);
    }
    if (done !== size) throw new Error('Thiếu dữ liệu');
    await writer.close();
    transfer.finish('Xong');
  } catch (error) {
    if (writer) await writer.abort(); // Bỏ file tải dở.
    transfer.fail(error);
    throw error;
  }
}

async function downloadFile(item) {
  if (!window.showSaveFilePicker) { // Trình duyệt khác: để trình duyệt tự tải và hiện tiến độ.
    location.href = `/api/download/${item.id}`;
    return;
  }
  const handle = await window.showSaveFilePicker({suggestedName: item.name});
  await saveFile(item.id, item.name, item.size, handle);
}

async function downloadFolder(item) {
  if (!window.showDirectoryPicker) throw new Error('Hãy dùng Chrome hoặc Edge để tải thư mục');
  const target = await window.showDirectoryPicker({mode: 'readwrite'});
  const {entries} = await callApi('GET', `/api/manifest/${item.id}`);

  /* Tạo đủ cây thư mục trước (cha đứng trước con), rồi mới tải file. */
  const folders = {'': target};
  const files = [];
  for (const entry of entries) {
    const slash = entry.path.lastIndexOf('/');
    const parent = folders[slash < 0 ? '' : entry.path.slice(0, slash)];
    const name = entry.path.slice(slash + 1);
    if (entry.kind === 'DIR') folders[entry.path] = await parent.getDirectoryHandle(name, {create: true});
    else files.push({...entry, name, parent});
  }
  const failures = await runParallel(files, async file =>
    saveFile(file.id, file.name, file.size, await file.parent.getFileHandle(file.name, {create: true})));
  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.path}: ${f.reason}`).join('; ');
    showMessage(`Tải về "${item.name}" chưa đủ (${failures.length}/${files.length} file lỗi): ${details}`);
  } else {
    showMessage(`Đã tải về thư mục "${item.name}" (${files.length} file)`);
  }
}
