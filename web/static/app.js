'use strict';

/* Giao diện chạy theo một vòng đơn giản:
 *   người dùng bấm -> send(lệnh) tới server -> refresh() lấy lại danh sách -> vẽ lại bảng.
 * Server là nơi quyết định quyền; giao diện chỉ hiện kết quả hoặc lỗi server trả về. */

const $ = id => document.getElementById(id);
const PERM_R = 4, PERM_W = 2, PERM_X = 1;
const PARALLEL_FILES = 2;

let me = null;          // {id, root_id, username, display_name}; null khi chưa đăng nhập
let registering = false; // form đầu trang đang ở chế độ đăng ký
/* Nơi đang xem. view: mine | shared | public | search; path: các thư mục đã mở [{id, name}]. */
let place = {view: 'mine', path: [], query: ''};
let nextCursor = null;  // trang tiếp theo của danh sách
let loadNumber = 0;     // số thứ tự lần tải danh sách, để bỏ kết quả về muộn
let clipboard = null;   // {cmd: 'COPY' | 'MOVE', item}
let shareItem = null;   // mục đang mở trong hộp thoại chia sẻ
let sharePublicPerms = 0;
const ownerNames = {};  // id -> tên; LIST chỉ trả owner_id nên nhớ lại từ các danh sách khác

const ERRORS = {
  BAD_REQUEST: 'Dữ liệu không hợp lệ', UNAUTHENTICATED: 'Phiên đã hết, hãy đăng nhập lại',
  FORBIDDEN: 'Bạn không có quyền làm việc này', NOT_FOUND: 'Không tìm thấy', CONFLICT: 'Tên này đã tồn tại',
  BUSY: 'File đang được sử dụng, thử lại sau', TOO_LARGE: 'Vượt quá giới hạn cho phép',
  INTEGRITY_ERROR: 'Dữ liệu nhận được không khớp', IO_ERROR: 'Server không đọc hoặc ghi được dữ liệu',
  SERVER_DISCONNECTED: 'Mất kết nối tới server, hãy đăng nhập lại',
};

/* ---------- Gọi server ---------- */

async function callApi(method, url, body) {
  const options = {method};
  if (body !== undefined) {
    options.headers = {'Content-Type': 'application/json'};
    options.body = JSON.stringify(body);
  }
  const reply = await (await fetch(url, options)).json();
  if (reply.ok) return reply.data;

  const error = new Error(ERRORS[reply.code] || reply.code);
  error.code = reply.code;
  if (me && (reply.code === 'UNAUTHENTICATED' || reply.code === 'SERVER_DISCONNECTED')) {
    showLogin(); // Phiên không còn dùng được nữa.
  }
  throw error;
}

const send = (cmd, args = {}) => callApi('POST', '/api/command', {cmd, args});

/* ---------- Công cụ giao diện ---------- */

let messageTimer;
function showMessage(text, isError = false) {
  const box = $('message');
  box.textContent = text;
  box.classList.toggle('bad', isError);
  box.hidePopover();
  box.showPopover(); // Mở lại để nằm trên hộp thoại vừa mở.
  clearTimeout(messageTimer);
  messageTimer = setTimeout(() => box.hidePopover(), 5000);
}

async function run(action) {
  try {
    await action();
  } catch (error) {
    if (error.name !== 'AbortError') showMessage(error.message, true); // AbortError: bấm Hủy khi chọn file.
  }
}

/* Gắn hàm xử lý sự kiện và hiện lỗi (nếu có) cho người dùng. */
function on(id, event, handler) {
  $(id).addEventListener(event, e => run(() => handler(e)));
}

/* Tạo một thẻ HTML. Dùng textContent để tên file không bị hiểu là HTML. */
function element(tag, text = '', className = '') {
  const e = document.createElement(tag);
  e.textContent = text; // Chống XSS: ký tự <script> trong tên file chỉ hiện như chữ thường.
  e.className = className;
  return e;
}

function button(text, action, className) {
  const b = element('button', text, className);
  b.type = 'button';
  b.addEventListener('click', () => run(() => action(b)));
  return b;
}

/* Lấy hình trong kho <symbol> ở đầu index.html. */
function icon(name) {
  const SVG = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(SVG, 'svg');
  const use = document.createElementNS(SVG, 'use');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

function iconButton(iconName, label, action) {
  const b = button('', action);
  b.title = label;
  b.setAttribute('aria-label', label);
  b.append(icon(iconName));
  return b;
}

/* Mở menu cạnh nút vừa bấm. choices: [{text, action, warn}] */
function openMenu(anchor, choices) {
  const menu = $('menu');
  menu.replaceChildren(...choices.map(choice => {
    const b = button(choice.text, () => { menu.hidePopover(); return choice.action(); });
    b.classList.toggle('warn', Boolean(choice.warn));
    return b;
  }));
  menu.showPopover();
  /* Canh phải theo nút và giữ menu nằm trong màn hình. */
  const box = anchor.getBoundingClientRect();
  const left = Math.max(8, box.right - menu.offsetWidth);
  const top = Math.min(box.bottom + 4, innerHeight - menu.offsetHeight - 8);
  menu.style.left = `${left}px`;
  menu.style.top = `${Math.max(8, top)}px`;
}

/* Mở hộp thoại #ask; trả về chữ đã nhập, hoặc null nếu người dùng hủy. */
function openAsk(title, text, okText) {
  const dialog = $('ask');
  $('ask-title').textContent = title;
  $('ask-text').textContent = text;
  $('ask-text').hidden = !text;
  $('ask-ok').textContent = okText;
  dialog.returnValue = '';
  dialog.showModal();
  return new Promise(resolve => {
    dialog.addEventListener('close', () => {
      if (dialog.returnValue === 'ok') resolve($('ask-input').value);
      else resolve(null);
    }, {once: true});
  });
}

function askText(title, value, okText, required = true) {
  const input = $('ask-input');
  input.hidden = false;
  input.required = required;
  input.value = value;
  $('ask-ok').className = 'primary';
  const answer = openAsk(title, '', okText);
  input.select();
  return answer;
}

async function askConfirm(title, text, okText, buttonClass = 'danger') {
  $('ask-input').hidden = true;
  $('ask-input').required = false;
  $('ask-ok').className = buttonClass;
  return await openAsk(title, text, okText) !== null;
}

document.querySelectorAll('[data-close]').forEach(b =>
  b.addEventListener('click', () => b.closest('dialog').close()));

/* ---------- Tài khoản ---------- */

function showLogin() {
  me = null;
  clipboard = null;
  document.querySelectorAll('dialog[open]').forEach(dialog => dialog.close());
  $('app').hidden = true;
  $('login-page').hidden = false;
}

async function enter(profile) {
  me = profile;
  $('login-page').hidden = true;
  $('app').hidden = false;
  $('password').value = '';
  showProfile();
  await openView('mine');
}

function showProfile() {
  const name = me.display_name || me.username;
  $('display-name').textContent = name;
  $('account-username').textContent = me.username;
  $('avatar').textContent = [...name][0].toUpperCase();
}

on('switch-mode', 'click', () => {
  registering = !registering;
  let title = 'Đăng nhập', question = 'Chưa có tài khoản?', other = 'Đăng ký';
  if (registering) {
    title = 'Đăng ký';
    question = 'Đã có tài khoản?';
    other = 'Đăng nhập';
  }
  $('login-title').textContent = title;
  $('login-submit').textContent = title;
  $('switch-text').textContent = question;
  $('switch-mode').textContent = other;
  $('login-hint').hidden = !registering;
  $('login-error').textContent = '';
});

on('login-form', 'submit', async e => {
  e.preventDefault();
  const account = {username: $('username').value, password: $('password').value};
  $('login-error').textContent = '';
  $('login-submit').disabled = true;
  let profile;
  try {
    if (registering) await callApi('POST', '/api/register', account);
    profile = await callApi('POST', '/api/login', account);
  } catch (error) {
    let text = error.message;
    if (error.code === 'CONFLICT') text = 'Tên đăng nhập này đã có người dùng';
    if (error.code === 'UNAUTHENTICATED') text = 'Sai tên đăng nhập hoặc mật khẩu';
    if (error.code === 'SERVER_DISCONNECTED') text = 'Không kết nối được tới server C. Hãy kiểm tra file_server đã chạy chưa.';
    $('login-error').textContent = text;
    return;
  } finally {
    $('login-submit').disabled = false;
  }
  await enter(profile);
});

on('account', 'click', () => openMenu($('account'), [
  {text: 'Đổi tên hiển thị', action: editProfile},
  {text: 'Đổi mật khẩu', action: () => { $('password-form').reset(); $('password-dialog').showModal(); }},
  {text: 'Đăng xuất', action: async () => { await callApi('POST', '/api/logout'); location.reload(); }},
]));

async function editProfile() {
  const name = await askText('Tên hiển thị', me.display_name, 'Lưu', false);
  if (name === null) return;
  me = await send('UPDATE_PROFILE', {display_name: name});
  showProfile();
}

on('password-form', 'submit', async e => {
  e.preventDefault();
  try {
    await send('CHANGE_PASSWORD', {
      old_password: $('old-password').value,
      new_password: $('new-password').value,
    });
  } catch (error) {
    if (error.code === 'FORBIDDEN') throw new Error('Mật khẩu hiện tại không đúng');
    throw error;
  }
  $('password-dialog').close();
  showMessage('Đã đổi mật khẩu');
});

/* ---------- Danh sách file ---------- */

/* Thư mục đang mở; undefined khi đang xem danh sách (Shared, Public, kết quả tìm). */
function currentFolder() {
  return place.path[place.path.length - 1];
}

function requestPage(target, cursor, limit) {
  const args = {limit};
  if (cursor) {
    args.after_id = cursor;
  }
  if (target.path.length > 0) {
    return send('LIST', {...args, parent_id: target.path[target.path.length - 1].id});
  }
  if (target.view === 'shared') return send('LIST_SHARED', args);
  if (target.view === 'public') return send('LIST_PUBLIC', args);
  return send('SEARCH', {...args, query: target.query});
}

/* Đường dẫn quá dài có thể làm JSON của một trang vượt giới hạn frame CONTROL_MAX (16 KiB);
 * khi server báo TOO_LARGE thì tự động chia đôi limit và xin lại trang nhỏ hơn. */
async function listPage(target, cursor) {
  for (let limit = 20; ; limit = Math.floor(limit / 2)) { // Giảm nửa số mục nếu JSON vượt 16 KiB.
    try {
      return await requestPage(target, cursor, limit);
    } catch (error) {
      if (error.code !== 'TOO_LARGE' || limit === 1) throw error;
    }
  }
}

/* Chuyển tới nơi xem mới: tải xong mới cập nhật place để nếu bị FORBIDDEN thì vẫn đứng ở chỗ cũ.
 * Biến đếm loadNumber giúp bỏ qua các phản hồi về muộn khi người dùng bấm chuyển mục liên tiếp. */
async function goTo(target) {
  loadNumber++;
  const myNumber = loadNumber;
  const page = await listPage(target, null);
  if (myNumber !== loadNumber) return; // Người dùng đã bấm sang nơi khác.
  place = target;
  $('items').replaceChildren();
  addPage(page);
  showPlace();
}

const refresh = () => goTo(place);
const openFolder = item => goTo({...place, path: [...place.path, {id: item.id, name: item.name}]});

function openView(view) {
  let path = [];
  if (view === 'mine') {
    path = [{id: me.root_id, name: 'My Files'}];
  }
  return goTo({view, path, query: $('query').value});
}

function addPage(page) {
  page.items.forEach(item => $('items').append(itemRow(item)));
  nextCursor = page.next_after_id;
  $('more').hidden = !nextCursor;
}

on('more', 'click', async () => {
  const myNumber = loadNumber;
  $('more').disabled = true; // Tránh bấm hai lần làm một trang hiện hai lần.
  try {
    const page = await listPage(place, nextCursor);
    if (myNumber === loadNumber) addPage(page);
  } finally {
    $('more').disabled = false;
  }
});

/* Vẽ phần xung quanh bảng: đường dẫn, menu trái, các nút và lời nhắn khi trống. */
function showPlace() {
  const titles = {shared: 'Shared with Me', public: 'Public Files', search: `Kết quả cho "${place.query}"`};
  const crumbs = place.path.map((folder, i) => {
    if (i === place.path.length - 1) return element('span', folder.name);
    return button(folder.name, () => goTo({...place, path: place.path.slice(0, i + 1)}));
  });
  if (place.view !== 'mine') {
    if (place.path.length === 0) crumbs.unshift(element('span', titles[place.view]));
    else crumbs.unshift(button(titles[place.view], () => goTo({...place, path: []})));
  }
  $('path').replaceChildren(...crumbs);
  if (place.view !== 'search') $('query').value = '';

  document.querySelectorAll('nav [data-view]').forEach(b =>
    b.classList.toggle('active', b.dataset.view === place.view));
  $('folder-actions').hidden = !currentFolder();
  showClipboard();

  const emptyTexts = {
    shared: 'Chưa có ai chia sẻ file cho bạn.',
    public: 'Chưa có file nào được để công khai.',
    search: 'Không có file hay thư mục nào khớp với tên này.',
  };
  $('empty-text').textContent = emptyTexts[place.view];
  if (currentFolder()) {
    $('empty-text').textContent = 'Thư mục trống. Kéo file vào đây hoặc bấm "Tải file lên".';
  }
  $('empty').hidden = $('items').children.length > 0 || Boolean(nextCursor);
}

function permissionText(p) {
  let text = '';
  if (p & PERM_R) {
    text += 'r';
  } else {
    text += '-';
  }
  if (p & PERM_W) {
    text += 'w';
  } else {
    text += '-';
  }
  if (p & PERM_X) {
    text += 'x';
  } else {
    text += '-';
  }
  return text;
}


function ownerName(item) {
  if (item.owner) ownerNames[item.owner_id] = item.owner;
  if (item.owner_id === me.id) return 'Tôi';
  return ownerNames[item.owner_id] || `Người dùng #${item.owner_id}`;
}

function itemRow(item) {
  const isFolder = item.kind === 'DIR';
  const row = document.createElement('tr');

  const name = element('div', '', 'name');
  const label = document.createElement('div');
  if (isFolder) {
    name.classList.add('folder');
    label.append(button(item.name, () => openFolder(item)));
    name.append(icon('folder'), label);
  } else {
    label.append(item.name);
    name.append(icon('file'), label);
  }
  if (item.logical_path) label.append(element('small', item.logical_path));
  row.insertCell().append(name);

  row.insertCell().textContent = ownerName(item);
  const size = row.insertCell();
  if (!isFolder) size.textContent = formatSize(item.size);
  const visibility = {PRIVATE: 'Private', SHARED: 'Shared', PUBLIC: 'Public'}[item.visibility];
  row.insertCell().append(element('span', visibility, 'badge ' + item.visibility));
  row.insertCell().append(element('span', permissionText(item.permissions), 'perm'));
  for (const column of [1, 2, 4]) row.cells[column].classList.add('wide'); // Ẩn khi màn hình hẹp.

  const actions = row.insertCell();
  actions.className = 'row-actions';
  if (item.permissions & PERM_R) {
    actions.append(iconButton('download', `Tải về ${item.name}`, () => {
      if (isFolder) return downloadFolder(item);
      return downloadFile(item);
    }));
  }
  const choices = itemChoices(item);
  if (choices.length > 0) {
    actions.append(iconButton('more', `Thao tác khác với ${item.name}`, b => openMenu(b, choices)));
  }
  return row;
}

/* Các lệnh trong menu "..." tùy theo quyền trên mục đó. */
function itemChoices(item) {
  const choices = [];
  if (item.owner_id === me.id) {
    choices.push({text: 'Chia sẻ', action: () => openShare(item)},
                 {text: 'Đổi tên', action: () => renameItem(item)},
                 {text: 'Di chuyển', action: () => pick('MOVE', item)});
  }
  if (item.permissions & PERM_R) {
    choices.push({text: 'Sao chép', action: () => pick('COPY', item)});
  }
  if (item.owner_id === me.id) {
    choices.push({text: 'Xóa', action: () => deleteItem(item), warn: true});
  }
  return choices;
}

/* Đổi số byte sang đơn vị thập phân SI (chia 1000) để khớp chính xác các mốc 10 MB, 30 GB. */
function formatSize(bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (bytes >= 1000 && i < units.length - 1) { bytes /= 1000; i++; }
  let decimals = 1;
  if (i === 0) {
    decimals = 0;
  }
  return `${bytes.toFixed(decimals)} ${units[i]}`;
}

document.querySelectorAll('nav [data-view]').forEach(b =>
  b.addEventListener('click', () => run(() => openView(b.dataset.view))));
on('search-form', 'submit', e => { e.preventDefault(); return openView('search'); });

/* ---------- Tạo, đổi tên, xóa, sao chép, di chuyển ---------- */

on('new-folder', 'click', async () => {
  const name = await askText('Thư mục mới', '', 'Tạo');
  if (name === null) return;
  await send('MKDIR', {parent_id: currentFolder().id, name});
  await refresh();
});

async function renameItem(item) {
  const name = await askText('Đổi tên', item.name, 'Lưu');
  if (name === null || name === item.name) return;
  await send('RENAME', {id: item.id, name});
  await refresh();
}

async function deleteItem(item) {
  let text = 'File sẽ bị xóa hẳn, không khôi phục được.';
  if (item.kind === 'DIR') text = 'Thư mục và mọi thứ bên trong sẽ bị xóa hẳn, không khôi phục được.';
  if (!await askConfirm(`Xóa "${item.name}"?`, text, 'Xóa')) return;
  try {
    await send('DELETE', {id: item.id});
  } catch (error) {
    if (error.code !== 'FORBIDDEN') throw error;
    throw new Error('Không xóa được: bên trong có thể có mục của người khác');
  }
  showMessage(`Đã xóa "${item.name}"`);
  await refresh();
}

/* Sao chép/di chuyển làm hai bước: chọn mục, rồi mở thư mục đích và bấm Dán. */
function pick(cmd, item) {
  clipboard = {cmd, item};
  showClipboard();
}

function showClipboard() {
  $('clipboard').hidden = !clipboard;
  if (!clipboard) return;
  let verb = 'Sao chép';
  if (clipboard.cmd === 'MOVE') verb = 'Di chuyển';
  $('clipboard-text').textContent = `${verb} "${clipboard.item.name}": mở thư mục đích rồi bấm Dán.`;
  $('paste').hidden = !currentFolder();
}

on('paste', 'click', async () => {
  const {cmd, item} = clipboard;
  $('paste').disabled = true; // Sao chép file lớn mất thời gian: không cho bấm hai lần.
  try {
    await send(cmd, {id: item.id, dest_parent_id: currentFolder().id});
  } finally {
    $('paste').disabled = false;
  }
  clipboard = null;
  await refresh();
});
on('cancel-paste', 'click', () => { clipboard = null; showClipboard(); });

/* ---------- Chia sẻ ---------- */

async function openShare(item) {
  shareItem = item;
  $('share-name').textContent = `Chia sẻ "${item.name}"`;
  $('grant-form').reset();
  $('recursive-row').hidden = item.kind !== 'DIR';
  $('recursive').checked = item.kind === 'DIR';
  await loadAcl();
  $('share').showModal();
}

/* Đồng bộ ẩn/hiện và trạng thái 3 ô tích r/w/x của chế độ Public theo visibility hiện tại. */
function syncPublicPermsUI(visibility, perms) {
  const isPublic = visibility === 'PUBLIC';
  $('public-perms').hidden = !isPublic;
  if (!isPublic) return;
  /* Bước 1: Dùng quyền đã lưu (perms); nếu mới bật Public thì mặc định r+x cho thư mục, r cho file. */
  const effective = perms || (shareItem && shareItem.kind === 'DIR' ? (PERM_R | PERM_X) : PERM_R);
  /* Bước 2: Bật/tắt 3 ô tích tương ứng với từng bit PERM_R, PERM_W, PERM_X. */
  $('pub-perm-r').checked = Boolean(effective & PERM_R);
  $('pub-perm-w').checked = Boolean(effective & PERM_W);
  $('pub-perm-x').checked = Boolean(effective & PERM_X);
}

/* Gọi GET_ACL lấy chế độ hiển thị, quyền Public và danh sách người được chia sẻ riêng. */
async function loadAcl() {
  /* Bước 1: Gửi GET_ACL và cập nhật radio visibility + 3 ô tích quyền Public. */
  const acl = await send('GET_ACL', {id: shareItem.id});
  sharePublicPerms = acl.public_permissions || 0;
  $('visibility-form').elements.visibility.value = acl.visibility;
  syncPublicPermsUI(acl.visibility, sharePublicPerms);
  /* Bước 2: Dựng danh sách người được cấp quyền riêng kèm nút Thu hồi (REVOKE). */
  $('acl').replaceChildren(...acl.entries.map(entry => {
    const line = document.createElement('li');
    line.append(element('span', entry.username), element('span', permissionText(entry.permissions), 'perm'),
                button('Thu hồi', () => changeAcl('REVOKE', {username: entry.username})));
    return line;
  }));
  if (acl.entries.length === 0) $('acl').append(element('li', 'Chưa cấp quyền cho ai.'));
}

async function changeAcl(cmd, args) {
  await send(cmd, {id: shareItem.id, recursive: $('recursive').checked, ...args});
  await loadAcl();
  showMessage('Đã cập nhật quyền');
}

on('visibility-form', 'change', e => {
  if (e.target.name === 'visibility') {
    syncPublicPermsUI(e.target.value, sharePublicPerms);
  }
});

on('visibility-form', 'submit', async e => {
  e.preventDefault();
  const visibility = $('visibility-form').elements.visibility.value;
  const args = {visibility};
  if (visibility === 'PUBLIC') {
    let permissions = 0;
    if ($('pub-perm-r').checked) permissions += PERM_R;
    if ($('pub-perm-w').checked) permissions += PERM_W;
    if ($('pub-perm-x').checked) permissions += PERM_X;
    if (permissions === 0) throw new Error('Cần chọn ít nhất một quyền cho Public');
    args.permissions = permissions;
  }
  return changeAcl('SET_VISIBILITY', args);
});

on('grant-form', 'submit', async e => {
  e.preventDefault();
  let permissions = 0;
  if ($('perm-r').checked) permissions += PERM_R;
  if ($('perm-w').checked) permissions += PERM_W;
  if ($('perm-x').checked) permissions += PERM_X;
  if (permissions === 0) throw new Error('Cần chọn ít nhất một quyền');
  try {
    await changeAcl('GRANT', {username: $('grant-user').value, permissions});
  } catch (error) {
    if (error.code === 'NOT_FOUND') throw new Error('Không có người dùng này');
    throw error;
  }
  $('grant-user').value = '';
});
/* Đóng hộp thoại bằng cách nào (nút Xong hay phím Esc) cũng cập nhật lại bảng. */
on('share', 'close', () => { if (me) return refresh(); });

/* ---------- Tiến độ ---------- */

const activeCancels = new Set(); // Danh sách hàm hủy của các lượt truyền đang chạy.
let batchCancelRequested = false;

function updateCancelAllButton() {
  $('cancel-all-transfers').hidden = activeCancels.size === 0;
}

/* Thêm một dòng tiến độ; trả các hàm cập nhật. direction: 'upload' | 'download'. */
function addTransfer(direction, name, total, onCancel) {
  const line = document.createElement('li');
  const bar = document.createElement('progress');
  const status = element('small', 'Đang chờ');
  bar.max = total || 1;
  bar.value = 0;
  let doCancel = null;
  if (onCancel) {
    doCancel = () => {
      status.textContent = 'Đang hủy...';
      onCancel();
    };
    activeCancels.add(doCancel);
    updateCancelAllButton();
  }
  const cleanup = () => {
    if (doCancel) {
      activeCancels.delete(doCancel);
      updateCancelAllButton();
    }
  };
  line.append(icon(direction), element('b', name), bar, status);
  $('transfers').prepend(line);
  $('transfer-panel').hidden = false;
  return {
    update(done) { bar.value = done; status.textContent = `${formatSize(done)} / ${formatSize(total)}`; },
    finish() {
      cleanup();
      bar.value = bar.max;
      status.textContent = `Xong, ${formatSize(total)}`;
      line.classList.add('done');
    },
    cancel() {
      cleanup();
      status.textContent = 'Đã hủy';
      line.classList.add('done', 'failed');
    },
    fail(error) {
      cleanup();
      status.textContent = 'Lỗi: ' + error.message;
      line.classList.add('done', 'failed');
    },
  };
}

on('cancel-all-transfers', 'click', () => {
  batchCancelRequested = true;
  for (const cancel of [...activeCancels]) cancel();
});

on('clear-transfers', 'click', () => {
  document.querySelectorAll('#transfers .done').forEach(line => line.remove());
  $('transfer-panel').hidden = $('transfers').children.length === 0;
});

/* Chạy action song song tối đa PARALLEL_FILES (2 worker khớp 2 kết nối TCP data của phiên Web). */
async function runParallel(list, action) {
  const waiting = [...list]; // Sao chép mảng làm hàng đợi chung cho 2 worker rút việc dần.
  const failures = [];
  async function worker() {
    while (waiting.length > 0 && !batchCancelRequested) {
      const item = waiting.shift(); // Lấy 1 file tiếp theo trong hàng đợi để truyền.
      try {
        await action(item);
      } catch (error) {
        failures.push({item, reason: error.message}); // Gom file lỗi lại để lát hỏi tải bù.
      }
    }
  }
  await Promise.all(Array.from({length: PARALLEL_FILES}, worker)); // Chạy đồng thời 2 worker.
  return failures;
}

/* Truyền một danh sách file và cho phép tải bù riêng các file bị lỗi nếu rớt giữa chừng,
 * tránh phải tải lại từ đầu cả thư mục (vốn sẽ bị CONFLICT do cây thư mục đã được tạo). */
async function runBatchWithRetry(list, action, labelOf) {
  batchCancelRequested = false;
  let pending = list;
  while (pending.length > 0) {
    const failures = await runParallel(pending, action);
    if (failures.length === 0 || batchCancelRequested) return failures;
    const details = failures.map(f => `${labelOf(f.item)}: ${f.reason}`).join('; ');
    const retry = await askConfirm(
      `Có ${failures.length} file bị lỗi`,
      `${details}. Bạn có muốn thử tải lại riêng các file bị lỗi này không?`,
      'Tải lại file lỗi',
      'primary',
    );
    if (!retry) return failures;
    pending = failures.map(f => f.item);
  }
  return [];
}

/* ---------- Upload ---------- */

/* Dùng XMLHttpRequest thay vì fetch() để đọc được sự kiện tiến độ chiều gửi (xhr.upload.onprogress). */
function uploadFile(parentId, file) {
  const xhr = new XMLHttpRequest();
  const transfer = addTransfer('upload', file.name, file.size, () => xhr.abort());
  return new Promise((resolve, reject) => {
    const fail = error => { transfer.fail(error); reject(error); };
    xhr.open('PUT', `/api/upload?parent_id=${parentId}&name=${encodeURIComponent(file.name)}`);
    xhr.upload.onprogress = e => transfer.update(e.loaded);
    xhr.onabort = () => {
      transfer.cancel();
      const error = new Error('Đã hủy');
      error.name = 'AbortError';
      reject(error);
    };
    xhr.onerror = () => fail(new Error('Mất kết nối'));
    xhr.onload = () => {
      const reply = JSON.parse(xhr.responseText);
      if (!reply.ok) return fail(new Error(ERRORS[reply.code] || reply.code));
      transfer.finish(); // Server C đã đối chiếu khớp SHA-256 và commit vào SQLite.
      resolve();
    };
    xhr.send(file);
  });
}

async function uploadFiles(files) {
  const folderId = currentFolder().id;
  const failures = await runBatchWithRetry(
    files,
    file => uploadFile(folderId, file),
    file => file.name,
  );
  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.name} (${f.reason})`).join('; ');
    showMessage(`Tải lên lỗi ${failures.length} file: ${details}`, true);
  }
  await refresh();
}

on('upload-files', 'click', () => $('files').click());
on('files', 'change', () => {
  const files = [...$('files').files];
  $('files').value = ''; // Để chọn lại đúng file đó vẫn có sự kiện change.
  return uploadFiles(files);
});

/* Kéo file từ máy thả vào bảng. */
on('main', 'dragover', e => {
  e.preventDefault(); // Không có dòng này trình duyệt sẽ mở file thay vì cho thả.
  $('main').classList.toggle('dropping', Boolean(currentFolder()) && e.dataTransfer.types.includes('Files'));
});
on('main', 'dragleave', () => $('main').classList.remove('dropping'));
on('main', 'drop', e => {
  e.preventDefault();
  $('main').classList.remove('dropping');
  if (!currentFolder()) throw new Error('Hãy mở một thư mục rồi thả file vào');
  const dropped = [...e.dataTransfer.items].filter(item => item.kind === 'file');
  if (dropped.some(item => item.webkitGetAsEntry()?.isDirectory)) {
    throw new Error('Với thư mục, hãy dùng nút "Tải thư mục lên"');
  }
  if (dropped.length > 0) return uploadFiles(dropped.map(item => item.getAsFile()));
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
  const folderId = currentFolder().id; // Nhớ lại vì người dùng có thể chuyển thư mục khi đang tải.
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
                                   {parent_id: folderId, entries: manifest}));
  } catch (error) {
    if (error.code === 'CONFLICT') {
      throw new Error(`Thư mục "${folder.name}" đã tồn tại (có thể do lần tải dở trước). Hãy xóa thư mục đó trước rồi tải lên lại.`);
    }
    throw error;
  }
  const rootFolderId = folder_ids[0]; // ID thư mục gốc vừa tạo ở Pha 1 để xóa sạch nếu hủy.
  entries.forEach((entry, i) => { entry.folderId = folder_ids[i]; });
  const files = entries.filter(entry => entry.kind === 'FILE');
  const failures = await runBatchWithRetry(
    files,
    async entry => uploadFile(entry.folderId, await entry.handle.getFile()),
    entry => entry.path,
  );
  if (batchCancelRequested) {
    /* Đợi ngắn nếu server C đang nhả đặt chỗ tên của các XHR vừa abort (tránh BUSY), rồi DELETE cả cây. */
    for (let attempt = 0; attempt < 6; attempt++) {
      try {
        await send('DELETE', {id: rootFolderId});
        break;
      } catch (error) {
        if (error.code !== 'BUSY' || attempt === 5) break;
        await new Promise(resolve => setTimeout(resolve, 150));
      }
    }
    showMessage(`Đã hủy tải lên thư mục "${folder.name}" và dọn sạch dữ liệu dở dang`);
    await refresh();
    return;
  }
  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.path}: ${f.reason}`).join('; ');
    showMessage(`Thư mục "${folder.name}" chưa đủ (${failures.length}/${files.length} file lỗi): ${details}`, true);
  } else {
    showMessage(`Đã tải lên thư mục "${folder.name}" (${files.length} file)`);
  }
  await refresh();
});

/* ---------- Download ---------- */

/* Đọc ReadableStream từ fetch() và ghi thẳng từng khúc xuống ổ cứng qua File System Access API
 * nên tải file 30 GB không tốn RAM trình duyệt; nếu đứt luồng hoặc sai SHA-256 thì abort() xóa file dở. */
async function saveFile(id, name, size, fileHandle) {
  const controller = new AbortController(); // Dùng để hủy fetch/ReadableStream khi bấm nút Hủy.
  const transfer = addTransfer('download', name, size, () => controller.abort());
  let writer = null;
  try {
    const reply = await fetch(`/api/download/${id}`, {signal: controller.signal});
    if (!reply.ok) throw new Error(ERRORS[(await reply.json()).code] || 'Không tải được');
    writer = await fileHandle.createWritable(); // Mở luồng ghi thẳng xuống file trên ổ cứng máy.
    let done = 0;
    for await (const chunk of reply.body) {     // Đọc streaming từng khúc, không dồn vào RAM.
      await writer.write(chunk);
      done += chunk.length;
      transfer.update(done);
    }
    if (done !== size) throw new Error('Thiếu dữ liệu'); // Lệch SHA-256 ở Flask sẽ cắt thiếu byte tại đây.
    await writer.close();                                // Chốt lưu file hoàn chỉnh xuống đĩa.
    transfer.finish('Xong');
  } catch (error) {
    if (writer) await writer.abort(); // Hủy và xóa sạch file tải dở nếu đứt mạng, bấm Hủy hoặc sai hash.
    if (error.name === 'AbortError') {
      transfer.cancel();
      const cancelled = new Error('Đã hủy');
      cancelled.name = 'AbortError';
      throw cancelled;
    }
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

  /* Kiểm tra trước thư mục gốc đã tồn tại trong target chưa để rollback an toàn nếu người dùng Hủy. */
  const rootName = entries.length > 0 ? entries[0].path.split('/')[0] : '';
  let rootExisted = false;
  if (rootName) {
    try {
      await target.getDirectoryHandle(rootName);
      rootExisted = true;
    } catch {
      rootExisted = false;
    }
  }

  /* Tạo đủ cây thư mục trước (cha đứng trước con), rồi mới tải file. */
  const folders = {'': target};
  const files = [];
  for (const entry of entries) {
    const slash = entry.path.lastIndexOf('/');
    let parentKey = '';
    if (slash >= 0) {
      parentKey = entry.path.slice(0, slash);
    }
    const parent = folders[parentKey];
    const name = entry.path.slice(slash + 1);
    if (entry.kind === 'DIR') folders[entry.path] = await parent.getDirectoryHandle(name, {create: true});
    else files.push({...entry, name, parent});
  }
  const savedFiles = []; // Lưu danh sách file đã ghi xong để dọn nếu cần rollback trên thư mục có sẵn.
  const failures = await runBatchWithRetry(
    files,
    async file => {
      await saveFile(
        file.id,
        file.name,
        file.size,
        await file.parent.getFileHandle(file.name, {create: true}),
      );
      savedFiles.push(file);
    },
    file => file.path,
  );

  /* Nếu người dùng bấm Hủy: dọn sạch toàn bộ thư mục/file vừa tải xuống (atomic rollback như upload). */
  if (batchCancelRequested) {
    try {
      if (rootName && !rootExisted) {
        await target.removeEntry(rootName, {recursive: true}); // Xóa sạch cả thư mục mới tạo.
      } else {
        for (const file of savedFiles) {
          await file.parent.removeEntry(file.name).catch(() => {});
        }
      }
    } catch {
      // Bỏ qua nếu hệ điều hành chưa kịp nhả tay cầm file.
    }
    showMessage(`Đã hủy tải thư mục "${item.name}" và dọn sạch dữ liệu tải dở`);
    return;
  }

  if (failures.length > 0) {
    const details = failures.map(f => `${f.item.path}: ${f.reason}`).join('; ');
    showMessage(`Tải về "${item.name}" chưa đủ (${failures.length}/${files.length} file lỗi): ${details}`, true);
  } else {
    showMessage(`Đã tải về thư mục "${item.name}" (${files.length} file)`);
  }
}

/* ---------- Bắt đầu ---------- */

/* Tải lại trang thì dùng tiếp phiên cũ, không phải đăng nhập lại. */
send('GET_PROFILE').then(profile => run(() => enter(profile))).catch(() => {});
