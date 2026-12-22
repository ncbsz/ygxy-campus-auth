'use strict';
'require view';
'require fs';
'require poll';
'require dom';

/* ==========================================================================
 * AES-128-ECB (ZeroPadding) —— 与门户 tp/YG/js/index.js 的 encode() 完全一致
 *   明文 = 4位随机前缀 + 密码, ZeroPadding 到 16 字节, key = 5a3b9f207411a8ed, hex 输出
 * ========================================================================== */
var AES = (function() {
	function gmul(a, b) {
		var p = 0;
		for (var i = 0; i < 8; i++) {
			if (b & 1) p ^= a;
			var hi = a & 0x80;
			a = (a << 1) & 0xff;
			if (hi) a ^= 0x1b;
			b >>= 1;
		}
		return p;
	}
	function rotl8(x, n) { return ((x << n) | (x >> (8 - n))) & 0xff; }

	var SBOX = (function() {
		var s = new Array(256);
		for (var i = 0; i < 256; i++) {
			var inv = 0;
			if (i) for (var j = 1; j < 256; j++) if (gmul(i, j) === 1) { inv = j; break; }
			s[i] = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63;
		}
		return s;
	})();

	function keyExpansion(key) {
		var rk = new Array(176);
		for (var i = 0; i < 16; i++) rk[i] = key[i];
		var rcon = 1;
		for (i = 16; i < 176; i += 4) {
			var t = [ rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] ];
			if (i % 16 === 0) {
				t = [ SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]] ];
				rcon = gmul(rcon, 2);
			}
			rk[i]     = rk[i - 16] ^ t[0];
			rk[i + 1] = rk[i - 15] ^ t[1];
			rk[i + 2] = rk[i - 14] ^ t[2];
			rk[i + 3] = rk[i - 13] ^ t[3];
		}
		return rk;
	}

	function encryptBlock(block, rk) {
		var s = block.slice(), i, c, t, a0, a1, a2, a3;
		for (i = 0; i < 16; i++) s[i] ^= rk[i];
		for (var round = 1; round <= 10; round++) {
			for (i = 0; i < 16; i++) s[i] = SBOX[s[i]];
			/* ShiftRows (state 列优先: s[c*4+r]) */
			t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
			t = s[2]; s[2] = s[10]; s[10] = t;
			t = s[6]; s[6] = s[14]; s[14] = t;
			t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
			/* MixColumns (最后一轮不做) */
			if (round < 10) {
				for (c = 0; c < 4; c++) {
					a0 = s[c * 4]; a1 = s[c * 4 + 1]; a2 = s[c * 4 + 2]; a3 = s[c * 4 + 3];
					s[c * 4]     = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
					s[c * 4 + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
					s[c * 4 + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
					s[c * 4 + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
				}
			}
			for (i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
		}
		return s;
	}

	function encryptHex(plainStr, keyStr) {
		var enc = new TextEncoder();
		var data = Array.from(enc.encode(plainStr));
		var pad = (16 - (data.length % 16)) % 16;
		for (var i = 0; i < pad; i++) data.push(0);
		var rk = keyExpansion(Array.from(enc.encode(keyStr)));
		var out = '';
		for (var off = 0; off < data.length; off += 16) {
			var block = encryptBlock(data.slice(off, off + 16), rk);
			for (var k = 0; k < 16; k++) out += ('0' + block[k].toString(16)).slice(-2);
		}
		return out;
	}

	return { encryptHex: encryptHex };
})();

var AES_KEY = '5a3b9f207411a8ed';
var PREFIX_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/* 生成 n 组密码密文（每组随机 4 位前缀，对应同一密码） */
function genCiphers(password, n) {
	var arr = [];
	for (var i = 0; i < n; i++) {
		var prefix = '';
		for (var j = 0; j < 4; j++)
			prefix += PREFIX_CHARS.charAt(Math.floor(Math.random() * 61));
		arr.push(AES.encryptHex(prefix + password, AES_KEY));
	}
	return arr;
}

var STATE_TEXT = {
	0: { text: '已认证', cls: 'campus-ok' },
	1: { text: '未认证', cls: 'campus-bad' },
	2: { text: '门户不可达', cls: 'campus-warn' },
	'-1': { text: '尚未检查', cls: 'campus-warn' }
};

function parseJson(s) {
	try { return JSON.parse(s); } catch (e) { return null; }
}

return view.extend({
	fetchStatus: function() {
		return fs.exec('/usr/share/campus-auth/backend.sh', ['status-json']).then(function(res) {
			return parseJson((res.stdout || '').trim());
		}).catch(function() { return null; });
	},

	render: function(st) {
		var self = this;
		var infoEl = E('div', { 'id': 'campus-auth-info' }, []);
		var logEl = E('pre', { 'id': 'campus-auth-log' }, [ '加载中…' ]);
		var msgEl = E('div', { 'id': 'campus-auth-msg', 'style': 'margin:8px 0;min-height:20px;color:#555;' }, []);

		var userInput = E('input', {
			'type': 'text', 'class': 'cbi-input-text', 'id': 'campus-user',
			'style': 'width:240px;', 'autocomplete': 'off'
		});
		userInput.value = (st && st.user) ? st.user : '';
		userInput.addEventListener('input', function() { userInput._touched = true; });
		var passInput = E('input', {
			'type': 'password', 'class': 'cbi-input-text', 'id': 'campus-pass',
			'style': 'width:240px;', 'autocomplete': 'new-password',
			'placeholder': '留空表示不修改密码'
		});

		var css = [
			'#campus-auth-log { background:#f7f7f7; color:#333; padding:10px; border:1px solid #ccc; border-radius:4px;',
			'  font-family:Consolas,Menlo,Monaco,monospace; font-size:13px; line-height:1.5; white-space:pre-wrap;',
			'  word-wrap:break-word; max-height:420px; overflow-y:auto; margin-top:8px; }',
			'.campus-state { font-weight:bold; }',
			'.campus-ok { color:#2e7d32; }',
			'.campus-bad { color:#c62828; }',
			'.campus-warn { color:#ef6c00; }',
			'.campus-btns .cbi-button { margin-right:6px; margin-bottom:6px; }'
		].join('\n');

		function setMsg(t) { msgEl.textContent = t; }

		function renderInfo(s) {
			if (s && s.user && !userInput._touched)
				userInput.value = s.user;
			var rows = [];
			function row(k, v) {
				rows.push(E('tr', [
					E('td', { 'style': 'width:160px;' }, k),
					E('td', {}, v)
				]));
			}
			if (!s) {
				row('认证状态', E('span', { 'class': 'campus-state campus-warn' }, '无法获取状态'));
			} else {
				var stt = STATE_TEXT[s.state] || { text: '未知(' + s.state + ')', cls: '' };
				row('认证状态', E('span', { 'class': 'campus-state ' + stt.cls }, stt.text));
				row('当前 IP', s.ip || '-');
				row('门户绑定账号', s.acct || '未绑定');
				row('配置账号', s.user || '-');
				row('外网探测间隔', (s.interval_min || '?') + ' ~ ' + (s.interval_max || '?') + ' 秒（随机，不触碰门户接口）');
				row('密码密文组数', (s.ciphers != null ? s.ciphers : '-') + ' 组');
				row('最后检查时间', s.checked_at || '-');
				row('守护进程', s.daemon == 1 ? '运行中' : '未运行');
			}
			dom.content(infoEl, E('table', { 'class': 'table' }, rows));
		}

		function refresh() {
			return Promise.all([
				self.fetchStatus().then(renderInfo),
				fs.exec('/usr/share/campus-auth/backend.sh', ['log']).then(function(res) {
					dom.content(logEl, document.createTextNode((res.stdout || '').trim() || '暂无日志'));
					logEl.scrollTop = logEl.scrollHeight;
				}).catch(function() {})
			]);
		}

		function act(cmd, args, label, confirmText) {
			return function(ev) {
				if (confirmText && !window.confirm(confirmText))
					return;
				var btn = ev.target;
				var old = btn.textContent;
				btn.disabled = true;
				btn.textContent = '执行中…';
				setMsg('正在执行：' + label + ' …');
				fs.exec(cmd, args).then(function(res) {
					var out = ((res.stdout || '') + (res.stderr || '')).trim();
					setMsg('[' + label + '] ' + (out || ('完成，退出码 ' + res.code)));
				}).catch(function(err) {
					setMsg('[' + label + '] 失败：' + err);
				}).then(function() {
					btn.disabled = false;
					btn.textContent = old;
					return refresh();
				});
			};
		}

		function saveConfig(loginAfter, ev) {
			var user = (userInput.value || '').trim();
			var pw = passInput.value || '';
			if (!user) { setMsg('请输入账号'); userInput.focus(); return; }
			if (pw && pw.length >= 24) { setMsg('密码长度需小于 24 个字符（门户限制）'); passInput.focus(); return; }
			if (loginAfter && !window.confirm('将用新配置立即注销并重新登录，外网会短暂断开几秒，继续吗？'))
				return;
			var btn = ev.target;
			btn.disabled = true;
			setMsg('正在保存配置…');
			fs.read('/etc/campus-auth.conf').then(function(old) {
				var content = old;
				content = content.replace(/^CAMPUS_USER=.*$/m, 'CAMPUS_USER="' + user + '"');
				if (pw) {
					var ciphers = genCiphers(pw, 24).join(' ');
					content = content.replace(/^CAMPUS_PASS_CIPHERS=.*$/m, 'CAMPUS_PASS_CIPHERS="' + ciphers + '"');
				}
				return fs.write('/etc/campus-auth.conf', content, 0o600);
			}).then(function() {
				return fs.exec('/etc/init.d/campus-auth', ['restart']);
			}).then(function() {
				if (loginAfter)
					return fs.exec('/usr/share/campus-auth/backend.sh', ['login', '--force']);
				return null;
			}).then(function(res) {
				var out = res ? ((res.stdout || '') + (res.stderr || '')).trim() : '';
				setMsg(loginAfter ? ('已保存并登录：' + (out || '完成')) : '已保存，服务已重启');
				passInput.value = '';
				return refresh();
			}).catch(function(err) {
				setMsg('保存失败：' + err);
			}).then(function() {
				btn.disabled = false;
			});
		}

		renderInfo(st);
		poll.add(L.bind(function() { return refresh(); }), 10);

		return E('div', { 'class': 'cbi-map' }, [
			E('style', [ css ]),
			E('h2', {}, '校园网认证'),
			E('div', { 'class': 'cbi-section' }, [
				E('p', {}, '阳光学院 RaasPortal 校园网自动认证守护服务：在线时每 3~7 分钟随机探测一次外网（普通流量，不触碰门户接口），外网不通时才检查门户并自动重新登录；WAN 重连时立即触发检查。页面状态为守护进程缓存，轮询不触碰门户；「立即检查 / 强制登录」才会实时查询门户。'),
				infoEl,
				E('div', { 'class': 'campus-btns', 'style': 'margin-top:12px;' }, [
					E('button', {
						'class': 'cbi-button cbi-button-action',
						'click': act('/usr/share/campus-auth/backend.sh', [ 'check' ], '立即检查')
					}, '立即检查'),
					E('button', {
						'class': 'cbi-button cbi-button-apply',
						'click': act('/usr/share/campus-auth/backend.sh', [ 'login', '--force' ], '强制登录')
					}, '强制登录'),
					E('button', {
						'class': 'cbi-button cbi-button-remove',
						'click': act('/usr/share/campus-auth/backend.sh', [ 'logoff' ], '注销下线',
							'确定要注销当前校园网认证吗？注销后外网会断开，守护进程会在下个探测周期自动重新认证。')
					}, '注销下线'),
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'click': act('/etc/init.d/campus-auth', [ 'restart' ], '重启服务')
					}, '重启服务')
				]),
				msgEl
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '账号设置'),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '账号'),
					E('div', { 'class': 'cbi-value-field' }, [ userInput ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, '密码'),
					E('div', { 'class': 'cbi-value-field' }, [ passInput ])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-field' }, [
						E('button', {
							'class': 'cbi-button cbi-button-apply',
							'style': 'margin-right:6px;',
							'click': function(ev) { saveConfig(true, ev); }
						}, '保存并登录'),
						E('button', {
							'class': 'cbi-button cbi-button-action',
							'click': function(ev) { saveConfig(false, ev); }
						}, '仅保存')
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('div', { 'class': 'cbi-value-field', 'style': 'color:#777;font-size:12px;' },
						'保存时由浏览器本地生成 24 组密码密文（AES-128-ECB，与门户加密一致）写入 /etc/campus-auth.conf，并重启守护进程。密码留空则只修改账号。')
				])
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, '最近日志'),
				logEl
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
