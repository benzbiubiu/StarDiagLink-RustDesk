import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

// v3.3.0 P2P direct connect: WireGuard encrypted mesh.
// Keys are real X25519 (RFC 7748) keypairs generated on-device;
// the private key never leaves this machine (stored 0600 locally).
const _titleBar = Color(0xFF0A1F44);
const _pageBg = Color(0xFFF2F6FB);
const _primary = Color(0xFF006FCC);
const _dark = Color(0xFF12233F);
const _listenPort = 51820;

class _Wg {
  static List<int> genPrivate() {
    final r = Random.secure();
    final b = List<int>.generate(32, (_) => r.nextInt(256));
    b[0] &= 248; b[31] &= 127; b[31] |= 64; // WireGuard clamping
    return b;
  }
  static String publicFromPrivate(List<int> b) {
    final p = (BigInt.one << 255) - BigInt.from(19);
    final a24 = BigInt.from(121665);
    var k = BigInt.zero;
    for (var i = 31; i >= 0; i--) { k = (k << 8) | BigInt.from(b[i]); }
    var x1 = BigInt.from(9), x2 = BigInt.one, z2 = BigInt.zero;
    var x3 = BigInt.from(9), z3 = BigInt.one;
    var swap = 0;
    void cswap(int s) {
      if (s == 1) { var t = x2; x2 = x3; x3 = t; t = z2; z2 = z3; z3 = t; }
    }
    for (var t = 254; t >= 0; t--) {
      final kt = ((k >> t) & BigInt.one).toInt();
      swap ^= kt; cswap(swap);
      final a = (x2 + z2) % p, aa = a * a % p;
      final bb0 = (x2 - z2) % p, bb = bb0 * bb0 % p;
      final e = (aa - bb) % p;
      final c = (x3 + z3) % p, d = (x3 - z3) % p;
      final da = d * a % p, cb = c * bb0 % p;
      x3 = (da + cb) * (da + cb) % p;
      z3 = x1 * ((da - cb) * (da - cb) % p) % p;
      x2 = aa * bb % p;
      z2 = e * (aa + a24 * e) % p;
      swap = kt;
    }
    cswap(swap);
    var res = x2 * z2.modInverse(p) % p;
    final out = List<int>.filled(32, 0);
    for (var i = 0; i < 32; i++) {
      out[i] = (res & BigInt.from(0xff)).toInt(); res >>= 8;
    }
    return base64Encode(out);
  }
}

int _hash(String s) {
  var h = 2166136261;
  for (final c in s.codeUnits) { h ^= c; h = (h * 16777619) & 0xffffffff; }
  return h;
}
String _virtualIp(String room, String pub) =>
    '10.66.${10 + _hash(room) % 200}.${2 + _hash(pub) % 251}';
String _genRoom() {
  const abc = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  final r = Random.secure();
  final s = List.generate(6, (_) => abc[r.nextInt(abc.length)]).join();
  return '${s.substring(0, 3)}-${s.substring(3)}';
}

class WireGuardP2pPage extends StatefulWidget {
  const WireGuardP2pPage({super.key});
  @override State<WireGuardP2pPage> createState() => _State();
}

class _State extends State<WireGuardP2pPage> {
  final _room = TextEditingController();
  final _endpoint = TextEditingController();
  final _peerIn = TextEditingController();
  String _priv = '', _pub = '', _peerPub = '', _peerIp = '', _peerEp = '';
  String _config = '', _mode = '未配对';
  String _msg = '正在自动生成 WireGuard 密钥…';
  bool _busy = false;
  Directory get _dir {
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ?? Directory.systemTemp.path;
    return Directory('$home/.stardiaglink');
  }
  File get _idFile => File('${_dir.path}/wireguard.json');
  File get _confFile => File('${_dir.path}/sdl-wg0.conf');
  String get _myIp => (_room.text.isEmpty || _pub.isEmpty)
      ? '' : _virtualIp(_room.text.trim(), _pub);
  String get _payload => 'SDLWG1.' + base64Url.encode(utf8.encode(jsonEncode({
        'v': 3, 'room': _room.text.trim(), 'pub': _pub, 'ip': _myIp,
        'endpoint': _endpoint.text.trim(), 'port': _listenPort,
        'fallback': 'rustdesk-relay'})));
  @override void initState() { super.initState(); _load(); }
  @override void dispose() {
    _room.dispose(); _endpoint.dispose(); _peerIn.dispose(); super.dispose();
  }
  Future<void> _load() async {
    try {
      if (await _idFile.exists()) {
        final j = jsonDecode(await _idFile.readAsString()) as Map;
        _priv = '${j['priv'] ?? ''}'; _pub = '${j['pub'] ?? ''}';
        _room.text = '${j['room'] ?? ''}';
        _endpoint.text = '${j['endpoint'] ?? ''}';
        _peerPub = '${j['peerPub'] ?? ''}'; _peerIp = '${j['peerIp'] ?? ''}';
        _peerEp = '${j['peerEp'] ?? ''}';
      }
    } catch (_) {}
    if (_priv.isEmpty || _pub.isEmpty) _newIdentity(keepRoom: _room.text.isNotEmpty);
    if (_room.text.isEmpty) _room.text = _genRoom();
    if (_endpoint.text.isEmpty) {
      try {
        final ifs = await NetworkInterface.list(
            type: InternetAddressType.IPv4, includeLoopback: false);
        for (final i in ifs) {
          if (i.addresses.isNotEmpty) {
            _endpoint.text = '${i.addresses.first.address}:$_listenPort'; break;
          }
        }
      } catch (_) {}
    }
    await _save();
    if (mounted) setState(() => _msg =
        '密钥已就绪。把配对码发给对方，对方粘贴导入后互加 Peer 即可组网；'
        '公网直连需在路由器放行 UDP $_listenPort，否则自动走中继兜底。');
  }
  void _newIdentity({bool keepRoom = false}) {
    final b = _Wg.genPrivate();
    _priv = base64Encode(b); _pub = _Wg.publicFromPrivate(b);
    if (!keepRoom) _room.text = _genRoom();
    _peerPub = ''; _peerIp = ''; _peerEp = ''; _config = ''; _mode = '未配对';
  }
  Future<void> _save() async {
    try {
      await _dir.create(recursive: true);
      await _idFile.writeAsString(jsonEncode({
        'priv': _priv, 'pub': _pub, 'room': _room.text.trim(),
        'endpoint': _endpoint.text.trim(), 'peerPub': _peerPub,
        'peerIp': _peerIp, 'peerEp': _peerEp}));
      if (!Platform.isWindows) {
        await Process.run('chmod', ['600', _idFile.path]);
      }
    } catch (_) {}
  }
  void _say(String m) { if (mounted) setState(() => _msg = m); }
  Future<void> _copy(String t, String label) async {
    await Clipboard.setData(ClipboardData(text: t)); _say('已复制$label');
  }
  Future<void> _joinRoom() async {
    var r = _room.text.replaceAll(RegExp(r'[^A-Za-z0-9]'), '').toUpperCase();
    if (r.length < 4) { _say('房间码至少 4 位'); return; }
    if (r.length == 6) r = '${r.substring(0, 3)}-${r.substring(3)}';
    setState(() => _room.text = r);
    await _save();
    _say('已加入房间 $r，本机虚拟 IP $_myIp。重新把配对码发给对方。');
  }
  Future<void> _importPeer() async {
    try {
      var t = _peerIn.text.trim();
      if (t.startsWith('SDLWG1.')) t = t.substring(7);
      final j = jsonDecode(utf8.decode(
          base64Url.decode(base64Url.normalize(t)))) as Map;
      final pub = '${j['pub'] ?? ''}';
      if (base64Decode(pub).length != 32) throw '公钥长度不正确';
      final room = '${j['room'] ?? ''}';
      if (room.isNotEmpty) _room.text = room;
      _peerPub = pub; _peerEp = '${j['endpoint'] ?? ''}';
      _peerIp = '${j['ip'] ?? ''}';
      if (_peerIp.isEmpty) _peerIp = _virtualIp(_room.text.trim(), pub);
      if (_peerIp == _myIp) {
        final parts = _peerIp.split('.');
        parts[3] = '${(int.parse(parts[3]) % 250) + 2}';
        _peerIp = parts.join('.');
      }
      _mode = '已配对 · 待启动隧道';
      await _save(); await _makeConfig();
      _say('配对成功：对方虚拟 IP $_peerIp，Endpoint $_peerEp。'
          '点「启动隧道」后优先虚拟 IP 直连，失败自动中继兜底。');
    } catch (e) { _say('配对码无效：$e'); }
  }
  Future<void> _makeConfig() async {
    if (_peerPub.isEmpty) { _say('请先导入对方配对码'); return; }
    _config = '[Interface]\nPrivateKey = $_priv\nAddress = $_myIp/24\n'
        'ListenPort = $_listenPort\n\n[Peer]\nPublicKey = $_peerPub\n'
        'AllowedIPs = $_peerIp/32\n'
        '${_peerEp.isEmpty ? '' : 'Endpoint = $_peerEp\n'}'
        'PersistentKeepalive = 25\n';
    try {
      await _dir.create(recursive: true);
      await _confFile.writeAsString(_config);
      if (!Platform.isWindows) {
        await Process.run('chmod', ['600', _confFile.path]);
      }
    } catch (_) {}
    if (mounted) setState(() {});
  }
  Future<void> _tunnel(bool up) async {
    if (up) await _makeConfig();
    if (_config.isEmpty && up) return;
    setState(() => _busy = true);
    try {
      final r = Platform.isWindows
          ? await Process.run('wireguard',
              [up ? '/installtunnelservice' : '/uninstalltunnelservice',
               _confFile.path])
          : await Process.run('wg-quick', [up ? 'up' : 'down', _confFile.path]);
      _mode = up ? '隧道已启动 · 直连优先' : '隧道已停止';
      _say('WireGuard ${up ? '启动' : '停止'} exit=${r.exitCode} '
          '${r.stdout} ${r.stderr}'.trim());
    } catch (e) {
      _mode = '待系统 WireGuard · 中继兜底可用';
      _say('未检测到系统 WireGuard（$e）。配置已保存到 ${_confFile.path}，'
          '安装 WireGuard 后导入该配置即可；在此之前连接自动走中继兜底。');
    }
    if (mounted) setState(() => _busy = false);
  }
  Future<void> _probe() async {
    if (_peerIp.isEmpty) { _say('请先完成房间码配对'); return; }
    setState(() { _busy = true; _mode = '直连探测中…'; });
    try {
      final s = await Socket.connect(_peerIp, 21118,
          timeout: const Duration(seconds: 3));
      s.destroy();
      _mode = 'P2P 直连可用';
      _say('虚拟 IP $_peerIp:21118 直连成功，远程连接请填 $_peerIp（加密隧道内直连）。');
    } catch (_) {
      _mode = '直连未通 · 中继兜底';
      _say('虚拟 IP 直连未通（隧道未启动/对方未放行 UDP $_listenPort/NAT 受限），'
          '已自动切换中继兜底：照常用设备 ID 经中继连接，不影响使用。');
    }
    if (mounted) setState(() => _busy = false);
  }
  Widget _card(String title, List<Widget> kids) => Card(
        margin: const EdgeInsets.only(bottom: 12),
        child: Padding(padding: const EdgeInsets.all(16),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(title, style: const TextStyle(fontSize: 16,
                fontWeight: FontWeight.bold, color: _dark)),
            const SizedBox(height: 10), ...kids])),
      );
  @override Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: _pageBg,
      appBar: AppBar(backgroundColor: _titleBar, foregroundColor: Colors.white,
          title: const Text('P2P直连 · WireGuard加密组网')),
      body: ListView(padding: const EdgeInsets.all(16), children: [
        _card('状态：$_mode', [
          Text(_msg, style: const TextStyle(color: _dark)),
          const SizedBox(height: 8),
          SelectableText('本机虚拟 IP：$_myIp\n本机公钥：$_pub'),
        ]),
        _card('1 · 房间码配对', [
          Row(children: [
            Expanded(child: TextField(controller: _room,
                decoration: const InputDecoration(labelText: '房间码',
                    border: OutlineInputBorder()))),
            const SizedBox(width: 8),
            OutlinedButton(onPressed: () async {
              setState(() => _room.text = _genRoom()); await _save();
            }, child: const Text('生成房间码')),
            const SizedBox(width: 8),
            ElevatedButton(onPressed: _joinRoom, child: const Text('加入房间')),
          ]),
          const SizedBox(height: 12),
          TextField(controller: _endpoint, onChanged: (_) => _save(),
              decoration: const InputDecoration(
                  labelText: '本机 Endpoint（公网IP/域名:51820，局域网已自动填）',
                  border: OutlineInputBorder())),
          const SizedBox(height: 12),
          const Text('我的配对码（发给对方）：'),
          SelectableText(_payload),
          Align(alignment: Alignment.centerRight, child: TextButton.icon(
              onPressed: () => _copy(_payload, '配对码'),
              icon: const Icon(Icons.copy), label: const Text('复制配对码'))),
          TextField(controller: _peerIn, maxLines: 3,
              decoration: const InputDecoration(
                  labelText: '粘贴对方配对码', border: OutlineInputBorder())),
          const SizedBox(height: 8),
          ElevatedButton.icon(onPressed: _importPeer,
              icon: const Icon(Icons.link), label: const Text('配对导入')),
          if (_peerPub.isNotEmpty) ...[
            const SizedBox(height: 8),
            SelectableText('对方虚拟 IP：$_peerIp\n对方公钥：$_peerPub\n对方 Endpoint：$_peerEp'),
          ],
        ]),
        _card('2 · 加密隧道（虚拟IP直连优先 · 中继兜底）', [
          Wrap(spacing: 8, runSpacing: 8, children: [
            ElevatedButton.icon(onPressed: _busy ? null : _makeConfig,
                icon: const Icon(Icons.description), label: const Text('生成配置')),
            ElevatedButton.icon(onPressed: _busy ? null : () => _tunnel(true),
                icon: const Icon(Icons.play_arrow), label: const Text('启动隧道')),
            OutlinedButton.icon(onPressed: _busy ? null : () => _tunnel(false),
                icon: const Icon(Icons.stop), label: const Text('停止隧道')),
            ElevatedButton.icon(onPressed: _busy ? null : _probe,
                icon: const Icon(Icons.speed),
                label: const Text('直连探测（失败中继兜底）')),
            OutlinedButton.icon(onPressed: () => _copy(_peerIp, '对方虚拟IP'),
                icon: const Icon(Icons.content_copy),
                label: const Text('复制对方虚拟IP')),
          ]),
          if (_config.isNotEmpty) ...[
            const SizedBox(height: 12),
            SelectableText(_config),
            Align(alignment: Alignment.centerRight, child: TextButton.icon(
                onPressed: () => _copy(_config, 'WireGuard配置'),
                icon: const Icon(Icons.copy), label: const Text('复制配置'))),
          ],
          const SizedBox(height: 8),
          const Text('说明：密钥为本机自动生成的 X25519/WireGuard 密钥对，私钥仅存本机；'
              '双方同房间码互导配对码后，虚拟 IP（10.66.x.x/24）即加密直连地址；'
              '直连不通时自动回落现有 ID/中继连接。',
              style: TextStyle(color: _dark)),
        ]),
        _card('密钥管理', [
          OutlinedButton.icon(onPressed: () async {
            setState(() => _newIdentity(keepRoom: true)); await _save();
            _say('已重新生成密钥，需重新与对方互导配对码。');
          }, icon: const Icon(Icons.key), label: const Text('重新生成密钥')),
        ]),
      ]),
    );
  }
}
