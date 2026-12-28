
import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'diag_hardware_mapping.dart';
const _titleBar=Color(0xFF0A1F44); const _pageBg=Color(0xFFF2F6FB);
const _primary=Color(0xFF006FCC); const _dark=Color(0xFF12233F);
class _Entry{int port;String detail;bool selected=false;String status='未映射';_Entry(this.port,this.detail);}
class _Forwarder{
  static final Map<int,ServerSocket> servers={};
  static final Map<int,int> conns={};
  static final Map<int,String> targets={};
  static Future<void> start(int port,String host,void Function() onChange)async{
    if(servers.containsKey(port))return;
    final srv=await ServerSocket.bind(InternetAddress.loopbackIPv4,port);
    servers[port]=srv;conns[port]=0;targets[port]=host;
    srv.listen((client)async{
      conns[port]=(conns[port]??0)+1;onChange();
      try{final up=await Socket.connect(host,port,timeout:const Duration(seconds:8));
        client.listen(up.add,onDone:()=>up.destroy(),onError:(_)=>up.destroy());
        up.listen(client.add,onDone:()=>client.destroy(),onError:(_)=>client.destroy());
      }catch(_){client.destroy();}
    });
  }
  static Future<void> stop(int port)async{await servers.remove(port)?.close();targets.remove(port);}
}
class DiagHardwarePage extends StatefulWidget{const DiagHardwarePage({super.key});@override State<DiagHardwarePage> createState()=>_State();}
class _State extends State<DiagHardwarePage>{
  final _target=TextEditingController(text:'10.126.126.1');
  List<_Entry> _entries=[];bool _scanning=false;bool _peer=false;String _msg='';DiagHardwareConfig? _cfg;
  @override void initState(){super.initState();_init();}
  Future<void> _init()async{try{_cfg=await DiagHardwareConfig.load();_target.text=_cfg!.remoteIP;}catch(_){} _scan();}
  @override void dispose(){_target.dispose();super.dispose();}
  Future<void> _saveTarget()async{final c=_cfg;if(c==null)return;try{await DiagHardwareConfig.save(DiagHardwareConfig(networkName:c.networkName,networkSecret:c.networkSecret,localIP:c.localIP,remoteIP:_target.text.trim(),ports:c.ports,autoStart:c.autoStart));}catch(_){}}
  Future<void> _scan()async{
    setState((){_scanning=true;_msg=_peer?'正在扫描被控端开放端口…':'正在扫描本机 TCP 监听端口…';});
    try{final list=_peer?await _scanPeer():await _scanLocal();
      for(final e in list){if(_Forwarder.servers.containsKey(e.port)){e.selected=true;e.status=_status(e.port);}}
      if(mounted)setState((){_entries=list;_msg='扫描完成：共 ${list.length} 个开放端口，勾选即映射到本机同端口';});
    }catch(e){if(mounted)setState(()=>_msg='扫描失败：$e');}
    if(mounted)setState(()=>_scanning=false);
  }
  String _status(int p)=>'映射中 127.0.0.1:$p → ${_Forwarder.targets[p]}:$p · 连接 ${_Forwarder.conns[p]??0}';
  Future<List<_Entry>> _scanLocal()async{
    ProcessResult r;
    if(Platform.isWindows){r=await Process.run('netstat',['-ano','-p','TCP']);}
    else if(Platform.isMacOS){r=await Process.run('lsof',['-nP','-iTCP','-sTCP:LISTEN']);}
    else{r=await Process.run('ss',['-tlnp']);if(r.exitCode!=0)r=await Process.run('netstat',['-tlnp']);}
    final map=<int,_Entry>{};
    for(final line in r.stdout.toString().split('\n')){
      if(!line.toUpperCase().contains('LISTEN'))continue;
      final m=RegExp(r'[:.](\d{1,5})\s').firstMatch(line+' ');
      if(m==null)continue;final port=int.parse(m.group(1)!);
      if(port<1||port>65535)continue;
      map.putIfAbsent(port,()=>_Entry(port,'本机监听 · ${line.trim()}'));
    }
    return map.values.toList()..sort((a,b)=>a.port.compareTo(b.port));
  }
  Future<List<_Entry>> _scanPeer()async{
    final host=_target.text.trim();final found=<_Entry>[];
    for(int base=1;base<=10000;base+=256){
      final batch=<Future<void>>[];
      for(int p=base;p<base+256&&p<=10000;p++){
        batch.add(()async{try{final s=await Socket.connect(host,p,timeout:const Duration(milliseconds:250));s.destroy();found.add(_Entry(p,'被控端 $host 开放'));}catch(_){}}());
      }
      await Future.wait(batch);
      if(mounted)setState(()=>_msg='正在扫描被控端 $host：已扫 ${base+255>10000?10000:base+255}/10000，发现 ${found.length} 个');
    }
    return found..sort((a,b)=>a.port.compareTo(b.port));
  }
  Future<void> _toggle(_Entry e,bool on)async{
    if(on){setState(()=>e.status='正在映射…');
      try{await _saveTarget();await _Forwarder.start(e.port,_target.text.trim(),(){if(mounted)setState(()=>e.status=_status(e.port));});
        setState((){e.selected=true;e.status=_status(e.port);});
      }catch(err){setState((){e.selected=false;e.status='映射失败：$err（本机同端口可能已被监听占用）';});}
    }else{await _Forwarder.stop(e.port);setState((){e.selected=false;e.status='已停止';});}
  }
  @override Widget build(BuildContext context){
    return Scaffold(backgroundColor:_pageBg,body:Column(children:[
      Container(width:double.infinity,color:_titleBar,padding:const EdgeInsets.fromLTRB(20,16,20,16),child:const Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
        Text('端口映射',style:TextStyle(color:Colors.white,fontSize:22,fontWeight:FontWeight.bold)),
        SizedBox(height:4),Text('自动扫描开放端口，勾选后映射到本机同端口（TCP 转发）',style:TextStyle(color:Color(0xFFBFD6F2),fontSize:13))])),
      Padding(padding:const EdgeInsets.all(16),child:Card(elevation:1,shape:RoundedRectangleBorder(borderRadius:BorderRadius.circular(14)),child:Padding(padding:const EdgeInsets.all(14),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
        Row(children:[
          ChoiceChip(label:const Text('本机监听'),selected:!_peer,onSelected:_scanning?null:(_){setState(()=>_peer=false);_scan();}),
          const SizedBox(width:8),
          ChoiceChip(label:const Text('被控端开放'),selected:_peer,onSelected:_scanning?null:(_){setState(()=>_peer=true);_scan();}),
          const SizedBox(width:16),
          Expanded(child:TextField(controller:_target,decoration:const InputDecoration(labelText:'被控端地址（转发目标）',isDense:true,border:OutlineInputBorder()))),
          const SizedBox(width:12),
          ElevatedButton.icon(onPressed:_scanning?null:_scan,style:ElevatedButton.styleFrom(backgroundColor:_primary,foregroundColor:Colors.white,shape:RoundedRectangleBorder(borderRadius:BorderRadius.circular(10))),icon:const Icon(Icons.refresh,size:18),label:Text(_scanning?'扫描中':'重新扫描')),
        ]),
        const SizedBox(height:10),
        Row(children:[if(_scanning)const SizedBox(width:16,height:16,child:CircularProgressIndicator(strokeWidth:2)),if(_scanning)const SizedBox(width:8),Expanded(child:Text(_msg,style:const TextStyle(color:_dark,fontSize:13)))]),
      ])))),
      Expanded(child:_entries.isEmpty?Center(child:Text(_scanning?'扫描中…':'未扫描到开放端口',style:const TextStyle(color:_dark))):ListView.builder(padding:const EdgeInsets.fromLTRB(16,0,16,16),itemCount:_entries.length,itemBuilder:(c,i){final e=_entries[i];
        return Card(elevation:1,margin:const EdgeInsets.only(bottom:10),shape:RoundedRectangleBorder(borderRadius:BorderRadius.circular(14)),child:CheckboxListTile(
          value:e.selected,activeColor:_primary,controlAffinity:ListTileControlAffinity.leading,
          onChanged:(v)=>_toggle(e,v??false),
          title:Text('${e.port}',style:const TextStyle(color:_dark,fontSize:20,fontWeight:FontWeight.bold)),
          subtitle:Text('${e.detail}\n${e.status}',style:TextStyle(color:e.selected?const Color(0xFF0B7A3E):const Color(0xFF5A6B82),fontSize:12)),
          secondary:Icon(e.selected?Icons.link:Icons.link_off,color:e.selected?_primary:Colors.grey),
        ));})),
    ]));
  }
}
