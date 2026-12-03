"""Prints a Grafana dashboard for YTGate's metrics, ready for POST /api/dashboards/db.

    GRAFANA_DS_UID=<prometheus datasource uid> YTGATE_URL=http://<ytgate ip>/ \
      python3 deploy/grafana-dashboard.py > dashboard.json
"""
import json, os
DS={"type":"prometheus","uid":os.environ.get("GRAFANA_DS_UID","prometheus")}
YTGATE_URL=os.environ.get("YTGATE_URL","http://ytgate.lan/")
pid=[0]
def P(kind,title,x,y,w,h,targets,**kw):
    pid[0]+=1
    p={"id":pid[0],"type":kind,"title":title,"datasource":DS,"gridPos":{"x":x,"y":y,"w":w,"h":h},
       "targets":[dict(datasource=DS,refId=chr(65+i),**t) for i,t in enumerate(targets)]}
    p.update(kw); return p
def T(expr,legend="",instant=False):
    t={"expr":expr,"legendFormat":legend}
    if instant: t.update(instant=True,range=False)
    return t
def merge(a,b):
    out=dict(a); out.update(b); return out
def statname(color="text"):
    return {"options":{"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"textMode":"name","colorMode":"background" if color!="text" else "none","graphMode":"none","justifyMode":"center"},
            "fieldConfig":{"defaults":{"color":{"mode":"fixed","fixedColor":color}},"overrides":[]}}
panels=[
 P("stat","Salida de YouTube",0,0,4,4,[T('ytgate_exit_path == 1','{{path}}',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"textMode":"name","colorMode":"background","graphMode":"none","justifyMode":"center"},
   fieldConfig={"defaults":{"color":{"mode":"fixed","fixedColor":"gray"}},"overrides":[
     {"matcher":{"id":"byName","options":"relay"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#5c6fd6"}},{"id":"displayName","value":"Por relay"}]},
     {"matcher":{"id":"byName","options":"vpn"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#2bb39b"}},{"id":"displayName","value":"Por NordVPN"}]},
     {"matcher":{"id":"byName","options":"direct"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#e8722e"}},{"id":"displayName","value":"Directo por España"}]}]}),
 P("stat","VPN",4,0,4,4,[T('ytgate_state == 1','{{state}}',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"textMode":"name","colorMode":"background","graphMode":"none","justifyMode":"center"},
   fieldConfig={"defaults":{"color":{"mode":"fixed","fixedColor":"blue"}},"overrides":[
     {"matcher":{"id":"byName","options":"connected"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"green"}},{"id":"displayName","value":"Conectada"}]},
     {"matcher":{"id":"byName","options":"connecting"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"yellow"}},{"id":"displayName","value":"Conectando"}]},
     {"matcher":{"id":"byName","options":"fallback"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"orange"}},{"id":"displayName","value":"Caída"}]},
     {"matcher":{"id":"byName","options":"disconnected"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"red"}},{"id":"displayName","value":"Desconectada"}]},
     {"matcher":{"id":"byName","options":"standby"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#5c6fd6"}},{"id":"displayName","value":"En reserva"}]}]}),
 P("stat","Servidor",8,0,4,4,[T('ytgate_vpn_server_info','{{server}} · {{city}}',True)],**statname()),
 P("stat","País (VPN o directo)",12,0,3,4,[T('ytgate_exit_info and on() (ytgate_exit_path{path="relay"} == 0)','{{geo_country}}',True),
   T('ytgate_exit_path{path="relay"} == 1','por relay',True)],
   **merge(statname(),{"fieldConfig":{"defaults":{"noValue":"por relay","color":{"mode":"fixed","fixedColor":"text"}},"overrides":[]}})),
 P("stat","Relay o IP de salida",15,0,3,4,[
   T('ytgate_relay_active == 1 and on() (ytgate_exit_path{path="relay"} == 1)','{{relay}}',True),
   T('ytgate_exit_info and on() (ytgate_exit_path{path="relay"} == 0)','{{ip}}',True)],**statname()),
 P("stat","Carga del servidor",18,0,3,4,[T('ytgate_vpn_server_load_percent','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"value","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"unit":"percent","min":0,"max":100,"thresholds":{"mode":"absolute","steps":[{"color":"green","value":None},{"color":"yellow","value":60},{"color":"red","value":80}]}},"overrides":[]}),
 P("stat","Último handshake",21,0,3,4,[T('ytgate_handshake_age_seconds','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"value","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"unit":"s","decimals":0,"noValue":"—","thresholds":{"mode":"absolute","steps":[{"color":"green","value":None},{"color":"yellow","value":150},{"color":"red","value":180}]}},"overrides":[]}),
 P("timeseries","Tráfico de YouTube",0,4,16,9,[
   T('sum by (path) (rate(ytgate_traffic_bytes_total{direction="rx"}[2m])) * 8','Bajada {{path}}'),
   T('sum by (path) (rate(ytgate_traffic_bytes_total{direction="tx"}[2m])) * -8','Subida {{path}}')],
   fieldConfig={"defaults":{"unit":"bps","custom":{"fillOpacity":15,"lineWidth":1,"showPoints":"never"}},"overrides":[
     {"matcher":{"id":"byRegexp","options":".*vpn"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#2bb39b"}}]},
     {"matcher":{"id":"byRegexp","options":".*direct"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#e8722e"}}]},
     {"matcher":{"id":"byRegexp","options":".*relay"},"properties":[{"id":"color","value":{"mode":"fixed","fixedColor":"#5c6fd6"}}]}]},
   options={"legend":{"displayMode":"list","placement":"bottom"},"tooltip":{"mode":"multi"}}),
 P("stat","Hoy",16,4,8,9,[
   T('sum by (path) (increase(ytgate_traffic_bytes_total{direction="rx"}[24h]))','{{path}}',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"value","graphMode":"none","textMode":"value_and_name","orientation":"horizontal"},
   fieldConfig={"defaults":{"unit":"bytes","decimals":1},"overrides":[
     {"matcher":{"id":"byName","options":"vpn"},"properties":[{"id":"displayName","value":"Bajado por VPN (24 h)"},{"id":"color","value":{"mode":"fixed","fixedColor":"#2bb39b"}}]},
     {"matcher":{"id":"byName","options":"direct"},"properties":[{"id":"displayName","value":"Bajado directo por España (24 h)"},{"id":"color","value":{"mode":"fixed","fixedColor":"#e8722e"}}]},
     {"matcher":{"id":"byName","options":"relay"},"properties":[{"id":"displayName","value":"Bajado por relay (24 h)"},{"id":"color","value":{"mode":"fixed","fixedColor":"#5c6fd6"}}]}]}),
 P("state-timeline","Salida de YouTube",0,13,24,4,[T('ytgate_exit_path','{{path}}')],
   options={"showValue":"never","mergeValues":True,"rowHeight":0.8,"legend":{"showLegend":False}},
   fieldConfig={"defaults":{"color":{"mode":"thresholds"},"thresholds":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"gray","value":1}]},
     "mappings":[{"type":"value","options":{"0":{"text":" "},"1":{"text":"en uso"}}}]},"overrides":[
     {"matcher":{"id":"byName","options":"relay"},"properties":[{"id":"displayName","value":"Por relay"},{"id":"thresholds","value":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"#5c6fd6","value":1}]}}]},
     {"matcher":{"id":"byName","options":"vpn"},"properties":[{"id":"displayName","value":"Por NordVPN"},{"id":"thresholds","value":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"#2bb39b","value":1}]}}]},
     {"matcher":{"id":"byName","options":"direct"},"properties":[{"id":"displayName","value":"Directo por España"},{"id":"thresholds","value":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"#e8722e","value":1}]}}]}]}),
 P("timeseries","Carga del servidor y servidor en uso",0,17,12,8,[
   T('ytgate_vpn_server_load_percent * on(instance) group_left(server) ytgate_vpn_server_info','{{server}}')],
   fieldConfig={"defaults":{"unit":"percent","min":0,"max":100,"custom":{"lineWidth":2,"showPoints":"never","fillOpacity":10,"thresholdsStyle":{"mode":"line+area"}},
     "thresholds":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"red","value":80}]}},"overrides":[]}),
 P("timeseries","Conexiones y dispositivos",12,17,12,8,[
   T('ytgate_open_connections','Conexiones abiertas'),T('ytgate_active_clients','Dispositivos (10 min)')],
   fieldConfig={"defaults":{"decimals":0,"custom":{"lineWidth":1,"showPoints":"never","fillOpacity":10}},"overrides":[]}),
 P("bargauge","Bajada por dispositivo (ventana de 10 min)",0,25,8,7,[
   T('sort_desc(ytgate_client_traffic_bytes{direction="rx"})','{{client}}',True)],
   options={"orientation":"horizontal","displayMode":"basic","reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False}},
   fieldConfig={"defaults":{"unit":"bytes","color":{"mode":"fixed","fixedColor":"#2bb39b"}},"overrides":[]}),
 P("stat","Primero en el orden de salida",8,25,4,7,[T('ytgate_priority_rank == 1','{{step}}',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"textMode":"name","colorMode":"background","graphMode":"none","justifyMode":"center"},
   fieldConfig={"defaults":{"color":{"mode":"fixed","fixedColor":"#5c6fd6"}},"overrides":[
     {"matcher":{"id":"byName","options":"relay"},"properties":[{"id":"displayName","value":"Relay SNI"}]},
     {"matcher":{"id":"byName","options":"nordvpn"},"properties":[{"id":"displayName","value":"NordVPN"},{"id":"color","value":{"mode":"fixed","fixedColor":"#2bb39b"}}]}]}),
 P("stat","Cambios automáticos",12,25,4,7,[T('increase(ytgate_auto_switches_total[24h])','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"none","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"decimals":0,"displayName":"últimas 24 h"},"overrides":[]}),
 P("stat","Cambio automático",16,25,4,7,[T('ytgate_auto_switch_enabled','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"mappings":[{"type":"value","options":{"0":{"text":"Apagado","color":"gray"},"1":{"text":"Activado","color":"green"}}}]},"overrides":[]}),
 P("stat","AdGuard Home",20,25,4,3,[T('ytgate_adguard_sync_success{kind="adguard-home"}','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"noValue":"Apagado","mappings":[{"type":"value","options":{"0":{"text":"Error","color":"orange"},"1":{"text":"Sincronizado","color":"green"}}}]},"overrides":[]}),
 P("stat","AdGuard DNS",20,28,4,4,[T('ytgate_adguard_sync_success{kind="adguard-dns"}','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"noValue":"Apagado","mappings":[{"type":"value","options":{"0":{"text":"Error","color":"orange"},"1":{"text":"Sincronizado","color":"green"}}}]},"overrides":[]}),
]
panels += [
 {"id":100,"type":"row","title":"Relays SNI","collapsed":False,"gridPos":{"x":0,"y":32,"w":24,"h":1},"panels":[]},
 P("stat","Relay en uso",0,33,6,4,[T('ytgate_relay_active == 1','{{relay}}',True)],**statname("#5c6fd6")),
 P("stat","Relays disponibles",6,33,4,4,[T('sum(ytgate_relay_usable)','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"decimals":0,"thresholds":{"mode":"absolute","steps":[{"color":"red","value":None},{"color":"orange","value":1},{"color":"green","value":2}]}},"overrides":[]}),
 P("stat","Relays activados",10,33,4,4,[T('ytgate_relay_enabled','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"mappings":[{"type":"value","options":{"0":{"text":"No","color":"gray"},"1":{"text":"Sí","color":"green"}}}]},"overrides":[]}),
 P("stat","CAPTCHA de Google",14,33,5,4,[T('sum(ytgate_relay_captcha)','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"background","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"decimals":0,"displayName":"relays con CAPTCHA","thresholds":{"mode":"absolute","steps":[{"color":"green","value":None},{"color":"red","value":1}]}},"overrides":[]}),
 P("stat","Cambios a uno más rápido",19,33,5,4,[T('increase(ytgate_relay_switches_total[24h])','',True)],
   options={"reduceOptions":{"calcs":["lastNotNull"],"fields":"","values":False},"colorMode":"none","graphMode":"none","textMode":"value"},
   fieldConfig={"defaults":{"decimals":0,"displayName":"últimas 24 h"},"overrides":[]}),
 P("timeseries","Velocidad medida por relay",0,37,12,8,[T('ytgate_relay_speed_bytes_per_second * 8','{{relay}}')],
   fieldConfig={"defaults":{"unit":"bps","min":0,"custom":{"lineWidth":2,"showPoints":"always","pointSize":4,"spanNulls":True,"fillOpacity":0}},"overrides":[]}),
 P("timeseries","Latencia por relay (TCP + TLS)",12,37,12,8,[T('ytgate_relay_latency_seconds','{{relay}}')],
   fieldConfig={"defaults":{"unit":"s","min":0,"custom":{"lineWidth":1,"showPoints":"never","fillOpacity":0}},"overrides":[]}),
 P("state-timeline","Relay en uso y disponibles",0,45,24,6,[T('ytgate_relay_active','en uso {{relay}}'),T('ytgate_relay_usable','disponible {{relay}}')],
   options={"showValue":"never","mergeValues":True,"rowHeight":0.8,"legend":{"showLegend":False}},
   fieldConfig={"defaults":{"color":{"mode":"thresholds"},"thresholds":{"mode":"absolute","steps":[{"color":"transparent","value":None},{"color":"#5c6fd6","value":1}]},
     "mappings":[{"type":"value","options":{"0":{"text":" "},"1":{"text":"sí"}}}]},"overrides":[]}),
]
dash={"uid":"ytgate","title":"YTGate · YouTube por relay y NordVPN","tags":["ytgate","nas"],"timezone":"browser",
      "refresh":"30s","time":{"from":"now-6h","to":"now"},"schemaVersion":39,"panels":panels,
      "links":[{"title":"Abrir YTGate","type":"link","url":YTGATE_URL,"targetBlank":True}]}
print(json.dumps({"dashboard":dash,"overwrite":True,"message":"ytgate dashboard"}))
