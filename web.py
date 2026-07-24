#!/usr/bin/env python3
"""Local web and JSON API for the Bluetooth Mesh light."""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from controller import PersistentLampController

ROOT = Path(__file__).resolve().parent
CONTROLLER: PersistentLampController | None = None

HTML = r"""<!doctype html>
<html lang="en" class="dark">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>KURV-BK</title>
<style>
/* light theme */
:root{--bg:#f4f2ed;--ink:#26241f;--mute:#a6a293;--line:#cbc6ba;--line-hi:#b4afa2;--accent:#8a7d5f;--shade:40,40,40;--bad:#c65f5b;
  color-scheme:light;font-family:"Helvetica Neue",Arial,system-ui,sans-serif}
/* dark theme = exact inverse of each light colour */
:root.dark{--bg:#0b0d12;--ink:#d9dbe0;--mute:#595d6c;--line:#343945;--line-hi:#4b505d;--accent:#7582a0;--shade:215,215,215;--bad:#d9736f;
  color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100svh;background:var(--bg);color:var(--ink);display:grid;place-items:center;transition:background .28s ease,color .28s ease}
.panel{width:min(100%,430px);padding:50px 40px}
.head{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:44px;gap:14px}
.head-r{display:flex;align-items:center;gap:12px}
.tag{font-size:.6rem;letter-spacing:.3em;color:var(--mute);text-transform:uppercase}
.toggle{border:1px solid var(--line);background:transparent;color:var(--mute);border-radius:20px;padding:7px 13px;
  font:inherit;font-size:.56rem;letter-spacing:.2em;text-transform:uppercase;cursor:pointer;transition:.15s}
.toggle:hover{color:var(--accent);border-color:var(--accent)}
h1{margin:0;font-size:1.5rem;font-weight:300;letter-spacing:-.01em}
.readline{display:flex;align-items:baseline;gap:12px}
.readout{font-size:5.6rem;font-weight:200;line-height:.82;letter-spacing:-.06em}
.readout small{font-size:1.2rem;color:var(--mute)}
.sub{font-size:.6rem;letter-spacing:.26em;text-transform:uppercase;color:var(--mute);padding-bottom:14px}
.ruler{position:relative;height:60px;margin:26px 0 40px;cursor:ew-resize;touch-action:none;user-select:none;-webkit-user-select:none}
.ruler:focus-within{outline:2px solid var(--accent);outline-offset:8px;border-radius:2px}
.shade{position:absolute;top:-8px;bottom:-8px;left:47%;right:0;z-index:0;pointer-events:none;border-radius:5px;
  background:linear-gradient(90deg,rgba(var(--shade),.03),rgba(var(--shade),.15));transition:left .12s ease,right .12s ease,background .28s}
:root.dark .shade{background:linear-gradient(90deg,rgba(var(--shade),.15),rgba(var(--shade),.03))}
.ticks{position:absolute;inset:0;z-index:1;display:flex;justify-content:space-between;align-items:flex-end;pointer-events:none}
.ticks i{width:1px;height:10px;background:var(--line);border-radius:1px;transition:background .28s}
.ticks i.major{height:22px;background:var(--line-hi)}
.ticks i.quarter{height:32px;background:var(--line-hi)}
.cursor{position:absolute;bottom:-6px;width:2px;height:42px;background:var(--ink);left:47%;transform:translateX(-1px);z-index:2;transition:left .12s,background .28s}
.ruler.dragging .cursor{transition:background .28s}.ruler.dragging .shade{transition:background .28s}
input[type=range]{position:absolute;inset:0;z-index:3;width:100%;-webkit-appearance:none;appearance:none;background:transparent;margin:0;opacity:0;pointer-events:none}
.row{display:flex;gap:0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);transition:border-color .28s}
.row button{flex:1;min-height:56px;border:0;border-right:1px solid var(--line);background:transparent;color:var(--ink);
  font:400 .66rem/1 inherit;letter-spacing:.22em;text-transform:uppercase;cursor:pointer;transition:.15s}
.row button:last-child{border-right:0}.row button:hover,.row button.active{background:var(--ink);color:var(--bg)}
.presets{display:flex;justify-content:space-between;margin-top:24px}
.presets button{background:0;border:0;color:var(--mute);font:400 .64rem/1 inherit;letter-spacing:.2em;text-transform:uppercase;cursor:pointer;padding:0}
.presets button:hover{color:var(--accent)}
button:disabled,input:disabled{opacity:.5;cursor:wait}
.status{margin-top:34px;font-size:.64rem;letter-spacing:.22em;text-transform:uppercase;color:var(--mute)}
.status::before{content:"— "}.status.ok{color:var(--accent)}.status.bad{color:var(--bad)}
@media (pointer:coarse){.ruler{height:76px;margin:22px 0 36px}.row button{min-height:62px}.presets button{padding:10px 0}}
@media (max-width:480px){.panel{padding:36px 26px}.head{margin-bottom:38px}.readout{font-size:5rem}}
</style>
</head>
<body><main class="panel">
<header class="head"><h1>KURV-BK</h1>
  <div class="head-r"><button class="toggle" id="theme">Light</button></div>
</header>
<div class="readline"><div class="readout"><span id="v">—</span><small>%</small></div><div class="sub">Brightness</div></div>
<div class="ruler" aria-label="Dimming control">
  <div class="shade" id="shade"></div>
  <div class="ticks" id="ticks"></div>
  <div class="cursor" id="cursor"></div>
  <input id="brightness" type="range" min="0" max="100" value="50" aria-label="Brightness">
</div>
<div class="row" aria-label="Power controls"><button data-power="1">On</button><button data-power="0">Off</button></div>
<div class="presets"><button data-preset="10">Low 10</button><button data-preset="100">Max 100</button></div>
<div id="status" class="status">Connecting</div>
</main>
<script>
const html=document.documentElement,statusEl=document.getElementById('status'),slider=document.getElementById('brightness'),
  v=document.getElementById('v'),shade=document.getElementById('shade'),cursor=document.getElementById('cursor'),
  ruler=document.querySelector('.ruler'),ticksEl=document.getElementById('ticks'),themeBtn=document.getElementById('theme');
let lampOn=false;
const N=41;
for(let i=0;i<N;i++){const el=document.createElement('i');if(i%5===0)el.classList.add('major');if(i===10||i===20||i===30)el.classList.add('quarter');ticksEl.appendChild(el)}
function busy(x){document.querySelectorAll('button,input').forEach(e=>e.disabled=x)}
function status(t,ok=true){statusEl.textContent=t;statusEl.className='status '+(ok?'ok':'bad')}
function setActive(){document.querySelector('[data-power="1"]').classList.toggle('active',lampOn);document.querySelector('[data-power="0"]').classList.toggle('active',!lampOn)}
function draw(l){v.textContent=l;cursor.style.left=l+'%';
  if(html.classList.contains('dark')){shade.style.left='0';shade.style.right=(100-l)+'%'}
  else{shade.style.right='0';shade.style.left=l+'%'}
  setActive()}
themeBtn.onclick=()=>{const dark=html.classList.toggle('dark');themeBtn.textContent=dark?'Light':'Dark';draw(Number(slider.value))};
async function request(url,options){busy(true);try{const r=await fetch(url,options),j=await r.json();if(!r.ok)throw Error(j.error||'request failed');return j}finally{busy(false)}}
const post=(url,body)=>request(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
async function refresh(){try{const j=await request('/api/state');lampOn=j.on;slider.value=j.brightness;draw(j.brightness);status('Lamp '+(j.on?'on':'off')+' / level '+j.brightness+'%')}catch(e){status(e.message,false)}}
async function power(on){try{await post('/api/power',{on});lampOn=on;draw(Number(slider.value));status('Lamp '+(on?'on':'off'))}catch(e){status(e.message,false)}}
async function preset(level){try{await post('/api/power',{on:true});lampOn=true;const j=await post('/api/brightness',{value:level});slider.value=j.brightness;draw(j.brightness);status('Lamp on / preset '+j.brightness+'%')}catch(e){status(e.message,false)}}
let timer,dragPointer=null;
function pointToLevel(e){const rect=ruler.getBoundingClientRect(),x=e.clientX-rect.left;
  return Math.round(Math.max(0,Math.min(1,x/rect.width))*100)}
function previewPointer(e){slider.value=pointToLevel(e);draw(Number(slider.value))}
function finishDrag(e){if(e.pointerId!==dragPointer)return;dragPointer=null;ruler.classList.remove('dragging');
  clearTimeout(timer);setBrightness()}
ruler.addEventListener('pointerdown',e=>{if(slider.disabled)return;dragPointer=e.pointerId;ruler.classList.add('dragging');
  ruler.setPointerCapture(e.pointerId);slider.focus({preventScroll:true});clearTimeout(timer);previewPointer(e)});
ruler.addEventListener('pointermove',e=>{if(e.pointerId===dragPointer)previewPointer(e)});
ruler.addEventListener('pointerup',finishDrag);ruler.addEventListener('pointercancel',finishDrag);
slider.oninput=()=>{draw(Number(slider.value));clearTimeout(timer);timer=setTimeout(setBrightness,220)};
async function setBrightness(){try{const j=await post('/api/brightness',{value:Number(slider.value)});draw(j.brightness);status('Level set / '+j.brightness+'%')}catch(e){status(e.message,false)}}
document.querySelectorAll('[data-power]').forEach(b=>b.onclick=()=>power(b.dataset.power==='1'));
document.querySelectorAll('[data-preset]').forEach(b=>b.onclick=()=>preset(Number(b.dataset.preset)));
draw(50);refresh();
</script></body></html>"""


def state() -> dict:
    assert CONTROLLER is not None
    cached = CONTROLLER.cached_state()
    if cached["on"] is None or cached["brightness"] is None:
        cached = CONTROLLER.call("state")
    else:
        CONTROLLER.refresh_background()
    return {"on": cached["on"], "brightness": cached["brightness"]}


class Handler(BaseHTTPRequestHandler):
    server_version = "MeshControl/1.0"

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} - {fmt % args}")

    def send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload).encode()
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/state":
            try:
                self.send_json(200, state())
            except Exception as exc:
                self.send_json(503, {"error": str(exc)})
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self.read_json()
            if path == "/api/power":
                on = data.get("on")
                if not isinstance(on, bool):
                    raise ValueError("'on' must be true or false")
                assert CONTROLLER is not None
                self.send_json(200, CONTROLLER.call("power", on))
                return
            if path == "/api/brightness":
                value = data.get("value")
                if not isinstance(value, (int, float)) or not 0 <= value <= 100:
                    raise ValueError("'value' must be between 0 and 100")
                assert CONTROLLER is not None
                self.send_json(200, CONTROLLER.call("brightness", value))
                return
            self.send_json(404, {"error": "not found"})
        except ValueError as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception as exc:
            self.send_json(503, {"error": str(exc)})


def main():
    global CONTROLLER
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    CONTROLLER = PersistentLampController(ROOT / "mesh.json")
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Mesh web interface: http://{args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
