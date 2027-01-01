/* NetOps — runs the player's Python code (Pyodide, served from this site) in a worker:
   the page stays responsive, and a runaway loop is stopped by terminating the worker. */
import { loadPyodide } from './pyodide.mjs';
let py = null;
const ready = loadPyodide({ indexURL: new URL('./', import.meta.url).href, stdout: () => {}, stderr: () => {} }).then(p => { py = p; postMessage({ ready: true }); })
  .catch(e => postMessage({ fatal: String(e && e.message || e) }));
const HARNESS = `
import sys, io, json, traceback
def __netops_run(code, tests):
    out = io.StringIO(); res = []; err = None
    ns = {'__name__': '__main__'}
    old = sys.stdout; sys.stdout = out
    try:
        exec(compile(code, 'solution.py', 'exec'), ns)
    except Exception:
        tb = traceback.format_exc().splitlines()
        err = '\\n'.join(tb[-4:])
    finally:
        sys.stdout = old
    for name, t in tests:
        if err:
            res.append([name, False, 'kod işə düşmədi']); continue
        g = dict(ns)
        try:
            exec(compile(t, 'test', 'exec'), g); res.append([name, True, ''])
        except AssertionError as e:
            res.append([name, False, str(e) or 'nəticə gözləniləndən fərqlidir'])
        except Exception as e:
            res.append([name, False, type(e).__name__ + ': ' + str(e)])
    return json.dumps({'out': out.getvalue()[-6000:], 'err': err, 'res': res})
`;
/* DV3 lab mode: the script drives the simulated devices. device.send() is async: the worker asks the page, the page runs the
   command in the IOS simulator and answers. No SharedArrayBuffer needed (no COOP/COEP headers). */
const LAB = `
import sys, io, json, traceback
class DeviceError(Exception):
    pass
class Device:
    def __init__(self, hostname):
        self.hostname = str(hostname)
    async def send(self, command):
        r = (await netops_js_send_(self.hostname, str(command))).to_py()
        if r.get('err') == 'timeout':
            raise DeviceError(self.hostname + ': connection timed out (tcp/22)')
        if r.get('err'):
            raise DeviceError(self.hostname + ': ' + r['err'])
        return r['out']
    def __repr__(self):
        return '<Device ' + self.hostname + '>'
def connect(hostname):
    return Device(hostname)
async def __netops_lab(code, inv):
    out = io.StringIO(); err = None; ret = None
    ns = {'__name__': '__netops_lab__'}
    old = sys.stdout; sys.stdout = out
    try:
        exec(compile(code, 'solution.py', 'exec'), ns)
        m = ns.get('main')
        if not callable(m):
            raise NameError('main(inventory, connect) is not defined')
        r = m(json.loads(inv), connect)
        if hasattr(r, '__await__'):
            r = await r
        ret = json.dumps(r)
    except Exception:
        err = '\\n'.join(traceback.format_exc().splitlines()[-4:])
    finally:
        sys.stdout = old
    return json.dumps({'out': out.getvalue()[-6000:], 'err': err, 'ret': ret})
`;
const waits = new Map(); let sendN = 0, labId = 0;
const jsSend = (dev, cmd) => new Promise(res => { const n = ++sendN; waits.set(n, res); postMessage({ id: labId, send: { n, dev: String(dev), cmd: String(cmd) } }); });
onmessage = async e => {
  const d0 = e.data || {};
  if (d0.reply) { const f = waits.get(d0.reply.n); if (f) { waits.delete(d0.reply.n); f(d0.reply); } return; }
  if (d0.lab) {
    try {
      await ready; if (!py) return;
      if (!py.globals.get('__netops_lab')) { py.globals.set('netops_js_send_', jsSend); py.runPython(LAB); }
      labId = d0.id; py.globals.set('__lab_code', d0.code); py.globals.set('__lab_inv', JSON.stringify(d0.lab.inv || []));
      const r = JSON.parse(await py.runPythonAsync('await __netops_lab(__lab_code, __lab_inv)'));
      postMessage({ id: d0.id, ...r });
    } catch (x) { postMessage({ id: d0.id, err: String(x && x.message || x).split('\n').slice(-4).join('\n'), ret: null }); }
    return;
  }
  const { id, code, tests } = d0;
  try {
    await ready; if (!py) return;
    if (!py.globals.get('__netops_run')) py.runPython(HARNESS);
    const run = py.globals.get('__netops_run');
    const r = JSON.parse(run(code, py.toPy(tests)));
    postMessage({ id, ...r });
  } catch (x) { postMessage({ id, err: String(x && x.message || x).split('\n').slice(-4).join('\n'), res: [] }); }
};
