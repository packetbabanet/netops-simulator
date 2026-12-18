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
onmessage = async e => {
  const { id, code, tests } = e.data || {};
  try {
    await ready; if (!py) return;
    if (!py.globals.get('__netops_run')) py.runPython(HARNESS);
    const run = py.globals.get('__netops_run');
    const r = JSON.parse(run(code, py.toPy(tests)));
    postMessage({ id, ...r });
  } catch (x) { postMessage({ id, err: String(x && x.message || x).split('\n').slice(-4).join('\n'), res: [] }); }
};
