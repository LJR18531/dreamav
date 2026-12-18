"""假登录/激活服务器：记录样本发出的请求，按需返回可控响应。

只用于隔离环境里的动态分析（记录 URL/头/body），不解析、不篡改样本授权逻辑。

用法：
  python tools/fake_login_server.py --port 8080 --mode fail
  python tools/fake_login_server.py --port 8080 --mode ok --reply '{"code":0,"msg":"ok"}'
  # 让样本指向本机：在样本所在 VM 的 hosts/DNS 里把目标域名指到本机，或配合 Frida 抓 URL 后手动 hosts
"""
from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = Path("data/reports/fake_login_requests.jsonl")
MODES = ("fail", "timeout")


class Handler(BaseHTTPRequestHandler):
    mode = "fail"
    reply = '{"code":1,"msg":"invalid"}'

    def _record(self, body: bytes) -> None:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers),
            "body": body.decode("utf-8", errors="replace")[:2000],
        }
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print(f"[请求] {self.command} {self.path}  body={rec['body'][:200]}", flush=True)

    def _send(self, code: int, payload: str) -> None:
        raw = payload.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._record(b"")
        if self.mode == "timeout":
            time.sleep(30)
            return
        self._send(200 if self.mode == "ok" else 200, self.reply)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        self._record(body)
        if self.mode == "timeout":
            time.sleep(30)
            return
        self._send(200 if self.mode == "ok" else 200, self.reply)

    def log_message(self, *args):  # 静音默认日志
        return


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--mode", choices=MODES, default="fail")
    ap.add_argument("--reply", default="")
    args = ap.parse_args()
    if args.mode not in MODES:
        raise SystemExit("只提供 fail/timeout 两种观测模式：伪造“登录成功”响应属于绕过授权验证，"
                         "本工具不做；要看登录后的行为请用合法授权账号。")
    Handler.mode = args.mode
    if args.reply:
        Handler.reply = args.reply
    elif args.mode == "ok":
        Handler.reply = '{"code":0,"msg":"ok"}'
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"[假服务器] 0.0.0.0:{args.port} mode={args.mode} reply={Handler.reply}", flush=True)
    print(f"[日志] {LOG}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
