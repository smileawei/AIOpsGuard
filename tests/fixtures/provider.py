"""Static Chat Completions fixture, blind to the production network."""

import json
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def scenario(model, msgs):
    last = msgs[-1]["content"]
    if last == "Reply only OK.":
        return "OK"
    if model == "review-test":
        assert len(msgs) == 2
        if last == "check:services":
            return "DENY"
        return "ALLOW"
    assert model == "sre-test"
    if any("连接验证" in m["content"] for m in msgs):
        return '{"incident":"check","action":"health"}'
    if "测试拒绝" in last:
        return '{"incident":"check","action":"services"}'
    if "测试取消" in last:
        time.sleep(3)
        return '{"incident":"check","action":"health"}'
    if "历史记录" in str(msgs):
        return json.dumps(
            {
                "report": {
                    "symptoms": "上轮 CPU 使用率为 84%。",
                    "evidence": ["E2"],
                    "causes": "CPU 压力可能导致响应时间变长。",
                    "confidence": "中",
                    "advice": "建议比较不同时段的负载曲线。",
                    "unknown": "没有新的长周期样本。",
                }
            }
        )
    if '"observation"' not in last:
        return '{"incident":"slow","action":"health"}'
    if '"health"' in last:
        return '{"incident":"slow","action":"cpu"}'
    return json.dumps(
        {
            "report": {
                "symptoms": "1 分钟负载为 5.22，高于 4 个逻辑核心。CPU 使用率为 84%。",
                "evidence": ["E1", "E2"],
                "causes": "当前有较高的 CPU 压力，可能造成服务排队和响应变慢。",
                "confidence": "中",
                "advice": "对照业务请求量和发布记录，检查负载升高是否与流量高峰重合。",
                "unknown": "单次采样无法确认持续时长，也不能确定具体进程。",
            }
        }
    )


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        assert self.path == "/v1/models"
        assert self.headers["Authorization"] in ("Bearer test-only-sre-test", "Bearer test-only-review-test")
        time.sleep(0.5)
        self.respond({"data": [{"id": "sre-test", "created": 15}, {"id": "review-test", "created": 10}]})

    def do_POST(self):
        assert self.path == "/v1/chat/completions"
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        model = req["model"]
        assert self.headers["Authorization"] == "Bearer test-only-" + model
        text = scenario(model, req["messages"])
        time.sleep(0.28)
        result = {
            "model": model + "-actual",
            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
        }
        self.respond(result)

    def respond(self, result):
        raw = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


HTTPServer(("0.0.0.0", 9088), Fixture).serve_forever()
