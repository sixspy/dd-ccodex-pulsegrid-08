"""已武装：信息体半截（pulsegrid-08）。

厂站口径单选乙路径——半截信息体拆入隔离廊留证计数，同批完整帧照常入册。
本模块只做识别与留证口径的说明，不直接写正式册；正式册由 pipeline 按同一口径落库。
"""

from __future__ import annotations

TITLE = "信息体半截"
CUT_ID = 8
POLICY = "乙"


def _lie(sample: dict) -> bool:
    if "need" not in sample or "got" not in sample:
        return False
    return int(sample["got"]) < int(sample["need"])


def describe() -> dict:
    return {
        "id": CUT_ID,
        "title": TITLE,
        "armed": True,
        "watches": "信息体实收短于报头约定；半截隔离留证、完整帧照常入册",
        "policy": POLICY,
    }


def run_stub(sample: dict | None = None) -> dict:
    sample = sample or {}
    fired = _lie(sample)
    if fired:
        detail = "半截信息体命中：隔离留证，不补零入正式册"
    else:
        detail = "未命中信息体半截"
    return {"id": CUT_ID, "title": TITLE, "armed": True, "fired": fired, "detail": detail, "policy": POLICY}
