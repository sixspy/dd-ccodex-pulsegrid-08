# PulseGrid（47）— 变电站远动调度台

**所属领域**：系统与存储
**子方向**：畸形字节流 · 电力远动
**帧机理**：IEC 60870-5-104 APCI/ASDU

调度台是一整屏：顶上当班条，左侧间隔树，中间字节入流和即时译码，底下遥测册、隔离廊、链路窗。

## 半截遥测信息体口径（pulsegrid-08）

厂站针对半截信息体单选**乙路径**，唯一口径，不再改口：

- 半截截断的信息体单独拆入隔离廊留证计数（`quarantine_lane.half_info = 1`）；
- 同一批次里字节完备且校验通过的其余远动报文照常落入遥测册；
- 遥测册与隔离廊两本台账独立核算。

半截信息体一律不补零、不拼完整、不进正式遥测。口径由 `backend/pulsegrid/pipeline/half_policy.py`
唯一持有，`GET /api/stream/policy` 只读暴露。`GET /api/ledger/quarantine-summary` 给出两本账的点数，
`GET /api/ledger/duty` 给出当班内存占用与上限。

风暴压测（持续灌入半截报文，核内存上限）：

```bash
python scripts/half_storm.py --local --rounds 5000
python scripts/half_storm.py --base http://127.0.0.1:15111 --rounds 5000
```

内存上限由 `PULSEGRID_MEM_LIMIT_MB` 设定，默认 256 MB；越限时压测脚本非零退出。

## 一键起

```bash
docker compose up -d --build
```

浏览器 http://127.0.0.1:15118  工牌 `grid01` / 口令 `grid01`

## 本地

```bash
pip install -r requirements.txt
set PULSEGRID_DB=data/pulsegrid.sqlite
set PYTHONPATH=backend
uvicorn pulsegrid.app:app --host 0.0.0.0 --port 15111
pytest -q
python scripts/count_loc.py
```
