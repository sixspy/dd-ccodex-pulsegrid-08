"""分阶段管道：入箱 → 校验 → 遥测册或隔离廊。链路帧只拨计数。"""

from __future__ import annotations

from threading import RLock

from pulsegrid.asdu.cot_book import cot_fits, cot_label
from pulsegrid.asdu.decode import AsduView, decode_asdu
from pulsegrid.asdu.measurand import ENGINEERING_TYPES
from pulsegrid.asdu.type_catalog import TypeCatalog
from pulsegrid.link.apci import parse_apci
from pulsegrid.link.seq_window import PeerSlot
from pulsegrid.pipeline import half_policy
from pulsegrid.pipeline.hexbody import FrameSlice, HexSyntax, ca_hint, parse_hex, split_apdu
from pulsegrid.pipeline.reasons import explain
from pulsegrid.pipeline.verdict import FrameVerdict
from pulsegrid.store.sqlite_store import SqliteStore
from pulsegrid.yard.catalog import Point, YardBook, kind_accepts


def _blend_limit(point: Point, type_id: int, numeric: float | None, quality: str) -> str:
    if numeric is None or type_id not in ENGINEERING_TYPES:
        return quality
    extra = ""
    if point.low is not None and numeric < point.low:
        extra = "越下限"
    elif point.high is not None and numeric > point.high:
        extra = "越上限"
    if not extra:
        return quality
    if not quality or quality == "正常":
        return extra
    return f"{quality}、{extra}"


class Dispatcher:
    def __init__(self, store: SqliteStore, yard: YardBook, catalog: TypeCatalog):
        self.store = store
        self.yard = yard
        self.catalog = catalog
        # 单连接 sqlite 不并发写。风暴压测两路并投时由这把锁串行化，
        # 半截与完整帧不会在同一次读-改-写里互相覆盖。
        self._write_lock = RLock()

    def preview(self, hex_body: str, note: str, badge: str) -> dict:
        slices = self._slices(hex_body)
        slots = self._load_slots()
        verdicts = self._walk(slices, slots, badge, note)
        frames = [item.to_dict() for item in verdicts]
        return {"frames": frames, "payload": half_policy.summarize(frames)}

    def ingest(self, *, badge: str, batch_no: str, hex_body: str, note: str) -> dict:
        slices = self._slices(hex_body)
        with self._write_lock:
            return self._ingest_locked(badge=badge, batch_no=batch_no, hex_body=hex_body, note=note, slices=slices)

    def _ingest_locked(self, *, badge: str, batch_no: str, hex_body: str, note: str, slices) -> dict:
        with self.store.transaction():
            slots = self._load_slots()
            verdicts = self._walk(slices, slots, badge, note)
            inbox_id = self.store.insert_inbox(batch_no, hex_body.strip(), note, len(verdicts), badge)
            ledger_rows = 0
            quarantine_rows = 0
            for item in verdicts:
                if item.disposition == "ledger":
                    for obj in item.objects:
                        self.store.insert_telemetry(
                            {
                                "inbox_id": inbox_id,
                                "batch_no": batch_no,
                                "frame_index": item.index,
                                "type_id": item.type_id,
                                "type_name": item.type_name,
                                "cot": item.cot,
                                "cot_name": item.cot_name,
                                "common_addr": item.common_addr,
                                "ioa": obj["ioa"],
                                "value_text": obj["value_text"],
                                "quality": obj["quality"],
                                "time_tag": obj["time_tag"],
                                "ns": item.ns if item.ns is not None else 0,
                                "nr": item.nr if item.nr is not None else 0,
                                "bay_code": obj.get("bay_code") or item.bay_code,
                            }
                        )
                        ledger_rows += 1
                elif item.disposition == "quarantine":
                    self.store.insert_quarantine(
                        {
                            "inbox_id": inbox_id,
                            "batch_no": batch_no,
                            "frame_index": item.index,
                            "reason_code": item.reason_code,
                            "reason_text": item.reason_text,
                            "hex_slice": item.hex_slice,
                            "type_id": item.type_id,
                            "common_addr": item.common_addr,
                            "ioa": item.ioa,
                            "half_info": item.half_info,
                        }
                    )
                    quarantine_rows += 1
            for slot in slots.values():
                if slot.dirty:
                    self.store.save_link(slot.to_row())
        frames = [item.to_dict() for item in verdicts]
        return {
            "inbox_id": inbox_id,
            "batch_no": batch_no,
            "frame_count": len(verdicts),
            "ledger_rows": ledger_rows,
            "quarantine_rows": quarantine_rows,
            "frames": frames,
            "payload": half_policy.summarize(frames),
        }

    def _slices(self, hex_body: str) -> list[FrameSlice]:
        buf = parse_hex(hex_body)
        slices = split_apdu(buf)
        if not slices:
            raise HexSyntax("没有可切的字节")
        if len(slices) > 64:
            raise HexSyntax("单批帧数超过64")
        return slices

    def _load_slots(self) -> dict[int, PeerSlot]:
        return {int(row["common_addr"]): PeerSlot.from_row(row) for row in self.store.list_link_board()}

    def _slot_for(self, slots: dict[int, PeerSlot], common_addr: int) -> PeerSlot | None:
        if common_addr != 0 and not self.yard.has_ca(common_addr):
            return None
        if common_addr not in slots:
            if common_addr == 0:
                slots[0] = PeerSlot.fresh(0, "链路广播")
            else:
                k_max, w_max = self.yard.window_of(common_addr)
                slots[common_addr] = PeerSlot.fresh(
                    common_addr,
                    self.yard.peer_name(common_addr),
                    self.yard.phase_of(common_addr),
                    k_max,
                    w_max,
                )
        return slots[common_addr]

    def _walk(self, slices, slots, badge: str, note: str) -> list[FrameVerdict]:
        hinted = ca_hint(note)
        focus: int | None = None
        verdicts: list[FrameVerdict] = []
        for index, piece in enumerate(slices):
            hx = piece.raw.hex()
            if piece.garbage:
                verdicts.append(
                    self._bad(index, hx, "BAD", "APCI_START", "出现无法对齐的字节", payload_complete=False, half=False)
                )
                continue
            if piece.broken:
                verdicts.append(self._on_broken(index, hx, piece))
                continue
            apci = parse_apci(piece.raw)
            if apci.error:
                verdicts.append(self._bad(index, hx, "BAD", apci.error, "", payload_complete=False, half=False))
                continue
            if apci.kind == "U":
                verdicts.append(self._on_u(index, hx, apci, slots, hinted, focus))
                continue
            if apci.kind == "S":
                verdicts.append(self._on_s(index, hx, apci, slots, hinted, focus))
                continue
            verdict, focus_ca = self._on_i(index, hx, apci, slots, badge)
            if focus_ca is not None:
                focus = focus_ca
            verdicts.append(verdict)
        return verdicts

    def _on_broken(self, index: int, hx: str, piece: FrameSlice) -> FrameVerdict:
        """被截断的帧：报头能读出信息体宽度却短于约定，就是半截信息体。"""
        reason = self._half_from_prefix(piece.raw)
        if reason is not None:
            verdict = self._bad(index, hx, "BAD", "INFO_HALF", reason, payload_complete=False, half=True)
            self._fill_prefix(verdict, piece.raw)
            return verdict
        detail = "声明长度超出剩余缓冲" if piece.declared is not None else "长度字节缺失"
        verdict = self._bad(index, hx, "BAD", "APCI_LEN", detail, payload_complete=False, half=False)
        self._fill_prefix(verdict, piece.raw)
        return verdict

    def _fill_prefix(self, verdict: FrameVerdict, raw: bytes) -> None:
        """把截断帧里仍能读出的报头字段补到裁决上，供调度台定位。"""
        if len(raw) < 8 or (raw[2] & 0x01):
            return
        verdict.kind = "I"
        ns = ((raw[3] << 8) | raw[2]) >> 1
        nr = ((raw[5] << 8) | raw[4]) >> 1
        verdict.ns = ns
        verdict.nr = nr
        asdu = raw[6:]
        if len(asdu) < 6:
            return
        verdict.type_id = asdu[0]
        spec = self.catalog.get(asdu[0])
        if spec is not None:
            verdict.type_name = spec.title_zh
        verdict.cot = asdu[2]
        verdict.cot_name = cot_label(asdu[2])
        verdict.common_addr = asdu[4] | (asdu[5] << 8)

    def _half_from_prefix(self, raw: bytes) -> str | None:
        """在截断帧里尽量读出 ASDU 头部，判断信息体是否少于报头约定。"""
        if len(raw) < 8 or (raw[2] & 0x01):
            return None
        asdu = raw[6:]
        if len(asdu) < 6:
            if len(asdu) > 1:
                return "ASDU头部在信息体前被截断"
            return None
        type_id = asdu[0]
        count = asdu[1] & 0x7F
        sequential = bool(asdu[1] & 0x80)
        spec = self.catalog.get(type_id)
        if spec is None or count <= 0:
            return None
        body = len(asdu) - 6
        need = (3 + count * spec.info_width) if sequential else count * (3 + spec.info_width)
        if body < need:
            return f"报头约定信息体{need}字节，实收{body}字节，帧被截断"
        return None

    def _pick_ca(self, hinted: int | None, focus: int | None) -> int:
        if hinted is not None:
            return hinted
        if focus is not None:
            return focus
        return 0

    def _on_u(self, index, hx, apci, slots, hinted, focus) -> FrameVerdict:
        common = self._pick_ca(hinted, focus)
        slot = self._slot_for(slots, common)
        if slot is None:
            return self._bad(index, hx, "U", "CA_UNKNOWN", f"公共地址{common}", common_addr=common)
        slot.note_u(apci.u_name)
        return FrameVerdict(index, "U", "link", f"{apci.u_label} · {slot.peer_name}", common_addr=common, hex_slice=hx)

    def _on_s(self, index, hx, apci, slots, hinted, focus) -> FrameVerdict:
        common = self._pick_ca(hinted, focus)
        slot = self._slot_for(slots, common)
        if slot is None:
            return self._bad(index, hx, "S", "CA_UNKNOWN", f"公共地址{common}", common_addr=common, nr=apci.nr)
        slot.note_s(apci.nr or 0)
        return FrameVerdict(
            index, "S", "link", f"监视确认 N(R)={apci.nr} · {slot.peer_name}", common_addr=common, nr=apci.nr, hex_slice=hx
        )

    def _on_i(self, index, hx, apci, slots, badge) -> tuple[FrameVerdict, int | None]:
        if not apci.asdu:
            return self._bad(index, hx, "I", "ASDU_SHORT", "", ns=apci.ns, nr=apci.nr, payload_complete=False, half=True), None
        view = decode_asdu(apci.asdu, self.catalog)
        # 链路序列先于应用层校验推进：报头可读的 I 帧都占用发送序号，
        # 否则同批后续完整帧会被误判 SEQ_GAP。（乙路径）
        # ASDU_HEAD 连公共地址都没读出，不占用任何对端窗口。
        slot = None
        if view.error_code != "ASDU_HEAD" and (view.common_addr == 0 or self.yard.has_ca(view.common_addr)):
            slot = self._slot_for(slots, view.common_addr)
        if slot is not None:
            decision = slot.accept_i(apci.ns or 0, apci.nr or 0, badge)
            if not decision.ok:
                verdict = self._from_view(index, hx, view, "quarantine", decision.reason, decision.detail, apci.ns, apci.nr)
                verdict.objects = []
                return verdict, view.common_addr
        if view.error_code:
            return self._from_view(index, hx, view, "quarantine", view.error_code, view.error_text, apci.ns, apci.nr), view.common_addr or None
        if not cot_fits(view.direction, view.cot):
            return self._from_view(index, hx, view, "quarantine", "COT_MISMATCH", "", apci.ns, apci.nr), view.common_addr
        shaped, clash = self._shape_objects(view)
        if clash is not None:
            code, detail, ioa, bay = clash
            verdict = self._from_view(index, hx, view, "quarantine", code, detail, apci.ns, apci.nr)
            verdict.ioa = ioa
            verdict.bay_code = bay
            verdict.objects = []
            return verdict, view.common_addr
        if slot is None:
            return self._from_view(index, hx, view, "quarantine", "CA_UNKNOWN", "", apci.ns, apci.nr), None
        if view.formal == 0:
            slot.u_testfr += 1
            summary = "、".join(obj["value_text"] for obj in shaped) or view.type_name
            verdict = self._from_view(index, hx, view, "link", "", "", apci.ns, apci.nr)
            verdict.summary = f"测试不入册 · {summary}"
            verdict.objects = shaped
            return verdict, view.common_addr
        verdict = self._from_view(index, hx, view, "ledger", "", "", apci.ns, apci.nr)
        verdict.objects = shaped
        verdict.summary = "、".join(obj["value_text"] for obj in shaped) or view.type_name
        if shaped:
            verdict.ioa = shaped[0]["ioa"]
            verdict.bay_code = shaped[0]["bay_code"]
        return verdict, view.common_addr

    def _shape_objects(self, view: AsduView):
        shaped: list[dict] = []
        for obj in view.objects:
            ok, code, bay = self.yard.allow(view.common_addr, obj.ioa, view.direction)
            if not ok:
                return [], (code, "", obj.ioa, bay)
            point = self.yard.point_at(view.common_addr, obj.ioa)
            if point is not None and not kind_accepts(point.kind, view.type_id):
                return [], ("KIND_CLASH", f"{point.name}是{point.kind}", obj.ioa, bay)
            text = obj.value_text
            quality = obj.quality
            if point is not None:
                text = f"{point.name} {obj.value_text}"
                if obj.numeric is not None and point.unit and view.type_id in ENGINEERING_TYPES:
                    text = f"{text} {point.unit}"
                quality = _blend_limit(point, view.type_id, obj.numeric, quality)
            shaped.append(
                {
                    "ioa": obj.ioa,
                    "value_text": text,
                    "quality": quality,
                    "time_tag": obj.time_tag,
                    "bay_code": bay,
                    "raw_hex": obj.raw_hex,
                }
            )
        return shaped, None

    def _bad(self, index, hx, kind, code, detail, common_addr=None, ns=None, nr=None, payload_complete=True, half=None) -> FrameVerdict:
        half_info = half_policy.is_half(code) if half is None else (bool(half) and half_policy.is_half(code))
        return FrameVerdict(
            index=index,
            kind=kind,
            disposition="quarantine",
            summary=explain(code, detail),
            reason_code=code,
            reason_text=explain(code, detail),
            common_addr=common_addr,
            ns=ns,
            nr=nr,
            hex_slice=hx,
            payload_complete=payload_complete,
            completeness=half_policy.completeness(half_info, payload_complete),
            half_info=half_info,
        )

    def _from_view(self, index, hx, view: AsduView, disposition, code, detail, ns, nr) -> FrameVerdict:
        reason = explain(code, detail) if code else ""
        ioa = view.objects[0].ioa if view.objects else None
        half_info = bool(code) and half_policy.is_half(code)
        payload_complete = not code or not half_info
        return FrameVerdict(
            index=index,
            kind="I",
            disposition=disposition,
            summary=reason or view.type_name,
            reason_code=code,
            reason_text=reason,
            type_id=view.type_id,
            type_name=view.type_name,
            cot=view.cot,
            cot_name=view.cot_name,
            common_addr=view.common_addr,
            ioa=ioa,
            ns=ns,
            nr=nr,
            hex_slice=hx,
            payload_complete=payload_complete,
            completeness=half_policy.completeness(half_info, payload_complete),
            half_info=half_info,
        )
