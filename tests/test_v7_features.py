"""v7.0.0 plugin features exercised with stubbed IDA modules and real loopback sockets."""
import sys
import threading
import time
import types

import pytest
import requests

from tests.test_plugin_runtime import _Hook, _load_plugin


def _load_v7(monkeypatch, tmp_path):
    ida_idp = types.ModuleType("ida_idp")
    ida_idp.IDB_Hooks = _Hook
    monkeypatch.setitem(sys.modules, "ida_idp", ida_idp)
    plugin, _ = _load_plugin(monkeypatch, tmp_path)
    return plugin


class _Served:
    def __init__(self, plugin):
        self.plugin = plugin
        self.server = plugin.BridgeHTTPServer(("127.0.0.1", 0), plugin.BridgeHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"
        self.headers = {"Authorization": "Bearer " + self.server.auth_token}

    def get(self, path, auth=True, **params):
        return requests.get(self.base + path, params=params, headers=self.headers if auth else {}, timeout=5)

    def post(self, path, body=None, auth=True):
        return requests.post(self.base + path, json={} if body is None else body,
                             headers=self.headers if auth else {}, timeout=5)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)


@pytest.fixture
def plugin(monkeypatch, tmp_path):
    return _load_v7(monkeypatch, tmp_path)


@pytest.fixture
def served(plugin):
    bridge = _Served(plugin)
    try:
        yield bridge
    finally:
        bridge.close()


# ─── Fake code database used by patch_asm / execute_batch tests ──────────────

ORIGINAL = bytes.fromhex("b801000000" "c3" "31c0" "c3" + "cc" * 7)  # 0x1000..0x1010
ASM_TABLE = {
    "xor eax, eax": b"\x31\xc0",
    "ret": b"\xc3",
    "nop": b"\x90",
    "mov eax, 10h": b"\xb8\x10\x00\x00\x00",
    "mov eax, 0ABh": b"\xb8\xab\x00\x00\x00",
}


class FakeCode:
    base, end = 0x1000, 0x1010

    def __init__(self, plugin, monkeypatch):
        self.mem = bytearray(ORIGINAL)
        self.items = {0x1000: 5, 0x1005: 1, 0x1006: 2, 0x1008: 1}
        self.code = set(self.items)
        self.assembled = []
        self.patches = []
        self.deleted = []
        self.planned = []
        self.undo_points = []
        self.comments = {}
        self.corrupt_next_patch = False
        self.func = types.SimpleNamespace(start_ea=self.base)
        self.func_lost = False
        self.drop_function_on_delete = False
        self.add_ok = True
        self.added = []
        self.reanalyzed = []
        self.seg = types.SimpleNamespace(start_ea=self.base, end_ea=self.end, bitness=2, perm=1, type=2)
        b = plugin.ida_bytes
        b.is_mapped = lambda ea: self.base <= ea < self.end
        b.get_item_head = lambda ea: max(s for s in list(self.items) + list(range(0x1009, 0x1010)) if s <= ea)
        b.get_item_size = lambda ea: self.items.get(ea, 1)
        b.get_bytes = self.get_bytes
        b.patch_bytes = self.patch_bytes
        b.get_flags = lambda ea: ea
        b.is_code = lambda flags: flags in self.code
        b.del_items = self.del_items
        f = plugin.ida_funcs
        f.get_func = lambda ea: None if self.func_lost or not (self.base <= ea < self.end) else self.func
        f.add_func = self.add_func
        f.reanalyze_function = lambda func: self.reanalyzed.append(func.start_ea)
        plugin.ida_segment.getseg = lambda ea: self.seg if self.base <= ea < self.end else None
        plugin.idautils.Assemble = self.assemble
        plugin.idc.generate_disasm_line = lambda ea, flags: f"insn_{ea:x}"
        plugin.idc.create_insn = lambda ea: 0
        plugin.idc.get_cmt = lambda ea, rep: self.comments.get((ea, rep), "")
        plugin.idc.set_cmt = self.set_cmt
        plugin.ida_lines.tag_remove = lambda text: text
        plugin.ida_auto.plan_range = lambda start, end: self.planned.append((start, end))
        undo = types.ModuleType("ida_undo")
        undo.create_undo_point = lambda action, label: self.undo_points.append(action) or True
        monkeypatch.setitem(sys.modules, "ida_undo", undo)
        monkeypatch.setitem(sys.modules, "keystone", None)  # import keystone -> ImportError

    def del_items(self, ea, flags, size):
        self.deleted.append((ea, flags, size))
        if self.drop_function_on_delete:
            self.func_lost = True
        return True

    def add_func(self, ea):
        self.added.append(ea)
        if self.add_ok:
            self.func_lost = False
        return self.add_ok

    def get_bytes(self, ea, size):
        if not (self.base <= ea and ea + size <= self.end):
            return None
        return bytes(self.mem[ea - self.base:ea - self.base + size])

    def patch_bytes(self, ea, data):
        data = bytes(data)
        if self.corrupt_next_patch:
            self.corrupt_next_patch = False
            data = b"\xee" * len(data)
        self.patches.append((ea, data))
        self.mem[ea - self.base:ea - self.base + len(data)] = data
        return True

    def assemble(self, ea, line):
        self.assembled.append((ea, line))
        data = ASM_TABLE.get(line)
        return (True, data) if data else (False, "syntax error")

    def set_cmt(self, ea, value, repeatable):
        if value == "fail":
            return False
        self.comments[ea, repeatable] = value
        return True


@pytest.fixture
def code(plugin, monkeypatch):
    return FakeCode(plugin, monkeypatch)


@pytest.mark.parametrize("line,expected", [
    ("mov eax, 0x10", "mov eax, 10h"),
    ("mov eax, 0xAB", "mov eax, 0ABh"),
    ("mov eax, [rcx+0x4]", "mov eax, [rcx+4h]"),
    ("add rsp, 0X28", "add rsp, 28h"),
    ("jmp loc_0x10", "jmp loc_0x10"),
    ("mov eax, $0x10", "mov eax, $0x10"),
    ("mov eax, 16", "mov eax, 16"),
])
def test_ida_hex_literal_rewriting(plugin, line, expected):
    assert plugin._ida_hex_literals(line) == expected


def test_asm_line_splitting_and_caps(plugin):
    assert plugin._split_asm_lines("xor eax, eax; ret") == ["xor eax, eax", "ret"]
    assert plugin._split_asm_lines("  mov   eax,  1 \n\n ret ;") == ["mov eax, 1", "ret"]
    assert plugin._split_asm_lines(["nop", "  ", "ret"]) == ["nop", "ret"]
    assert len(plugin._split_asm_lines(";".join(["nop"] * 64))) == 64
    for bad in ("", " ; ", ";".join(["nop"] * 65), "nop\x00", "n" * 257, ["nop", 5], 42, None):
        with pytest.raises(ValueError):
            plugin._split_asm_lines(bad)


def test_patch_asm_dry_run_reports_leftover_and_never_writes(plugin, code):
    generation = plugin.get_cache_stats()["generation"]
    result = plugin.patch_asm_api(0x1000, "xor eax, eax", dry_run=True)
    assert result["success"] is True and result["dry_run"] is True
    assert result["assembled_size"] == result["size"] == 2
    assert result["overwritten_span"] == 5
    assert result["leftover_partial_bytes"] == 3
    assert "nop_pad" in result["warning"]
    assert result["new_bytes"] == "31c0" and result["old_bytes"] == "b801"
    assert result["engine"] == ["ida"]
    assert result["old_disasm"] == [{"ea": "0x1000", "text": "insn_1000"}]
    assert bytes(code.mem) == ORIGINAL and code.patches == [] and code.undo_points == []
    assert code.deleted == [] and "function_preserved" not in result
    assert plugin.get_cache_stats()["generation"] == generation


def test_patch_asm_nop_pad_writes_verifies_and_reanalyzes(plugin, code):
    generation = plugin.get_cache_stats()["generation"]
    result = plugin.patch_asm_api(0x1000, "xor eax, eax", nop_pad=True)
    assert result["success"] is True and result["dry_run"] is False
    assert result["new_bytes"] == "31c0909090"
    assert result["nop_padding"] == 3 and result["leftover_partial_bytes"] == 0
    assert "warning" not in result
    assert bytes(code.mem[:5]) == bytes.fromhex("31c0909090") and bytes(code.mem[5:]) == ORIGINAL[5:]
    assert code.undo_points == ["ph4ntom.patch_asm"]
    # DELIT_NOTRUNC | DELIT_KEEPFUNC keeps the owning function while instructions are re-created.
    assert code.deleted == [(0x1000, 0x24, 5)] and code.planned == [(0x1000, 0x1005)]
    assert result["function_preserved"] is True and code.reanalyzed == [0x1000] and code.added == []
    assert "new_disasm" in result
    assert plugin.get_cache_stats()["generation"] > generation


@pytest.mark.parametrize("add_ok", [True, False])
def test_patch_asm_re_adds_function_dropped_by_ida(plugin, code, add_ok):
    code.drop_function_on_delete = True
    code.add_ok = add_ok
    result = plugin.patch_asm_api(0x1006, "xor eax, eax")
    assert result["success"] is True
    assert code.added == [0x1000]
    assert result["function_preserved"] is add_ok


def test_patch_asm_on_data_skips_redecode(plugin, code):
    result = plugin.patch_asm_api(0x1009, "nop")
    assert result["success"] is True and "function_preserved" not in result
    assert code.deleted == [] and code.planned == []


def test_patch_asm_multiline_rewrites_hex_and_assembles_sequentially(plugin, code):
    result = plugin.patch_asm_api(0x1000, "mov eax, 0x10; ret", dry_run=True)
    assert code.assembled == [(0x1000, "mov eax, 10h"), (0x1005, "ret")]
    assert result["size"] == 6 and result["overwritten_span"] == 6 and result["leftover_partial_bytes"] == 0
    assert result["assembly"] == ["mov eax, 0x10", "ret"]


def test_patch_asm_readback_mismatch_is_failure(plugin, code):
    code.corrupt_next_patch = True
    result = plugin.patch_asm_api(0x1006, "xor eax, eax")
    assert result["success"] is False and "Readback" in result["error"]


@pytest.mark.parametrize("ea,assembly,kwargs,message", [
    (0x5000, "nop", {}, "not mapped"),
    (0x1001, "nop", {}, "inside an existing item"),
    (0x100F, "mov eax, 0x10", {}, "cross the end"),
    (0x1000, "nop", {"nop_pad": "yes"}, "booleans"),
    (0x1000, "nop", {"dry_run": 1}, "booleans"),
    (0x1000, "bogus insn", {}, "install keystone-engine"),
])
def test_patch_asm_rejections(plugin, code, ea, assembly, kwargs, message):
    with pytest.raises(ValueError, match=message):
        plugin.patch_asm_api(ea, assembly, **kwargs)
    assert bytes(code.mem) == ORIGINAL


def test_patch_asm_keystone_fallback(plugin, code, monkeypatch):
    created = []

    class Ks:
        def __init__(self, arch, mode):
            created.append((arch, mode))

        def asm(self, line, ea):
            assert line == "ud2" and ea == 0x1006
            return [0x0F, 0x0B], 1

    keystone = types.ModuleType("keystone")
    keystone.KS_ARCH_X86, keystone.KS_MODE_16, keystone.KS_MODE_32, keystone.KS_MODE_64 = 1, 2, 4, 8
    keystone.KS_MODE_LITTLE_ENDIAN, keystone.KS_MODE_BIG_ENDIAN = 0, 1 << 30
    keystone.Ks = Ks
    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_get_procname = lambda: "metapc"
    ida_ida.inf_is_64bit = lambda: True
    ida_ida.inf_is_be = lambda: False
    monkeypatch.setitem(sys.modules, "keystone", keystone)
    monkeypatch.setitem(sys.modules, "ida_ida", ida_ida)

    result = plugin.patch_asm_api(0x1006, "ud2", dry_run=True)
    assert result["engine"] == ["keystone"]
    assert result["new_bytes"] == "0f0b"
    assert created == [(1, 8)]
    assert plugin._keystone_available() is True


def test_patch_asm_http_route(served, code):
    ok = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "xor eax, eax", "dry_run": True})
    assert ok.status_code == 200 and ok.json()["new_bytes"] == "31c0"
    bad = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "nop", "nop_pad": "yes"})
    assert bad.status_code == 400
    assert bytes(code.mem) == ORIGINAL


def test_batch_patch_ops_roll_back_on_later_failure(plugin, code):
    result = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"},
        {"op": "comment", "ea": "0x1000", "comment": "fail"},
    ])
    assert result["phase"] == "execution" and result["failed_at"] == 2
    assert result["rollback_complete"] is True and result["state"] == "restored_values"
    assert [entry["op"] for entry in result["completed_before_error"]] == ["patch-bytes", "patch-asm"]
    assert bytes(code.mem) == ORIGINAL
    assert code.undo_points == ["ph4ntom.patch_bytes", "ph4ntom.patch_asm"]
    # patch-asm over code is re-decoded on apply and again after the rollback restores the bytes.
    assert [entry[0] for entry in code.deleted] == [0x1008, 0x1008]


def test_batch_patch_readback_failure_rolls_back_earlier_patch(plugin, code):
    original_patch = code.patch_bytes
    calls = []

    def patch(ea, data):
        calls.append(ea)
        if len(calls) == 2:
            code.corrupt_next_patch = True
        return original_patch(ea, data)

    plugin.ida_bytes.patch_bytes = patch
    result = plugin.execute_batch([
        {"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
        {"op": "patch-asm", "ea": "0x1000", "assembly": "xor eax, eax", "nop_pad": True},
    ])
    assert result["failed_at"] == 1 and result["rollback_complete"] is True
    assert bytes(code.mem) == ORIGINAL


def test_batch_patch_success_preview_and_validation(plugin, code):
    preview = plugin.execute_batch([{"op": "patch-asm", "ea": "0x1000", "assembly": "xor eax, eax",
                                     "nop_pad": True}], dry_run=True)
    assert preview["status"] == "preview" and preview["plan"][0]["new_bytes"] == "31c0909090"
    assert bytes(code.mem) == ORIGINAL

    for invalid in (
        [{"op": "patch-bytes", "ea": "0x1006", "bytes": "zz"}],
        [{"op": "patch-bytes", "ea": "0x1006", "bytes": "90"}, {"op": "patch-asm", "ea": "0x1006", "assembly": "nop"}],
        [{"op": "patch-asm", "ea": "0x1000", "assembly": "nop", "bogus": 1}],
        [{"op": "patch-asm", "ea": "0x1000", "assembly": "nop", "nop_pad": "yes"}],
        [{"op": "patch-bytes", "ea": "0x5000", "bytes": "90"}],
    ):
        assert plugin.execute_batch(invalid)["phase"] == "validation"
    assert code.patches == []

    done = plugin.execute_batch([{"op": "patch-bytes", "ea": "0x1006", "bytes": "9090"},
                                 {"op": "patch-asm", "ea": "0x1008", "assembly": "nop"}])
    assert done["status"] == "ok" and done["count"] == 2
    assert bytes(code.mem[6:9]) == b"\x90\x90\x90"


# ─── batch_query ─────────────────────────────────────────────────────────────

@pytest.fixture
def readers(plugin, monkeypatch):
    calls = []
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: calls.append(("decompile", ea)) or
                        {"ea": hex(ea), "pseudocode": "int f() { return 0; }"})
    monkeypatch.setattr(plugin, "get_callers", lambda ea: calls.append(("callers", ea)) or {"callers": []})
    monkeypatch.setattr(plugin, "read_bytes", lambda ea, size: calls.append(("bytes", ea, size)) or {"hex": "90"})
    monkeypatch.setattr(plugin, "get_callees", lambda ea: {"error": f"No function at {hex(ea)}"})

    def explode(ea):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin, "get_basic_blocks", explode)
    return calls


def test_batch_query_aliases_and_per_op_isolation(plugin, readers):
    result = plugin.batch_query([
        {"op": "pseudocode", "ea": "0x1000"},
        {"op": "callers", "ea": 0x2000},
        {"op": "bytes", "ea": "0x3000", "size": 8},
        {"op": "nonsense", "ea": "0x1000"},
        {"op": "decompile", "ea": "0x1000", "bogus": True},
        {"op": "decompile"},
        {"op": "get_callees", "ea": "0x4000"},
        {"op": "basic-blocks", "ea": "0x1000"},
        "not-an-object",
        {"op": "decompile", "ea": "no_such_symbol"},
        {"op": "bytes", "ea": "0x3000", "size": 99999},
    ])
    entries = result["results"]
    assert [e["index"] for e in entries] == list(range(11))
    assert entries[0]["op"] == "decompile" and entries[0]["ok"] and entries[0]["data"]["ea"] == "0x1000"
    assert entries[1]["op"] == "get_callers" and entries[1]["ok"]
    assert entries[2]["op"] == "read_bytes" and entries[2]["ok"]
    assert "Unsupported op 'nonsense'" in entries[3]["error"]
    assert "Unexpected fields for decompile: bogus" == entries[4]["error"]
    assert entries[5]["error"] == "ea is required"
    assert entries[6]["error"] == "No function at 0x4000" and entries[6]["ok"] is False
    assert entries[7]["error"] == "Internal error (RuntimeError)"
    assert entries[8]["error"] == "Each operation must be an object" and entries[8]["ea"] is None
    assert "Cannot resolve" in entries[9]["error"]
    assert "size must be between" in entries[10]["error"]
    assert result["count"] == 11 and result["ok_count"] == 3 and result["error_count"] == 8
    assert result["truncated"] is False
    assert readers == [("decompile", 0x1000), ("callers", 0x2000), ("bytes", 0x3000, 8)]


@pytest.mark.parametrize("operations,budget", [
    (None, 262144), ([], 262144), ([{"op": "decompile", "ea": "0x1"}] * 65, 262144),
    ({"op": "decompile"}, 262144), ([{"op": "decompile", "ea": "0x1"}], 1024),
    ([{"op": "decompile", "ea": "0x1"}], True),
])
def test_batch_query_request_validation(plugin, readers, operations, budget):
    with pytest.raises(ValueError):
        plugin.batch_query(operations, max_response_bytes=budget)


def test_batch_query_accepts_64_ops(plugin, readers):
    assert plugin.batch_query([{"op": "callers", "ea": "0x1"}] * 64)["ok_count"] == 64


def test_batch_query_response_budget_truncates_then_skips(plugin, monkeypatch):
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: {"pseudocode": "x" * 1500})
    result = plugin.batch_query([{"op": "decompile", "ea": hex(0x1000 + i)} for i in range(16)],
                                max_response_bytes=4096)
    entries = result["results"]
    assert entries[0]["ok"] and entries[1]["ok"]
    assert entries[2]["truncated"] is True and entries[2]["data"] is None
    assert "response budget exceeded" in entries[2]["error"]
    assert entries[-1].get("skipped") is True and "budget exhausted" in entries[-1]["error"]
    assert result["truncated"] is True and result["ok_count"] == 2
    assert len(entries) == 16
    # The cap is enforced per entry; the overshoot is bounded by one error entry.
    assert result["response_bytes"] < 4096 + 512


def test_batch_query_single_oversized_op_is_truncated_not_skipped(plugin, monkeypatch):
    monkeypatch.setattr(plugin, "get_pseudocode", lambda ea: {"pseudocode": "y" * 10000})
    result = plugin.batch_query([{"op": "decompile", "ea": "0x1"}], max_response_bytes=4096)
    assert result["results"][0]["truncated"] is True and "skipped" not in result["results"][0]


def test_batch_query_http_and_read_only_policy(served, readers, monkeypatch, code):
    monkeypatch.setattr(served.plugin, "READ_ONLY", True)
    ok = served.post("/api/batch-query", {"operations": [{"op": "decompile", "ea": "0x1000"}]})
    assert ok.status_code == 200 and ok.json()["ok_count"] == 1
    missing = served.post("/api/batch-query", {})
    assert missing.status_code == 400
    blocked = served.post("/api/patch-asm", {"ea": "0x1000", "assembly": "nop"})
    assert blocked.status_code == 403 and "read-only" in blocked.json()["error"]
    assert served.post("/api/cache/clear").status_code == 200
    assert bytes(code.mem) == ORIGINAL


# ─── struct field xrefs ──────────────────────────────────────────────────────

MEMBERS = [("a", 0, 4, "int"), ("b", 4, 4, "int"), ("c", 8, 8, "__int64")]
TIDS = [0xFF000100, 0xFF000101, 0xFF000102]


@pytest.fixture
def typeinfo(plugin):
    t = plugin.ida_typeinf
    t.STRMEM_OFFSET, t.STRMEM_NAME = 1, 2

    class Udm:
        def __init__(self):
            self.name, self.offset, self.size, self.type = "", 0, 0, ""

    class Details(list):
        pass

    class Tinfo:
        tid_override = None

        def __init__(self):
            self.name = None

        def get_named_type(self, til, name):
            assert til == "til"
            if name in ("v7_obj", "v7_union", "v7_int"):
                self.name = name
                return True
            return False

        def is_struct(self):
            return self.name == "v7_obj"

        def is_union(self):
            return self.name == "v7_union"

        def find_udm(self, udm, mode):
            for index, (name, off, size, typ) in enumerate(MEMBERS):
                if (mode == t.STRMEM_NAME and udm.name == name) or (mode == t.STRMEM_OFFSET and udm.offset == off * 8):
                    udm.name, udm.offset, udm.size, udm.type = name, off * 8, size * 8, typ
                    return index
            return -1

        def get_udm_tid(self, index):
            return Tinfo.tid_override if Tinfo.tid_override is not None else TIDS[index]

        def get_udt_details(self, details):
            for name, *_ in MEMBERS:
                member = Udm()
                member.name = name
                details.append(member)
            return True

        def get_type_name(self):
            return self.name

    xrefs = {TIDS[1]: [types.SimpleNamespace(frm=0x1010 + 0x10 * i, type=3 if i != 1 else 2) for i in range(3)],
             TIDS[2]: [types.SimpleNamespace(frm=0x1040, type=1)]}
    t.get_idati = lambda: "til"
    t.tinfo_t, t.udm_t, t.udt_type_data_t = Tinfo, Udm, Details
    plugin.idautils.XrefsTo = lambda tid, *args: iter(xrefs.get(tid, []))
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=0x1000)
    plugin.ida_funcs.get_func_name = lambda ea: "v7_get_b"
    plugin.ida_bytes.get_flags = lambda ea: ea
    plugin.ida_bytes.is_code = lambda flags: True
    plugin.ida_lines.tag_remove = lambda text: text
    plugin.idc.generate_disasm_line = lambda ea, flags: "mov eax, [rcx+4]"
    return Tinfo


def test_struct_field_xrefs_by_name_and_pagination(plugin, typeinfo):
    full = plugin.get_struct_field_xrefs("v7_obj", "b")
    assert full["struct"] == "v7_obj" and full["field"] == "b"
    assert full["field_offset"] == "0x4" and full["field_size"] == 4 and full["field_type"] == "int"
    assert full["tid"] == hex(TIDS[1]) and full["total"] == 3 and full["has_more"] is False
    assert full["pending_reanalysis"] == 0
    assert [x["access"] for x in full["xrefs"]] == ["read", "write", "read"]
    assert full["xrefs"][0] == {"ea": "0x1010", "module_rva": "0x1010", "func": "v7_get_b", "func_ea": "0x1000",
                                "type": "Data_Read", "access": "read", "is_code": True,
                                "disasm": "mov eax, [rcx+4]"}
    page1 = plugin.get_struct_field_xrefs("v7_obj", "b", limit=2, offset=0)
    page2 = plugin.get_struct_field_xrefs("v7_obj", "b", limit="2", offset="2")
    assert page1["returned"] == 2 and page1["has_more"] is True
    assert page2["returned"] == 1 and page2["has_more"] is False and page2["xrefs"][0]["ea"] == "0x1030"


@pytest.mark.parametrize("field,name", [("0x8", "c"), ("4", "b"), ("0", "a")])
def test_struct_field_xrefs_by_offset(plugin, typeinfo, field, name):
    assert plugin.get_struct_field_xrefs("v7_obj", field)["field"] == name


def test_struct_field_xrefs_not_found_contracts(plugin, typeinfo):
    missing_field = plugin.get_struct_field_xrefs("v7_obj", "zz")
    assert "not found" in missing_field["error"] and missing_field["fields"] == ["a", "b", "c"]
    assert "Structure not found" in plugin.get_struct_field_xrefs("nope", "a")["error"]
    assert "Structure not found" in plugin.get_struct_field_xrefs("v7_int", "a")["error"]
    assert plugin.get_struct_field_xrefs("v7_union", "a")["total"] == 0
    typeinfo.tid_override = plugin.ida_idaapi.BADADDR
    assert "type id" in plugin.get_struct_field_xrefs("v7_obj", "a")["error"]
    for args in (("", "a"), ("v7_obj", ""), ("v7_obj", "a\x00"), (None, "a")):
        with pytest.raises(ValueError):
            plugin.get_struct_field_xrefs(*args)
    with pytest.raises(ValueError):
        plugin.get_struct_field_xrefs("v7_obj", "a", limit=0)


def test_struct_field_xrefs_pending_reanalysis_fallback(plugin, typeinfo, monkeypatch):
    struct_tid = 0xFF000000
    typeinfo.get_tid = lambda self: struct_tid
    xrefs = {struct_tid: [types.SimpleNamespace(frm=0x1050, type=1), types.SimpleNamespace(frm=0x1060, type=1),
                          types.SimpleNamespace(frm=0x1070, type=1)]}
    plugin.idautils.XrefsTo = lambda tid, *args: iter(xrefs.get(tid, []))
    ida_ua = types.ModuleType("ida_ua")
    ida_ua.o_void, ida_ua.o_reg, ida_ua.o_mem, ida_ua.o_phrase, ida_ua.o_displ = 0, 1, 2, 3, 4
    operands = {0x1050: [(1, 0), (4, 8)], 0x1060: [(1, 0), (4, 4)], 0x1070: [(1, 8)]}

    class Insn:
        ops = ()

    def decode(insn, ea):
        insn.ops = [types.SimpleNamespace(type=t, addr=a) for t, a in operands[ea]] + \
                   [types.SimpleNamespace(type=0, addr=0)] * 6
        return 4

    ida_ua.insn_t, ida_ua.decode_insn = Insn, decode
    monkeypatch.setitem(sys.modules, "ida_ua", ida_ua)
    result = plugin.get_struct_field_xrefs("v7_obj", "c")
    assert result["total"] == 1 and result["pending_reanalysis"] == 1
    assert result["xrefs"][0]["ea"] == "0x1050" and result["xrefs"][0]["pending_reanalysis"] is True
    # A member that already has real xrefs never mixes in pending struct-id references.
    xrefs[TIDS[1]] = [types.SimpleNamespace(frm=0x1010, type=3)]
    real = plugin.get_struct_field_xrefs("v7_obj", "b")
    assert real["pending_reanalysis"] == 0 and "pending_reanalysis" not in real["xrefs"][0]


def test_struct_field_xrefs_http_route(served, typeinfo):
    response = served.get("/api/struct-field-xrefs", struct="v7_obj", field="c")
    assert response.status_code == 200
    body = response.json()
    assert body["field"] == "c" and body["xrefs"][0]["access"] == "offset"
    assert served.get("/api/struct-field-xrefs", struct="v7_obj").status_code == 400


# ─── search_instructions ─────────────────────────────────────────────────────

HEADS = {
    0x1000: "push rbp", 0x1001: "xor eax, eax", 0x1003: "retn", 0x1004: "xor ecx, ecx", 0x1006: "retn",
    0x1007: None, 0x1008: "xor edx, edx", 0x100A: "retn", 0x100B: "mov eax, [rcx+4]",
    0x2000: "xor eax, eax", 0x2002: "retn",  # non-executable data segment
}


@pytest.fixture
def heads(plugin):
    segs = [types.SimpleNamespace(start_ea=0x1000, end_ea=0x1010, perm=1, type=2),
            types.SimpleNamespace(start_ea=0x2000, end_ea=0x2010, perm=4, type=3)]
    s = plugin.ida_segment
    s.SEGPERM_EXEC, s.SEG_CODE = 1, 2
    s.get_first_seg = lambda: segs[0]
    s.get_next_seg = lambda ea: next((seg for seg in segs if seg.start_ea > ea), None)
    ordered = sorted(HEADS)
    plugin.idc.next_head = lambda ea, hi: next((h for h in ordered if ea < h < hi), plugin.ida_idaapi.BADADDR)
    plugin.idc.print_insn_mnem = lambda ea: HEADS[ea].split(" ", 1)[0]

    def operand(ea, n):
        parts = HEADS[ea].split(" ", 1)
        ops = parts[1].split(", ") if len(parts) > 1 else []
        return ops[n] if n < len(ops) else ""

    plugin.idc.print_operand = operand
    b = plugin.ida_bytes
    b.get_flags = lambda ea: ea
    b.is_head = lambda flags: flags in HEADS
    b.is_code = lambda flags: HEADS.get(flags) is not None
    b.get_item_size = lambda ea: next((h for h in ordered if h > ea), ea + 1) - ea
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=0x1000)
    plugin.ida_funcs.get_func_name = lambda ea: "f"
    plugin.ida_lines.tag_remove = lambda text: text


def test_insn_matcher_compilation(plugin):
    elements, matchers = plugin._compile_insn_matchers("xor *, *; ret", False)
    assert elements == ["xor *, *", "ret"]
    assert matchers[0]("xor eax, eax") and not matchers[0]("xorps xmm0, xmm0")
    assert not matchers[1]("retn") and any(matchers[1](c) for c in plugin._insn_candidates("retn"))
    assert plugin._insn_candidates("retn 8") == ("retn 8", "ret 8")
    _, (single,) = plugin._compile_insn_matchers("MOV EAX,[RCX+?]", False)
    assert single("mov eax, [rcx+4]")
    _, (rx,) = plugin._compile_insn_matchers(r"^call\s+.*alloc", True)
    assert rx("call malloc") and not rx("jmp malloc")
    assert len(plugin._compile_insn_matchers(";".join(["nop"] * 16), False)[1]) == 16
    for pattern, regex in (("(", True), ("", False), ("  ;  ", False), (";".join(["nop"] * 17), False),
                           ("n" * 2049, False), (None, False), ("nop\x00", False)):
        with pytest.raises(ValueError):
            plugin._compile_insn_matchers(pattern, regex)


def test_search_instructions_scan_and_pagination(plugin, heads):
    result = plugin.search_instructions("xor *, *; ret")
    assert [m["ea"] for m in result["matches"]] == ["0x1001", "0x1004", "0x1008"]
    first = result["matches"][0]
    assert first["end_ea"] == "0x1004" and first["func"] == "f"
    assert first["instructions"] == [{"ea": "0x1001", "text": "xor eax, eax"}, {"ea": "0x1003", "text": "retn"}]
    assert result["has_more"] is False and result["timed_out"] is False and result["resume_start_ea"] is None

    page1 = plugin.search_instructions("xor *, *; ret", limit=2)
    assert page1["returned"] == 2 and page1["has_more"] is True and page1["timed_out"] is False
    page2 = plugin.search_instructions("xor *, *; ret", limit=2, offset=2)
    assert [m["ea"] for m in page2["matches"]] == ["0x1008"]
    assert page2["has_more"] is False and page2["matched_so_far"] == 3

    ranged = plugin.search_instructions("xor *, *; ret", start_ea=0x1004)
    assert [m["ea"] for m in ranged["matches"]] == ["0x1004", "0x1008"]
    bounded = plugin.search_instructions("xor *, *; ret", end_ea=0x1008)
    assert [m["ea"] for m in bounded["matches"]] == ["0x1001", "0x1004"]
    regex = plugin.search_instructions(r"^xor e[ad]x;^ret", regex=True)
    assert [m["ea"] for m in regex["matches"]] == ["0x1001", "0x1008"]
    assert plugin.search_instructions("mov eax, [rcx+?]")["matches"][0]["ea"] == "0x100b"


def test_search_instructions_time_budget_and_validation(plugin, heads, monkeypatch):
    class FakeClock:
        def __init__(self):
            self.now = 0.0

        def monotonic(self):
            self.now += 1.0
            return self.now

        def sleep(self, seconds):
            pass

    monkeypatch.setattr(plugin, "_time", FakeClock())
    result = plugin.search_instructions("xor *, *; ret", time_budget=2.5)
    assert result["timed_out"] is True and result["has_more"] is True
    # Resume points at the start of the partially matched window, so straddling sequences are kept.
    assert result["resume_start_ea"] is not None and int(result["resume_start_ea"], 16) >= 0x1000
    for kwargs in ({"time_budget": 0.4}, {"time_budget": 61}, {"time_budget": "abc"}, {"regex": "1"},
                   {"limit": 0}, {"offset": -1}):
        with pytest.raises(ValueError):
            plugin.search_instructions("nop", **kwargs)


def test_search_insn_http_route(served, heads):
    response = served.get("/api/search-insn", pattern="xor *, *; ret", limit=1, budget=5)
    assert response.status_code == 200
    body = response.json()
    assert body["returned"] == 1 and body["has_more"] is True
    regex = served.get("/api/search-insn", pattern="^xor;^ret", regex="1", start="0x1004")
    assert [m["ea"] for m in regex.json()["matches"]] == ["0x1004", "0x1008"]
    assert served.get("/api/search-insn", pattern="(", regex="true").status_code == 400


# ─── Scan cache ──────────────────────────────────────────────────────────────

@pytest.fixture
def functions(plugin):
    calls = []
    names = {0x1000: "main", 0x2000: "helper"}

    def enumerate_functions(*args):
        calls.append(1)
        return iter(sorted(names))

    plugin.idautils.Functions = enumerate_functions
    plugin.ida_funcs.get_func = lambda ea: types.SimpleNamespace(start_ea=ea, size=lambda: 0x10)
    plugin.ida_funcs.get_func_name = lambda ea: names.get(ea, "")
    return calls, names


def test_function_snapshot_reuse_and_invalidation(plugin, functions):
    calls, names = functions
    first = plugin.get_functions()
    second = plugin.get_functions_paginated(0, 10)
    assert first["cached"] is False and second["cached"] is True
    assert [f["name"] for f in second["functions"]] == ["main", "helper"]
    assert len(calls) == 1
    stats = plugin.get_cache_stats()
    assert stats["hits"] == 1 and stats["misses"] == 1 and stats["entries"] == {"functions": 2}

    generation = stats["generation"]
    plugin._bump_db_generation("unit")
    assert plugin.get_cache_stats()["last_invalidation"] == "unit"
    assert plugin.get_cache_stats()["generation"] == generation + 1
    assert plugin.get_functions()["cached"] is False and len(calls) == 2

    names[0x3000] = "added"
    assert plugin.get_functions()["cached"] is True  # stale until a write or hook says otherwise
    plugin.safe_write(lambda: None)
    refreshed = plugin.get_functions()
    assert refreshed["cached"] is False and refreshed["total"] == 3
    assert plugin.get_cache_stats()["last_invalidation"] == "bridge_write"
    plugin.safe_read(lambda: None)
    assert plugin.get_functions()["cached"] is True


def test_failed_write_still_invalidates_cache(plugin, functions):
    plugin.get_functions()

    def failing():
        raise ValueError("rejected")

    with pytest.raises(ValueError):
        plugin.safe_write(failing)
    assert plugin.get_functions()["cached"] is False


def test_store_is_skipped_when_generation_changes_mid_scan(plugin, functions):
    calls, _ = functions

    def racing(*args):
        calls.append(1)
        plugin._bump_db_generation("hook_during_scan")
        return iter([0x1000])

    plugin.idautils.Functions = racing
    assert plugin.get_functions()["cached"] is False
    assert plugin.get_cache_stats()["entries"] == {}


HOOK_METHODS = ("renamed", "func_added", "deleting_func", "func_deleted", "set_func_start", "set_func_end",
                "segm_added", "deleting_segm", "segm_deleted", "segm_start_changed", "segm_end_changed",
                "segm_moved", "byte_patched", "closebase")


def test_idb_hooks_invalidate_cache(plugin, functions):
    assert plugin.idb_hooks is not None and isinstance(plugin.idb_hooks, plugin.Ph4ntomIDBHooks)
    for method in HOOK_METHODS:
        plugin.get_functions()
        assert plugin.get_functions()["cached"] is True
        before = plugin.get_cache_stats()["generation"]
        assert getattr(plugin.idb_hooks, method)(0x1000, "x", 0) == 0
        assert plugin.get_cache_stats()["generation"] == before + 1
        assert plugin.get_functions()["cached"] is False


def test_idb_hooks_are_hooked_with_server(plugin):
    hooked = []
    plugin.idb_hooks.hook = lambda: hooked.append("hook") or True
    plugin.idb_hooks.unhook = lambda: hooked.append("unhook") or True
    plugin._hook_events()
    plugin._unhook_events()
    assert hooked == ["hook", "unhook"]


def test_plugin_without_idb_hooks_support_still_loads(monkeypatch, tmp_path):
    monkeypatch.setitem(sys.modules, "ida_idp", types.ModuleType("ida_idp"))
    plugin, _ = _load_plugin(monkeypatch, tmp_path)
    assert plugin.idb_hooks is None


@pytest.fixture
def strings(plugin, monkeypatch):
    state = {"qty": 2, "builds": 0}
    module = types.ModuleType("ida_strlist")

    class Info:
        ea, length, type = 0, 0, 0

    def build():
        state["builds"] += 1

    def item(info, index):
        info.ea, info.length, info.type = 0x3000 + 0x10 * index, 5, 0
        return True

    module.get_strlist_qty = lambda: state["qty"]
    module.build_strlist = build
    module.string_info_t = Info
    module.get_strlist_item = item
    monkeypatch.setitem(sys.modules, "ida_strlist", module)
    plugin.ida_bytes.get_strlit_contents = lambda ea, length, kind: b"hello"
    return state


def test_strings_cache_and_refresh(plugin, strings):
    first = plugin.get_strings()
    assert first["cached"] is False and first["total"] == 2 and strings["builds"] == 0
    assert plugin.get_strings()["cached"] is True
    refreshed = plugin.get_strings(refresh=True)
    assert refreshed["cached"] is False and strings["builds"] == 1
    assert plugin.get_cache_stats()["last_invalidation"] == "strings_refresh"
    assert plugin.get_strings()["cached"] is True


def test_strings_list_is_built_when_empty(plugin, strings):
    strings["qty"] = 0
    original_build = sys.modules["ida_strlist"].build_strlist

    def build():
        original_build()
        strings["qty"] = 1

    sys.modules["ida_strlist"].build_strlist = build
    assert plugin.get_strings()["total"] == 1 and strings["builds"] == 1


def test_cache_routes(served, functions, strings):
    # refresh=1 rebuilds IDA's string list and deliberately invalidates every cached scan.
    assert served.get("/api/strings", refresh="1").json()["cached"] is False
    assert served.get("/api/functions-page", limit=10).json()["cached"] is False
    assert served.get("/api/functions-page", limit=10).json()["cached"] is True
    assert served.get("/api/strings").json()["cached"] is True
    stats = served.get("/api/cache").json()
    assert stats["entries"] == {"functions": 2, "strings": 2} and stats["hits"] >= 1
    cleared = served.post("/api/cache/clear").json()
    assert cleared["success"] is True and cleared["generation"] == stats["generation"] + 1
    assert cleared["entries"] == {} and cleared["last_invalidation"] == "manual_clear"
    assert served.get("/api/functions-page", limit=10).json()["cached"] is False


# ─── Managed sessions & idle watchdog ────────────────────────────────────────

class _ExitRecorder:
    def __init__(self):
        self.calls = []
        self.event = threading.Event()

    def __call__(self, save=True):
        self.calls.append(save)
        self.event.set()


@pytest.fixture
def managed(plugin, monkeypatch):
    recorder = _ExitRecorder()
    monkeypatch.setattr(plugin, "MANAGED_SESSION", True)
    monkeypatch.setattr(plugin, "SESSION_MODE", "idalib")
    monkeypatch.setattr(plugin, "HEADLESS_SESSION", True)
    monkeypatch.setattr(plugin, "_SESSION_EXIT_HOOK", recorder)
    saves = []
    monkeypatch.setattr(plugin, "save_database", lambda: saves.append(1) or {"success": True})
    yield recorder, saves
    plugin._session_exit_started.set()  # stop any watchdog thread a failing test left running


def test_session_close_refused_when_not_managed(served):
    info = served.get("/api/session").json()
    assert info["managed"] is False and info["mode"] is None and info["inflight_requests"] == 1
    response = served.post("/api/session/close", {"save": False})
    assert response.status_code == 403 and "open_headless_session" in response.json()["error"]
    assert served.get("/api/ping").json()["managed_session"] is False


def test_managed_close_calls_exit_hook_without_save(served, managed):
    recorder, saves = managed
    response = served.post("/api/session/close", {"save": False})
    body = response.json()
    assert response.status_code == 200 and body["success"] is True and body["closing"] is True
    assert body["saved"] is False and body["mode"] == "idalib"
    assert recorder.event.wait(3) and recorder.calls == [False] and saves == []
    again = served.post("/api/session/close", {"save": False}).json()
    assert again["already_closing"] is True
    assert served.get("/api/session").json()["closing"] is True


def test_managed_close_with_save_defers_single_save_to_exit_path(plugin, managed):
    # The exit path (idalib close_database / idat save+qexit / GUI save-on-exit) writes the
    # database exactly once; the HTTP handler must not save a second time.
    recorder, saves = managed
    result = plugin.close_session_api(save=True)
    assert result["success"] is True and result["saved"] == "on_exit"
    assert recorder.event.wait(3) and recorder.calls == [True]
    time.sleep(0.1)
    assert saves == []


def test_managed_close_is_idempotent_and_exit_starts_once(plugin, managed):
    recorder, saves = managed
    first = plugin.close_session_api(save=False)
    second = plugin.close_session_api(save=True)
    assert first["already_closing"] is False and second["already_closing"] is True
    assert recorder.event.wait(3)
    time.sleep(0.4)
    assert recorder.calls == [False] and saves == []


def test_read_only_managed_session_refuses_save_true(served, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(served.plugin, "READ_ONLY", True)
    assert served.post("/api/session/close", {"save": True}).status_code == 403
    assert served.post("/api/session/close").status_code == 403  # default save=true
    assert served.post("/api/session/close", {"save": "no"}).status_code == 400
    assert not served.plugin._session_exit_started.is_set()
    assert served.post("/api/session/close", {"save": False}).status_code == 200
    assert recorder.event.wait(3) and recorder.calls == [False]


def test_watchdog_not_started_for_unmanaged_or_disabled(plugin, monkeypatch):
    plugin._start_idle_watchdog()
    assert plugin._idle_thread is None
    monkeypatch.setattr(plugin, "MANAGED_SESSION", True)
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0)
    plugin._start_idle_watchdog()
    assert plugin._idle_thread is None


def test_idle_watchdog_exits_when_idle(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", object())  # watchdog only expires a reachable server
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    monkeypatch.setattr(plugin, "IDLE_SAVE", False)
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert recorder.event.wait(4) and recorder.calls == [False]
    thread.join(2)
    assert not thread.is_alive()


def test_idle_watchdog_waits_for_inflight_request(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", object())
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    plugin._note_request_begin()
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert not recorder.event.wait(1.8)
    plugin._note_request_end()
    assert recorder.event.wait(4) and recorder.calls == [True]
    thread.join(2)


def test_idle_watchdog_never_expires_when_server_is_stopped(plugin, managed, monkeypatch):
    recorder, _ = managed
    monkeypatch.setattr(plugin, "_server", None)
    monkeypatch.setattr(plugin, "IDLE_TIMEOUT_SEC", 0.5)
    monkeypatch.setattr(plugin, "_last_activity", plugin._time.monotonic() - 10)
    thread = threading.Thread(target=plugin._idle_watchdog_loop, daemon=True)
    thread.start()
    assert not recorder.event.wait(2.5)
    plugin._session_exit_started.set()
    thread.join(3)


def test_request_session_exit_is_noop_when_not_managed(plugin):
    assert plugin._request_session_exit(False, "test") is False
    assert not plugin._session_exit_started.is_set()


# ─── Auth on every new route ─────────────────────────────────────────────────

@pytest.mark.parametrize("method,path", [
    ("GET", "/api/struct-field-xrefs"), ("GET", "/api/search-insn"), ("GET", "/api/cache"),
    ("GET", "/api/session"), ("POST", "/api/patch-asm"), ("POST", "/api/batch-query"),
    ("POST", "/api/cache/clear"), ("POST", "/api/session/close"),
])
def test_new_routes_require_bearer_token(served, method, path):
    if method == "GET":
        response = served.get(path, auth=False)
    else:
        response = served.post(path, {"save": False}, auth=False)
    assert response.status_code == 401
    wrong = requests.request(method, served.base + path, headers={"Authorization": "Bearer wrong"},
                             json={} if method == "POST" else None, timeout=5)
    assert wrong.status_code == 401


def test_new_routes_are_registered(plugin):
    def routed(routes, path):
        return any(pattern.fullmatch(path) for pattern, _ in routes)

    for path in ("/api/struct-field-xrefs", "/api/search-insn", "/api/cache", "/api/session"):
        assert routed(plugin.GET_ROUTES, path), path
    for path in ("/api/patch-asm", "/api/batch-query", "/api/cache/clear", "/api/session/close"):
        assert routed(plugin.POST_ROUTES, path), path
    assert plugin.BRIDGE_VERSION == "7.0.0"


def test_managed_session_environment_parsing(monkeypatch, tmp_path):
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "1")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_MODE", "IDAT")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "999999999")
    plugin = _load_v7(monkeypatch, tmp_path)
    assert plugin.MANAGED_SESSION is True and plugin.SESSION_MODE == "idat" and plugin.HEADLESS_SESSION is True
    assert plugin.IDLE_TIMEOUT_SEC == 7 * 86400
    # Managed variables are consumed (removed from os.environ) so IDA children never inherit them.
    import os
    assert "IDA_BRIDGE_MANAGED_SESSION" not in os.environ and "IDA_BRIDGE_IDLE_TIMEOUT" not in os.environ
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "1")
    monkeypatch.setenv("IDA_BRIDGE_SESSION_MODE", "weird")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "abc")
    plugin = _load_v7(monkeypatch, tmp_path / "second")
    assert plugin.SESSION_MODE == "gui" and plugin.HEADLESS_SESSION is False and plugin.IDLE_TIMEOUT_SEC == 0
    monkeypatch.setenv("IDA_BRIDGE_MANAGED_SESSION", "0")
    monkeypatch.setenv("IDA_BRIDGE_IDLE_TIMEOUT", "60")
    plugin = _load_v7(monkeypatch, tmp_path / "third")
    assert plugin.MANAGED_SESSION is False and plugin.SESSION_MODE is None and plugin.IDLE_TIMEOUT_SEC == 0
