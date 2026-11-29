#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 selftest 的结构化输出（含尾部非 JSON 打印）落盘，供 layer_manifest --codes 读。"""
import contextlib
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import lgd_passport as m  # noqa: E402

buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    m.run_selftest(as_json=True)
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "out", "_selftest_rows.json")
os.makedirs(os.path.dirname(out), exist_ok=True)
open(out, "w", encoding="utf-8").write(buf.getvalue())
print("written %d bytes -> %s" % (len(buf.getvalue()), out))
