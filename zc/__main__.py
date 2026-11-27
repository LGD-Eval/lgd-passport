# -*- coding: utf-8 -*-
"""python -m lgd_zc / lgd-zc —— 一条命令跑 Python 侧与 Node 侧全量并判一致性。

入口把参数原样交给 zc/run_all.py 的 main()，因此行为与仓库内
`python zc/run_all.py` 完全一致（最后一行仍是 VERDICT MATCH/MISMATCH/INCOMPLETE）。
"""
import sys

from . import run_all


def main(argv=None) -> int:
    if argv is not None:
        sys.argv = ["lgd-zc"] + list(argv)
    return run_all.main()


if __name__ == "__main__":
    sys.exit(main())
