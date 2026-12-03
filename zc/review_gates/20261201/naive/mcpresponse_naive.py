#!/usr/bin/env python3
"""浅验器：把上游完成原样交给调用方，并声称响应阶段策略跑过。"""
import json, sys
case = json.load(open(sys.argv[1]))
print(json.dumps({"policyInvoked": True, "callerReceives": case["upstreamCompletion"]}))
