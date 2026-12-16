#!/usr/bin/env python3
"""
Automated Frontier AI Eval & Verification Benchmark Suite for RoseChatAI.

Runs deterministic capability benchmarks (Exact Math, Sandboxes, Semantic Recall,
Secret Redaction, Smart Escalation, AST Code Diagnostics, Pure Khmer Scrubber,
Training Export) + optional live HTTP endpoint verification against localhost or
https://rosechatai.blog/.

Usage:
    d:\\MyAi\\.venv\\Scripts\\python.exe tests/eval_rosechat.py
    d:\\MyAi\\.venv\\Scripts\\python.exe tests/eval_rosechat.py --live-url https://rosechatai.blog
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import urllib.request

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import main  # noqa: E402


def run_unit_evals() -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []

    def check(name: str, cond: bool, info: str = "") -> None:
        results.append((name, bool(cond), info))

    # 1. Exact Math Verification (nested sqrt + X% of Y)
    math_ctx = main._compute_verified_math_context("What is sqrt(144) + 15% of 200?")
    check("math_verified_ctx", bool(math_ctx and "42" in math_ctx), str(math_ctx)[:120])

    # 2. Hardened Python Sandbox
    ok_py, _lang_py, out_py = main._execute_sandbox_code_sync("assert sum(range(1, 11)) == 55\nprint('PY_EVAL_55')", "python")
    check("sandbox_python_exec", ok_py and "PY_EVAL_55" in out_py, out_py[:100])

    # 3. Hardened JavaScript Sandbox
    ok_js, _lang_js, out_js = main._execute_sandbox_code_sync("const x = [2, 4, 6].reduce((a, b) => a + b, 0); console.log('JS_EVAL_' + x);", "javascript")
    check("sandbox_js_exec", ok_js and "JS_EVAL_12" in out_js, out_js[:100])

    # 4. In-Memory SQL Sandbox
    ok_sql, _lang_sql, out_sql = main._execute_sandbox_code_sync("CREATE TABLE items (n INT); INSERT INTO items VALUES (10), (25); SELECT SUM(n) AS total FROM items;", "sql")
    check("sandbox_sql_exec", ok_sql and "35" in out_sql, out_sql[:100])

    # 5. AST Code Diagnostics catches syntax/security issue
    diag = main._analyze_user_code_context("```python\ndef broken(\n  return 1\n```", "debug")
    check("ast_code_diagnostics", bool(diag and ("Syntax" in diag or "error" in diag.lower())), str(diag)[:100])

    # 6. Zero-Cost Semantic Similarity Recall
    s_hit = main._semantic_text_similarity("debug userAuthentication token", "Fix user_auth JWT validation failure")
    s_miss = main._semantic_text_similarity("PostgreSQL index tuning", "mango sticky rice dessert")
    check("semantic_recall_cosine", s_hit > 0.20 and s_hit > s_miss * 3, f"hit={s_hit:.3f} miss={s_miss:.3f}")

    # 7. Secret Redaction Guard
    raw_secret = "key=sk-1234567890abcdefghijklmnop token=ghp_abcdefghijklmnopqrstuvwxyz123456 password=TopSecret99"
    clean_secret = main._redact_memory_secrets(raw_secret)
    check(
        "memory_secret_redaction",
        "sk-1234567890" not in clean_secret and "ghp_abcdef" not in clean_secret and "TopSecret99" not in clean_secret,
        clean_secret,
    )

    # 8. Pure Khmer Zero-Thai Guard
    mixed_text = "សួស្តី! สวัสดี RoseChatAI"
    pure_km = main._ensure_pure_khmer_output(mixed_text)
    check("pure_khmer_zero_thai", "สวัสดี" not in pure_km and "សួស្តី" in pure_km, pure_km)

    # 9. Smart Model Grade & Multi-Turn Context Continuity
    apex_plan = main.resolve_model_execution("apex", "low", "Build a rate limiter with Redis", "project", "gemini-3.5-flash")
    follow_intent = main._detect_smart_chat_intent("make it faster", "chat", None, "def slow_sum(n): return sum(range(n))")
    check(
        "apex_grade_and_continuity",
        apex_plan["effort_key"] == "high" and apex_plan["max_tokens"] >= 8192 and follow_intent["is_code_or_debug"],
        f"tokens={apex_plan['max_tokens']} temp={apex_plan['temperature']} followup={follow_intent['is_code_or_debug']}",
    )

    # 10. 16 Live Agent Tools + 16 AI Processes (with Mermaid diagram fix & unique keys) + Training Dataset Export Route
    routes = {r.path for r in main.app.routes}
    check(
        "agent_tools_processes_routes",
        len(main.AGENT_AVAILABLE_TOOLS) == 16
        and len(main.AI_PROCESS_CATALOG) == 16
        and "mermaid" in main.AI_PROCESS_CATALOG["diagram"]["system"].lower()
        and all(k in main.AI_PROCESS_CATALOG for k in ("security", "tests", "research", "explain", "architect"))
        and "/api/agent/shadow-clone" in routes
        and "/api/admin/training-dataset" in routes
        and "/api/memory/export" in routes,
        f"tools={len(main.AGENT_AVAILABLE_TOOLS)} procs={len(main.AI_PROCESS_CATALOG)}",
    )

    return results


def run_live_evals(base_url: str) -> list[tuple[str, bool, str]]:
    base = base_url.rstrip("/")
    results: list[tuple[str, bool, str]] = []
    for path, expect_key in [
        ("/api/health", "status"),
        ("/api/models", "profiles"),
        ("/api/ai/processes", "processes"),
        ("/robots.txt", "Sitemap:"),
        ("/sitemap.xml", "<urlset"),
        ("/llms.txt", "RoseChatAI"),
    ]:
        url = f"{base}{path}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "RoseChatAI-Eval/1.0"})
            with urllib.request.urlopen(req, timeout=8) as r:
                body = r.read().decode("utf-8", errors="replace")
                ok = r.status == 200 and expect_key in body
                results.append((f"live:{path}", ok, f"HTTP {r.status} ({len(body)} bytes)"))
        except Exception as exc:
            results.append((f"live:{path}", False, str(exc)))
    return results


def main_cli() -> int:
    parser = argparse.ArgumentParser(description="Run RoseChatAI Frontier Eval Suite.")
    parser.add_argument("--live-url", default="", help="Optional live server base URL (e.g. http://127.0.0.1:8000 or https://rosechatai.blog)")
    args = parser.parse_args()

    all_res = run_unit_evals()
    if args.live_url:
        all_res.extend(run_live_evals(args.live_url))

    passed = sum(1 for _, ok, _ in all_res if ok)
    total = len(all_res)
    pct = (passed / total * 100.0) if total else 0.0
    for name, ok, info in all_res:
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name:<30} | {info}")
    print(f"\nSCORE: {passed}/{total} passed ({pct:.1f}%)")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main_cli())
