#!/usr/bin/env python3
"""
Export verified RoseChatAI runs & L2/L3 Memory Core into secret-redacted ChatML JSONL
for $0 QLoRA fine-tuning on Google Colab / Kaggle.

Usage:
    d:\\MyAi\\.venv\\Scripts\\python.exe scripts/export_training_dataset.py --out dist/rosechatai_finetune_dataset.jsonl --limit 500
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import main  # noqa: E402


def main_cli() -> int:
    parser = argparse.ArgumentParser(description="Export sanitized RoseChatAI training dataset (ChatML JSONL).")
    parser.add_argument("--out", default="rosechatai_finetune_dataset.jsonl", help="Output JSONL path")
    parser.add_argument("--limit", type=int, default=300, help="Maximum training examples to export")
    args = parser.parse_args()

    samples = main.build_sanitized_training_samples(limit=args.limit)
    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in samples:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(f"Exported {len(samples)} sanitized ChatML training example(s) -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main_cli())
