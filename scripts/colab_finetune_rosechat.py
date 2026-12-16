"""
Free ($0) Google Colab / Kaggle QLoRA Fine-Tuning + GGUF Export for RoseChatAI
------------------------------------------------------------------------------
How to train your own custom RoseChatAI brain at $0 cost:
  1. Export your verified dataset:
       python scripts/export_training_dataset.py --out rosechatai_finetune_dataset.jsonl
     (or download GET /api/admin/training-dataset as Admin from your live server!)
  2. Open Google Colab (https://colab.research.google.com) -> Runtime -> T4 GPU (FREE).
  3. Install Unsloth:
       !pip install -q "unsloth[colab-new] @ git+https://github.com/unslothai/unsloth.git"
       !pip install -q --no-deps trl peft accelerate bitsandbytes
  4. Upload `rosechatai_finetune_dataset.jsonl` and run this script.
  5. Load the exported GGUF into Ollama (`ollama create rosechat-ai -f Modelfile`)
     and pick `rosechat-ai` inside RoseChatAI!
"""

from __future__ import annotations

import json
import pathlib


def run_colab_finetune(
    dataset_path: str = "rosechatai_finetune_dataset.jsonl",
    base_model: str = "unsloth/Qwen2.5-Coder-7B-Instruct-bnb-4bit",
    output_dir: str = "rosechat_lora_out",
    max_seq_length: int = 4096,
    max_steps: int = 120,
) -> None:
    from datasets import Dataset  # type: ignore[import-not-found]
    from trl import SFTTrainer  # type: ignore[import-not-found]
    from transformers import TrainingArguments  # type: ignore[import-not-found]
    from unsloth import FastLanguageModel, is_bfloat16_supported  # type: ignore[import-not-found]

    rows = []
    for line in pathlib.Path(dataset_path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    if not rows:
        raise ValueError(f"No samples found in {dataset_path}")

    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=base_model,
        max_seq_length=max_seq_length,
        dtype=None,
        load_in_4bit=True,
    )
    model = FastLanguageModel.get_peft_model(
        model,
        r=16,
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        lora_alpha=16,
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=42,
    )

    def _format_row(example: dict) -> dict:
        text = tokenizer.apply_chat_template(
            example["messages"],
            tokenize=False,
            add_generation_prompt=False,
        )
        return {"text": text}

    ds = Dataset.from_list(rows).map(_format_row)

    trainer = SFTTrainer(
        model=model,
        tokenizer=tokenizer,
        train_dataset=ds,
        dataset_text_field="text",
        max_seq_length=max_seq_length,
        args=TrainingArguments(
            per_device_train_batch_size=2,
            gradient_accumulation_steps=4,
            warmup_steps=10,
            max_steps=max_steps,
            learning_rate=2e-4,
            fp16=not is_bfloat16_supported(),
            bf16=is_bfloat16_supported(),
            logging_steps=10,
            optim="adamw_8bit",
            weight_decay=0.01,
            output_dir=output_dir,
        ),
    )
    trainer.train()

    # Export quantized GGUF ready for Ollama / local RTX GPU
    gguf_dir = f"{output_dir}_gguf"
    model.save_pretrained_gguf(gguf_dir, tokenizer, quantization_method="q4_k_m")
    print(f"Done! GGUF exported to ./{gguf_dir}/ — run `ollama create rosechat-ai -f Modelfile`.")


if __name__ == "__main__":
    run_colab_finetune()
