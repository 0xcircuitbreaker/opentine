"""Fixture harness build A: a seeded score per eval task (no model, no network)."""

import random


def score(eval_doc, seed):
    rng = random.Random(seed)
    hits = sum(rng.random() < 0.6 for _task in eval_doc["tasks"])
    return round(hits / len(eval_doc["tasks"]), 6)
