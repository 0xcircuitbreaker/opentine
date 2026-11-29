"""Fixture harness build B: build A's seeded score plus one more solved task in ten."""

import random


def score(eval_doc, seed):
    rng = random.Random(seed)
    hits = sum(rng.random() < 0.6 for _task in eval_doc["tasks"])
    return round(min(1, hits / len(eval_doc["tasks"]) + 0.1), 6)
