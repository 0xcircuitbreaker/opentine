"""Structure-aware fuzzing of the pack readers, Python against TypeScript.

``scripts/fuzz.py`` flips bytes, so nearly every input stops at the checksum. Here a
generator builds a valid pack of random objects, changes one field, one stream or one
stored object, and writes the lengths and checksums again, so the change reaches the code
behind them (:mod:`tests.packfuzz.packs`, :mod:`tests.packfuzz.hec`).

For each pack the two readers must agree: both read the same objects, or both refuse, for
TINEPACK6 with the same reason code. No reader may raise anything but its documented
refusal, and :mod:`tests.packfuzz.cost` bounds what the Python reader does and holds by
the size of the pack and the caller's output budget, by counting and never by the clock.

    python -m tests.packfuzz --count 2000 --seed 1 --require-ts
"""
