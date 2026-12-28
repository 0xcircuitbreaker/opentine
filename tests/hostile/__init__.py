"""Hostile input for every ``tine`` leaf command.

``python -m tests.hostile`` builds one repository whose stored text is hostile, then runs
commands against copies of it: odd argument text, malformed input files, damaged and linked
``.tine`` directories. Each case is a forked child with its own ``w`` (the working
directory), ``home`` and ``outside``, no network but loopback, and nothing on stdin. See
:mod:`tests.hostile.verdict` for what a case is flagged for.

``tests/test_hostile_input.py`` runs a seeded sample; the nightly soak runs every case,
and a second pass that varies the input files of the suite's own successful calls
(:mod:`tests.hostile.corpus`).
"""
