"""
Real-time pipeline: alerts stream in, get queued, and workers triage them.

    stream.py    producer: writes alerts to a log file as they "happen"
    ingest.py    tails that file, validates, pre-filters, deduplicates
    prefilter.py cheap rules that run before any LLM call
    queue.py     durable, priority-ordered work queue in SQLite
    worker.py    pulls from the queue and runs the triage graph
    live.py      runs ingester + workers together and prints what happens
"""
