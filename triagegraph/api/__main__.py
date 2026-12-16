"""
Run the API server (and, by default, the real-time pipeline with it).

    python -m triagegraph.api                      # pipeline on, no simulated stream
    python -m triagegraph.api --with-stream        # also simulate incoming alerts
    python -m triagegraph.api --no-pipeline        # API only (reviews, history)

Then open http://127.0.0.1:8000/docs
"""
import argparse
import os

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="TriageGraph API server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="127.0.0.1 keeps it on this machine; set TRIAGE_API_KEY "
                             "before using 0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--workers", type=int, help="triage workers (TRIAGE_WORKERS)")
    parser.add_argument("--with-stream", action="store_true",
                        help="simulate incoming alerts (TRIAGE_WITH_STREAM)")
    parser.add_argument("--mean-gap", type=float, help="seconds between simulated alerts")
    parser.add_argument("--no-pipeline", action="store_true",
                        help="serve the API without ingester and workers")
    args = parser.parse_args()

    # flags win over .env: pass them on as the same variables Settings reads
    if args.workers is not None:
        os.environ["TRIAGE_WORKERS"] = str(args.workers)
    if args.with_stream:
        os.environ["TRIAGE_WITH_STREAM"] = "1"
    if args.mean_gap is not None:
        os.environ["TRIAGE_MEAN_GAP"] = str(args.mean_gap)
    if args.no_pipeline:
        os.environ["TRIAGE_RUN_PIPELINE"] = "0"
    if args.host not in ("127.0.0.1", "localhost") and not os.getenv("TRIAGE_API_KEY"):
        print("WARNING: listening beyond this machine with no TRIAGE_API_KEY: "
              "anyone who can reach it can approve actions.")

    from triagegraph.api.app import create_app
    app = create_app()
    server = uvicorn.Server(uvicorn.Config(
        app, host=args.host, port=args.port,
        timeout_graceful_shutdown=5,   # a last resort; streams normally end first
    ))

    # Open SSE streams never end on their own, so uvicorn would wait for
    # every browser tab to close. On Ctrl+C, end them first.
    stop_server = server.handle_exit

    def handle_exit(sig, frame):
        app.state.bus.close()
        stop_server(sig, frame)

    server.handle_exit = handle_exit
    server.run()


if __name__ == "__main__":
    main()
