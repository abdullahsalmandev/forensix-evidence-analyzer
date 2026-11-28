import logging
import os
import signal
from pathlib import Path
from threading import Event

from sqlalchemy.exc import SQLAlchemyError

from app.core.config import WorkerSettings
from app.core.logging import configure_logging
from app.db.session import build_engine, check_connection

logger = logging.getLogger("forensix.worker")


def main() -> int:
    configure_logging()
    stopping = Event()

    def stop(_signum: int, _frame: object) -> None:
        stopping.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    heartbeat_path = os.getenv("FORENSIX_WORKER_HEARTBEAT")
    heartbeat = Path(heartbeat_path) if heartbeat_path else None
    if heartbeat is not None:
        heartbeat.unlink(missing_ok=True)
    engine = build_engine(WorkerSettings())
    try:
        check_connection(engine)
        logger.info("worker_started")
        while not stopping.is_set():
            if heartbeat is not None:
                heartbeat.touch()
            if stopping.wait(5):
                break
            check_connection(engine)
    except SQLAlchemyError as exc:
        logger.error("database_unavailable", extra={"error_type": type(exc).__name__})
        return 1
    finally:
        if heartbeat is not None:
            heartbeat.unlink(missing_ok=True)
        engine.dispose()
        logger.info("worker_stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
