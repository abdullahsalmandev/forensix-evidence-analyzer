import logging
import os
import signal
from pathlib import Path
from threading import Event

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import WorkerSettings
from app.core.logging import configure_logging
from app.db.session import build_engine, check_connection
from app.repositories.analysis import claim, release
from app.workers.analysis import process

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
    settings = WorkerSettings()
    engine = build_engine(settings)

    def pulse() -> None:
        if heartbeat is not None:
            heartbeat.touch()

    try:
        check_connection(engine)
        logger.info("worker_started")
        while not stopping.is_set():
            pulse()
            with (
                engine.connect() as connection,
                Session(
                    connection,
                    autoflush=False,
                    expire_on_commit=False,
                ) as db,
            ):
                try:
                    claimed = claim(db)
                except BaseException:
                    connection.invalidate()
                    raise
                if claimed is not None:
                    job, _ = claimed
                    identity = job.id
                    signal.alarm(900)
                    try:
                        process(
                            db,
                            job,
                            settings.forensix_preserved_root,
                            stopping.is_set,
                            pulse,
                            settings.forensix_derived_root,
                        )
                    finally:
                        signal.alarm(0)
                        try:
                            release(db, identity)
                        except SQLAlchemyError:
                            connection.invalidate()
                            raise
            if claimed is None:
                stopping.wait(1)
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
