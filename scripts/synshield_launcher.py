"""
Lance le detector et le dashboard dans deux threads séparés.
Utilisé par systemd/synshield.service.
"""
import sys
import os
import signal
import threading
import logging

# S'assurer que le projet root est dans le path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.detector import Detector
from dashboard.app import create_app

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(name)s — %(message)s"
)
logger = logging.getLogger("SynShield")

stop_event = threading.Event()


def run_detector():
    try:
        detector = Detector()
        detector.run()
    except Exception as e:
        logger.error(f"Detector error: {e}", exc_info=True)
    finally:
        stop_event.set()


def run_dashboard():
    try:
        app = create_app()
        app.run(
            host=app.config.get("host", "0.0.0.0"),
            port=app.config.get("port", 5000),
            debug=False,
            use_reloader=False
        )
    except Exception as e:
        logger.error(f"Dashboard error: {e}", exc_info=True)
    finally:
        stop_event.set()


def handle_signal(signum, frame):
    logger.info("Signal reçu — arrêt de SynShield...")
    stop_event.set()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    logger.info("Démarrage de SynShield...")

    t_detector  = threading.Thread(target=run_detector,  daemon=True, name="Detector")
    t_dashboard = threading.Thread(target=run_dashboard, daemon=True, name="Dashboard")

    t_detector.start()
    t_dashboard.start()

    stop_event.wait()
    logger.info("SynShield arrêté.")
