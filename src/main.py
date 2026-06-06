import sys
from src.detector import Detector


def main():
    try:
        Detector().run()
    except Exception as e:
        print(f"Fatal error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
