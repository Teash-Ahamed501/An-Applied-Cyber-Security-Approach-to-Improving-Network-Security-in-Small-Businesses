"""Convenience launcher for install, run, and test workflows."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent


def install_dependencies() -> int:
    requirements = PROJECT_ROOT / "requirements.txt"
    print("Installing dependencies...")
    return subprocess.call([sys.executable, "-m", "pip", "install", "-r", str(requirements)])


def check_models() -> None:
    sys.path.insert(0, str(PROJECT_ROOT))
    from src.utils.bootstrap import bootstrap_artifacts

    models_dir = PROJECT_ROOT / "models"
    bootstrap_artifacts(models_dir)
    model_path = models_dir / "model.pkl"
    if not model_path.exists():
        raise FileNotFoundError(
            f"model.pkl not found in {models_dir}. Place your trained model there."
        )
    print("Model artifacts verified.")


def run_main(extra_args: list[str] | None = None) -> int:
    command = [sys.executable, str(PROJECT_ROOT / "main.py")]
    if extra_args:
        command.extend(extra_args)
    else:
        command.extend(["--continuous", "--dashboard"])
    return subprocess.call(command, cwd=str(PROJECT_ROOT))


def run_tests() -> int:
    return subprocess.call(
        [sys.executable, "-m", "pytest", str(PROJECT_ROOT / "tests"), "-v"],
        cwd=str(PROJECT_ROOT),
    )


def run_simulation(with_blocking: bool = False) -> int:
    script = PROJECT_ROOT / "scripts" / "simulate_attacks.py"
    command = [sys.executable, str(script)]
    if with_blocking:
        command.append("--with-blocking")
    return subprocess.call(command, cwd=str(PROJECT_ROOT))


def run_clear() -> int:
    script = PROJECT_ROOT / "scripts" / "clear_dashboard.py"
    return subprocess.call([sys.executable, str(script)], cwd=str(PROJECT_ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="AI IDS launcher")
    parser.add_argument("--all", action="store_true", help="Install, verify models, and run")
    parser.add_argument("--run", action="store_true", help="Run detection engine only")
    parser.add_argument("--test", action="store_true", help="Run unit tests")
    parser.add_argument("--simulate", action="store_true", help="Simulate attacks and generate test alerts")
    parser.add_argument(
        "--simulate-block",
        action="store_true",
        help="Simulate attacks WITH real IP blocking (Admin required)",
    )
    parser.add_argument("--clear", action="store_true", help="Clear all dashboard alerts and blocked IPs")
    parser.add_argument("extra", nargs="*", help="Extra args forwarded to main.py")
    args = parser.parse_args()

    if args.clear:
        raise SystemExit(run_clear())

    if args.simulate_block:
        raise SystemExit(run_simulation(with_blocking=True))

    if args.simulate:
        raise SystemExit(run_simulation(with_blocking=False))

    if args.test:
        raise SystemExit(run_tests())

    if args.all:
        code = install_dependencies()
        if code != 0:
            raise SystemExit(code)
        check_models()
        raise SystemExit(run_main(args.extra or None))

    if args.run:
        check_models()
        raise SystemExit(run_main(args.extra or ["--continuous", "--dashboard"]))

    parser.print_help()


if __name__ == "__main__":
    main()
