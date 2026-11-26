"""SHEN Unified Build Script for Vercel Deployment.

This script runs during Vercel's build phase:
1. Installs frontend npm dependencies cleanly.
2. Compiles TypeScript and builds the Vite production bundle into dist/.
3. Copies or links the build output so FastAPI can serve it directly under same-origin.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = ROOT_DIR / "frontend" / "react-dashboard"
DIST_DIR = ROOT_DIR / "dist"
FRONTEND_DIST = FRONTEND_DIR / "dist"


def run_command(cmd, cwd=None):
    print(f"[SHEN BUILD] Running: {cmd} in {cwd or ROOT_DIR}")
    res = subprocess.run(cmd, cwd=cwd or ROOT_DIR, shell=True)
    if res.returncode != 0:
        print(f"[SHEN BUILD ERROR] Command failed with return code {res.returncode}")
        sys.exit(res.returncode)


def main():
    print("==================================================")
    print(" SHEN Single-Platform Vercel Build Pipeline")
    print("==================================================")

    # 1. Install frontend dependencies
    if FRONTEND_DIR.exists():
        print("[SHEN BUILD] Installing frontend dependencies via npm ci (or npm install)...")
        if (FRONTEND_DIR / "package-lock.json").exists():
            run_command("npm ci", cwd=FRONTEND_DIR)
        else:
            run_command("npm install", cwd=FRONTEND_DIR)

        # 2. Build React frontend
        print("[SHEN BUILD] Building Vite React Dashboard...")
        run_command("npm run build", cwd=FRONTEND_DIR)

        # 3. Mirror/copy frontend dist to root dist/ for Vercel static detection
        if FRONTEND_DIST.exists():
            import shutil
            if DIST_DIR.exists():
                shutil.rmtree(DIST_DIR)
            shutil.copytree(FRONTEND_DIST, DIST_DIR)
            print(f"[SHEN BUILD] Successfully copied frontend build to {DIST_DIR}")
        else:
            print("[SHEN BUILD WARNING] Frontend dist folder not found!")
    else:
        print("[SHEN BUILD WARNING] frontend/react-dashboard directory not found!")

    print("==================================================")
    print(" SHEN Build Succeeded! Ready for Vercel serving.")
    print("==================================================")


if __name__ == "__main__":
    main()
