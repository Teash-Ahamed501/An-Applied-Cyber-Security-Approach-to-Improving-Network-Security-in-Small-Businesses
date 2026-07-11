@echo off
setlocal
cd /d "%~dp0"

echo ========================================
echo  AI-Powered Intrusion Detection System
echo ========================================

python -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependency installation failed.
    exit /b 1
)

if not exist "models\model.pkl" (
    echo ERROR: models\model.pkl not found.
    echo Place your trained model in the models\ folder.
    exit /b 1
)

python -c "from src.utils.bootstrap import bootstrap_artifacts; bootstrap_artifacts('models')"
if errorlevel 1 (
    echo Model artifact bootstrap failed.
    exit /b 1
)

echo Starting IDS (continuous mode + dashboard)...
python main.py --continuous --dashboard
endlocal
