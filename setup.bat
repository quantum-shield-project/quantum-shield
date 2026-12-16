@echo off
python -m venv venv
call venv\Scripts\activate
pip install -r requirements.txt
echo Optional native ML-KEM (not verified on Windows by the authors):
pip install -r requirements-native.txt || echo Native backend not installed - the pure-Python backend will be used and shown in the UI.
echo Setup done. Run run.bat
