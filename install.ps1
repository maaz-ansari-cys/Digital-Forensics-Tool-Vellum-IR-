# VellumIR Installation Script for Windows
# Run this script in PowerShell to set up VellumIR

Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  VellumIR Installation Script" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""

# Check Python installation
Write-Host "[1/5] Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "✅ Found: $pythonVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ Python not found! Please install Python 3.11+ first." -ForegroundColor Red
    Write-Host "Download from: https://www.python.org/downloads/" -ForegroundColor Yellow
    exit 1
}

# Check pip
Write-Host ""
Write-Host "[2/5] Checking pip..." -ForegroundColor Yellow
try {
    $pipVersion = pip --version 2>&1
    Write-Host "✅ Found: $pipVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ pip not found! Installing pip..." -ForegroundColor Red
    python -m ensurepip --upgrade
}

# Install dependencies
Write-Host ""
Write-Host "[3/5] Installing Python dependencies..." -ForegroundColor Yellow
Write-Host "This may take a few minutes..." -ForegroundColor Gray
pip install -r requirements.txt

if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Dependencies installed successfully!" -ForegroundColor Green
} else {
    Write-Host "❌ Failed to install dependencies. Check errors above." -ForegroundColor Red
    exit 1
}

# Verify installation
Write-Host ""
Write-Host "[4/5] Verifying installation..." -ForegroundColor Yellow
python -c "import flask, pandas, reportlab, requests; print('✅ All core modules imported successfully!')"

if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ Module import failed. Please check the error above." -ForegroundColor Red
    exit 1
}

# Initialize database
Write-Host ""
Write-Host "[5/5] Initializing database..." -ForegroundColor Yellow
python -c "from core.storage import init_db; init_db(); print('✅ Database initialized!')"

if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Database created successfully!" -ForegroundColor Green
} else {
    Write-Host "⚠️  Database initialization had issues, but may work on first run." -ForegroundColor Yellow
}

# Success message
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "  Installation Complete!" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "To start VellumIR:" -ForegroundColor Yellow
Write-Host "  python app.py" -ForegroundColor White
Write-Host ""
Write-Host "Then open your browser to:" -ForegroundColor Yellow
Write-Host "  http://localhost:5000" -ForegroundColor White
Write-Host ""
Write-Host "For testing:" -ForegroundColor Yellow
Write-Host "  pytest tests/ -v" -ForegroundColor White
Write-Host ""
Write-Host "Read SETUP_AND_TEST.md for detailed instructions." -ForegroundColor Gray
Write-Host ""
